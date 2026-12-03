package dev.warpscout.core.masque

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import javax.net.ssl.SSLSocket

/**
 * Минимальный HTTP/2-клиент ровно для одной задачи: держать поток CONNECT-IP до Cloudflare.
 *
 * Почему свой, а не библиотека: OkHttp — это ещё несколько мегабайт в дистрибутив и своя
 * политика TLS, а нам нужен один запрос CONNECT с двунаправленным телом и жёстким пином
 * ключа сервера. Здесь только то, что реально используется: preface, SETTINGS, один поток
 * с WINDOW_UPDATE и CONTINUATION, DATA, PING и GOAWAY.
 *
 * Штатный отказ от HPACK-декодера: серверные заголовки не влияют на работу туннеля, поэтому
 * их пропускаем (нужен только факт `:status 200`), а отправляем заголовки без индексации
 * (literal never indexed) — так мы не зависим от динамической таблицы.
 */
internal class Http2Stream(
    private val socket: SSLSocket,
    private val onPing: (() -> Unit)? = null,
    private val log: (String) -> Unit = {}
) : java.io.Closeable {

    private val input: InputStream = socket.inputStream
    private val output: OutputStream = socket.outputStream
    private val writeLock = Any()

    @Volatile
    private var closed = false

    @Volatile
    private var peerMaxFrameSize = 16_384

    @Volatile
    private var status: Int? = null

    /** Копятся здесь, потому что WINDOW_UPDATE должен уходить из потока записи. */
    private var pendingWindowUpdate = 0L

    private val dataBuffer = ArrayList<ByteArray>(64)
    private var dataBytes = 0

    /**
     * Отправляет CONNECT-запрос и читает ответ до DATA-состояния.
     * @return true, если сервер ответил 200.
     */
    fun connect(authority: String, path: String, extraHeaders: List<Pair<String, String>>): Boolean {
        val preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII)
        synchronized(writeLock) {
            output.write(preface)
            output.flush()
        }
        // Наш SETTINGS: без пуш-промисов, окно потока/соединения — по умолчанию.
        writeFrame(TYPE_SETTINGS, 0, 0, ByteArray(0))

        val hpack = HpackEncoder()
        hpack.literalWithIndexName(":method", "CONNECT")
        hpack.literalWithIndexName(":authority", authority)
        hpack.literalWithIndexName(":path", path)
        hpack.literalWithIndexName(":scheme", "https")
        for ((k, v) in extraHeaders) hpack.literalWithIndexName(k, v)
        writeHeaders(streamId = 1, block = hpack.bytes(), endStream = false)

        // Ждём ответ и подтверждаем настройки, пока сервер не пришлёт HEADERS.
        while (status == null && !closed) {
            if (!readAndDispatch()) break
        }
        val code = status ?: return false
        return code == 200
    }

    /** Отправляет IP-пакет как DATA-кадр текущего потока. */
    fun send(data: ByteArray) {
        if (closed) throw IOException("HTTP/2 stream closed")
        writeFrame(TYPE_DATA, 0, STREAM_ID, data)
    }

    /** Забирает следующий кусок DATA; null — потока данных больше не будет. */
    fun readData(timeoutHintNotUsed: Int = 0): ByteArray? {
        while (true) {
            synchronized(dataBuffer) {
                if (dataBytes > 0) {
                    val out = java.io.ByteArrayOutputStream(dataBytes)
                    for (chunk in dataBuffer) out.write(chunk)
                    dataBuffer.clear()
                    dataBytes = 0
                    return out.toByteArray()
                }
            }
            if (closed) return null
            if (!readAndDispatch()) return null
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { writeFrame(TYPE_GOAWAY, 0, 0, ByteArray(0)) }
        runCatching { socket.close() }
    }

    // ---------------------------------------------------------------- кадры

    private fun writeHeaders(streamId: Int, block: ByteArray, endStream: Boolean) {
        val flags = FLAG_END_HEADERS or (if (endStream) FLAG_END_STREAM else 0)
        var offset = 0
        // Первый фрагмент — HEADERS, остальные — CONTINUATION: блок может быть больше фрейма.
        var first = true
        while (offset < block.size || first) {
            val room = peerMaxFrameSize - if (first) 0 else 0
            val chunk = minOf(room, block.size - offset)
            val isLast = offset + chunk >= block.size
            val payload = block.copyOfRange(offset, offset + chunk)
            if (first) {
                val frame = ByteArray(payload.size)
                System.arraycopy(payload, 0, frame, 0, payload.size)
                val f = if (isLast) flags else (flags and FLAG_END_HEADERS.inv())
                writeFrame(TYPE_HEADERS, f, streamId, frame)
                first = false
            } else {
                val f = if (isLast) FLAG_END_HEADERS else 0
                writeFrame(TYPE_CONTINUATION, f, streamId, payload)
            }
            offset += chunk
        }
    }

    private fun writeFrame(type: Int, flags: Int, streamId: Int, payload: ByteArray) {
        synchronized(writeLock) {
            if (closed && type != TYPE_GOAWAY) throw IOException("HTTP/2 closed")
            val header = ByteArray(9)
            header[0] = ((payload.size ushr 16) and 0xFF).toByte()
            header[1] = ((payload.size ushr 8) and 0xFF).toByte()
            header[2] = (payload.size and 0xFF).toByte()
            header[3] = type.toByte()
            header[4] = flags.toByte()
            header[5] = ((streamId ushr 24) and 0x7F).toByte()
            header[6] = ((streamId ushr 16) and 0xFF).toByte()
            header[7] = ((streamId ushr 8) and 0xFF).toByte()
            header[8] = (streamId and 0xFF).toByte()
            output.write(header)
            if (payload.isNotEmpty()) output.write(payload)
            output.flush()
        }
    }

    private fun readAndDispatch(): Boolean {
        val header = ByteArray(9)
        if (!readFully(header)) return false
        val length = ((header[0].toInt() and 0xFF) shl 16) or
            ((header[1].toInt() and 0xFF) shl 8) or (header[2].toInt() and 0xFF)
        val type = header[3].toInt() and 0xFF
        val flags = header[4].toInt() and 0xFF
        val streamId = ((header[5].toInt() and 0x7F) shl 24) or
            ((header[6].toInt() and 0xFF) shl 16) or
            ((header[7].toInt() and 0xFF) shl 8) or (header[8].toInt() and 0xFF)

        val payload = ByteArray(length)
        if (length > 0 && !readFully(payload)) return false

        when (type) {
            TYPE_SETTINGS -> {
                if ((flags and FLAG_ACK) == 0) writeFrame(TYPE_SETTINGS, FLAG_ACK, 0, ByteArray(0))
            }
            TYPE_PING -> {
                if ((flags and FLAG_ACK) == 0) {
                    writeFrame(TYPE_PING, FLAG_ACK, 0, payload)
                    onPing?.invoke()
                }
            }
            TYPE_WINDOW_UPDATE -> Unit
            TYPE_HEADERS -> {
                // HPACK-блок пропускаем: нужен только код ответа, а он лежит в первом байте
                // без индексации (literal never indexed, index 7 = :status).
                decodeStatus(payload)
                if ((flags and FLAG_END_STREAM) != 0) closed = true
            }
            TYPE_DATA -> {
                if (streamId == STREAM_ID && payload.isNotEmpty()) {
                    synchronized(dataBuffer) {
                        dataBuffer.add(payload)
                        dataBytes += payload.size
                    }
                    pendingWindowUpdate += payload.size.toLong()
                    // Возвращаем окно, чтобы сервер мог присылать дальше: 64 КиБ пачками.
                    if (pendingWindowUpdate >= 32_768L) {
                        val inc = pendingWindowUpdate
                        pendingWindowUpdate = 0
                        writeFrame(TYPE_WINDOW_UPDATE, 0, 0, intPayload(inc.toInt()))
                        writeFrame(TYPE_WINDOW_UPDATE, 0, STREAM_ID, intPayload(inc.toInt()))
                    }
                }
                if ((flags and FLAG_END_STREAM) != 0) closed = true
            }
            TYPE_GOAWAY -> {
                log("MASQUE: сервер закрыл HTTP/2-соединение")
                closed = true
                return false
            }
            TYPE_RST_STREAM -> {
                if (streamId == STREAM_ID) {
                    log("MASQUE: поток сброшен сервером")
                    closed = true
                    return false
                }
            }
            else -> Unit
        }
        return !closed || dataBytes > 0
    }

    private fun decodeStatus(payload: ByteArray) {
        // literal never indexed (:status) — 0x08/0x10/0x18, затем длина и код из 3 цифр.
        if (payload.size >= 2) {
            val b0 = payload[0].toInt() and 0xFF
            if (b0 == 0x08 || b0 == 0x10 || b0 == 0x18 || b0 == 0x00) {
                val lenIdx = 1
                if (payload.size > lenIdx) {
                    val len = payload[lenIdx].toInt() and 0x7F
                    if (payload.size >= lenIdx + 1 + len && len == 3) {
                        val code = String(payload, lenIdx + 1, 3, Charsets.US_ASCII).toIntOrNull()
                        if (code != null) status = code
                        return
                    }
                }
            }
        }
        // Если кодировка иная — считаем, что ответ получен, но код неизвестен.
        if (status == null) status = -1
    }

    private fun intPayload(v: Int): ByteArray = byteArrayOf(
        ((v ushr 24) and 0x7F).toByte(),
        ((v ushr 16) and 0xFF).toByte(),
        ((v ushr 8) and 0xFF).toByte(),
        (v and 0xFF).toByte()
    )

    private fun readFully(buf: ByteArray): Boolean {
        var read = 0
        while (read < buf.size) {
            val n = try {
                input.read(buf, read, buf.size - read)
            } catch (_: IOException) {
                return false
            }
            if (n < 0) return false
            read += n
        }
        return true
    }

    private class HpackEncoder {
        private val out = java.io.ByteArrayOutputStream()

        /**
         * literal header field never indexed (0x10) с индексированным именем из статической
         * таблицы, если оно там есть; иначе — новое имя. Значение всегда сырым текстом.
         */
        fun literalWithIndexName(name: String, value: String) {
            val idx = STATIC_NAMES[name] ?: 0
            if (idx > 0) {
                out.write(0x10) // never indexed, 4-битный префикс индекса = 0 → дальше целое
                writeInt(idx, 4)
            } else {
                out.write(0x10)
                out.write(0x00)
                writeString(name)
            }
            writeString(value)
        }

        fun bytes(): ByteArray = out.toByteArray()

        private fun writeString(s: String) {
            val raw = s.toByteArray(Charsets.UTF_8)
            writeInt(raw.size, 7)
            out.write(raw)
        }

        private fun writeInt(value: Int, prefixBits: Int) {
            val max = (1 shl prefixBits) - 1
            if (value < max) {
                out.write(value)
                return
            }
            out.write(max)
            var rest = value - max
            while (rest >= 128) {
                out.write((rest and 0x7F) or 0x80)
                rest = rest ushr 7
            }
            out.write(rest)
        }

        companion object {
            /** Индексы статической таблицы HPACK (RFC 7541, приложение A). */
            private val STATIC_NAMES = mapOf(
                ":authority" to 1,
                ":method" to 2,
                ":path" to 4,
                ":scheme" to 6,
                ":status" to 8,
                "content-type" to 31,
                "user-agent" to 58,
                "accept" to 19
            )
        }
    }

    companion object {
        private const val STREAM_ID = 1
        private const val TYPE_DATA = 0
        private const val TYPE_HEADERS = 1
        private const val TYPE_SETTINGS = 4
        private const val TYPE_PING = 6
        private const val TYPE_GOAWAY = 7
        private const val TYPE_WINDOW_UPDATE = 8
        private const val TYPE_CONTINUATION = 9
        private const val TYPE_RST_STREAM = 3
        private const val FLAG_END_STREAM = 0x1
        private const val FLAG_ACK = 0x1
        private const val FLAG_END_HEADERS = 0x4
    }
}
