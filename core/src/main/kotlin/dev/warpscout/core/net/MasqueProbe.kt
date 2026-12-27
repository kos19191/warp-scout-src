package dev.warpscout.core.net

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager
import dev.warpscout.core.crypto.Crypto

/**
 * Экспериментальный MASQUE-пробник: самый первый шаг перед настоящим MASQUE-каналом.
 *
 * Задача узкая и честная: **проверить, подключается ли вообще**. Аккаунт и ключи здесь не
 * используются и никуда не отправляются — только TCP/TLS/HTTP-разведка по трём попыткам:
 *
 * 1. фронтинг: та же точка, но SNI = разрешённый домен (`ivi.ru`), ALPN `h2` — основная
 *    попытка: после TLS шлём HTTP/2 preface + SETTINGS + HEADERS extended CONNECT
 *    (`:protocol = connect-udp`) и печатаем в журнал каждый кадр, что пришёл от сервера;
 * 2. контроль: SNI = `engage.cloudflareclient.com`, ALPN `h2`;
 * 3. HTTP/1.1 CONNECT с разрешённым SNI — вдруг сервер понимает обычный CONNECT по HTTP/1.1.
 * Если сервер закрыл попытки требованием клиентского сертификата (полевые журналы beta3–beta5:
 * без серта — `certificate_required`, с незарегистрированным самоподписанным — `certificate_unknown`),
 * добавляются попытки с сертом одноразового зарегистрированного устройства: пробник регистрирует
 * анонимное устройство у Cloudflare, прописывает в него EC-ключ этой проверки и предъявляет
 * самоподписанный серт этого ключа (как настоящий клиент) — с разрешённым и с родным MASQUE SNI.
 *
 * Журнал — главный продукт этого класса: каждая попытка пишет, куда ушло, что пришло
 * (тайминги, протокол/шифр TLS, выбранный ALPN, сертификат с пином, кадры HTTP/2 с hex
 * payload, печатные строки ответа, заголовок HTTP/1.1 дословно), чтобы по этим данным
 * можно было решить, какой вариант канала строить дальше и чем дополнять.
 *
 * Сертификат специально НЕ сверяется с именем: при чужом SNI (попытка 2) системная проверка
 * хоста бессмысленна — мы фиксируем пин по публичному ключу (SPKI SHA-256) для будущего
 * пиннинга и честно пишем в журнал, доверен ли серт системному хранилищу. Если первый TLS
 * не удался из-за доверия, пробник повторяется с trust-all ТОЛЬКО ради разведки и помечает
 * это в журнале; для настоящего канала это не годилось бы.
 *
 * Чистые помощники (preface/кадры/HPACK/hex) вынесены отдельными функциями и покрыты
 * [dev.warpscout.core.test.SelfCheck] — без них сеть в тестах не нужна.
 */
object MasqueProbe {

    /**
     * Одна попытка разведки. [alpn] — что просим в ClientHello: `h2` или `http/1.1`.
     * [authority] — явный :authority для HTTP/2 (у настоящего клиента это cloudflareaccess.com:443
     * при любом SNI); null — по SNI. [protocol] — :protocol extended CONNECT: базовые попытки
     * шлют connect-udp, enrolled-попытки — connect-ip (как настоящий клиент; полевой журнал
     * beta7: на connect-udp эндпоинт отвечает RST_STREAM PROTOCOL_ERROR даже с принятым сертом).
     * [extraHeaders] — обычные заголовки запроса (у настоящего клиента для MASQUE это
     * cf-connect-proto: cf-connect-ip и pq-enabled: false — полевой журнал beta8: без них
     * эндпоинт ресетит и connect-ip). [connectProtocolSetting] — SETTINGS_ENABLE_CONNECT_PROTOCOL=1
     * в клиентских SETTINGS (требование RFC 8441 для extended CONNECT; Go-транспорт шлёт его сам).
     * [goPrelude] — как Go http2-транспорт: сначала preface+SETTINGS, ждём серверные SETTINGS,
     * шлём WINDOW_UPDATE соединения, и только потом HEADERS. [priorityFrame] — ещё и PRIORITY
     * на stream 1 перед HEADERS (Go-транспорт такие шлёт).
     * [dataAfterHeaders] — payload кадра DATA stream 1, который «углубление» шлёт сразу после
     * HEADERS, если сервер вообще ответил на CONNECT (проверка формата капсул датаграмм).
     * [readTimeoutMs] — свой таймаут чтения ответа именно этой попытки (по умолчанию — общий).
     * [indexedHeaders] — HPACK в стиле Go: :method/:scheme/:path индексированными полями
     * статической таблицы, остальные — literal. [settingsAck] — в прелюдии отвечать SETTINGS ACK
     * на серверные SETTINGS (Go-транспорт так делает). [fullGoSettings] — полный набор клиентских
     * SETTINGS как у Go-транспорта вместо одного ENABLE_CONNECT_PROTOCOL.
     * Пустой [protocol] — plain CONNECT без :protocol (обычный туннель, не extended).
     * [legacyOrder] — HEADERS в порядке старой рабочей реализации MASQUE (beta4, ветка
     * arena/bcd7c42b на GitHub): :method, :authority, :path, :scheme, затем cf-заголовки,
     * без :protocol; вместе с authority без «:443», пустым SETTINGS и без Go-прелюдии
     * это байт-в-байт семантика той реализации (Android — OkHttp, Desktop — свой H2).
     */
    data class Target(
        val ip: String,
        val port: Int,
        val sni: String,
        val alpn: String,
        val authority: String? = null,
        val protocol: String = "connect-udp",
        val extraHeaders: List<Pair<String, String>> = emptyList(),
        val connectProtocolSetting: Boolean = false,
        val goPrelude: Boolean = false,
        val priorityFrame: Boolean = false,
        val dataAfterHeaders: ByteArray? = null,
        val readTimeoutMs: Int? = null,
        val indexedHeaders: Boolean = false,
        val settingsAck: Boolean = false,
        val fullGoSettings: Boolean = false,
        val legacyOrder: Boolean = false
    )

    /**
     * Насколько далеко зашла попытка (воронка глобальной проверки beta11): чем выше rank,
     * тем ближе к рабочему каналу. По уровню пробник решает, углубляться ли с этого варианта
     * (HEADERS/DATA-ответ) и какой вердикт дать в конце.
     */
    enum class Level(val label: String, val rank: Int) {
        FAIL("TLS не поднялся", 0),
        TLS_ONLY("TLS есть, ответа на CONNECT нет", 1),
        CERT_REQUIRED("сервер требует клиентский серт", 1),
        RST_STREAM("RST_STREAM от сервера", 2),
        HTTP_ERROR("сервер ответил HTTP-ошибкой", 2),
        HTTP1_OK("HTTP/1.1 CONNECT принят (200)", 3),
        HEADERS_RESP("HEADERS-ответ сервера есть", 4),
        DATA_RESP("DATA-ответ сервера есть", 5)
    }

    /** Результат одной попытки: человеческий итог для журнала + сырые байты ответа сервера. */
    internal class AttemptResult(val summary: String, val response: ByteArray)

    /** Запись попытки для финального разбора: что пробовали, с сертом ли, куда дошли. */
    private class AttemptRecord(
        val label: String,
        val target: Target,
        val cert: Boolean,
        val result: AttemptResult,
        val level: Level
    )

    /** Однострочное описание варианта для журнала — по нему в поле видно, чем попытки отличались. */
    fun describeTarget(target: Target): String {
        val parts = mutableListOf<String>()
        parts += "SNI=${target.sni}"
        parts += "proto=${target.protocol.ifEmpty { "(нет)" }}"
        parts += "authority=${target.authority ?: "(по SNI)"}"
        if (target.extraHeaders.isNotEmpty()) {
            parts += "headers=" + target.extraHeaders.joinToString(",") { "${it.first}:${it.second}" }
        }
        if (target.connectProtocolSetting) parts += "SETTINGS+ENABLE_CONNECT_PROTOCOL"
        if (target.indexedHeaders) parts += "HPACK индексированный"
        if (target.settingsAck) parts += "SETTINGS ACK"
        if (target.fullGoSettings) parts += "SETTINGS полный Go"
        if (target.legacyOrder) parts += "legacy-форма beta4 (порядок старой реализации)"
        if (target.protocol.isEmpty()) parts += "plain CONNECT (без :protocol)"
        if (target.goPrelude) {
            parts += "прелюдия Go" + if (target.priorityFrame) "+PRIORITY" else ""
        } else if (target.priorityFrame) {
            parts += "PRIORITY без прелюдии"
        }
        target.dataAfterHeaders?.let { parts += "DATA после HEADERS: ${it.size} байт (${hex(it, 24)})" }
        target.readTimeoutMs?.let { parts += "чтение до $it мс" }
        return parts.joinToString("; ")
    }

    /** Уровень, до которого дошла попытка, — по её итогу и кадрам, что прислал сервер. */
    internal fun levelOf(target: Target, result: AttemptResult): Level {
        val summary = result.summary
        if (summary.startsWith("TCP не подключился") || summary.startsWith("TLS не состоялся")) {
            return Level.FAIL
        }
        if ("certificate_required" in summary) return Level.CERT_REQUIRED
        if (target.alpn != "h2") {
            return if ("принят (200)" in summary) Level.HTTP1_OK else Level.TLS_ONLY
        }
        val frames = parseFrames(result.response)
        var stream1Status: Int? = null
        for (f in frames) {
            if (f.streamId != 1) continue
            when (f.type) {
                1 -> stream1Status = hpackStatus(f.payload) ?: stream1Status
                0 -> if (stream1Status != null && stream1Status in 200..299) return Level.DATA_RESP
            }
        }
        val st = stream1Status
        return when {
            st != null && st in 200..299 -> Level.HEADERS_RESP
            st != null -> Level.HTTP_ERROR
            frames.any { it.type == 3 && it.streamId == 1 } -> Level.RST_STREAM
            else -> Level.TLS_ONLY
        }
    }

    /** Capsule датаграммы поверх H2 (CONNECT-IP): varint context-id = 0 + сама датаграмма. */
    fun capsuleForContext0(payload: ByteArray): ByteArray = byteArrayOf(0x00) + payload

    /**
     * Минимальный IP(v4)+UDP пакет-пин для DATA-капсулы углубления: адресат 1.1.1.1:53,
     * источник 0.0.0.0:4242, payload — текст пробы. Контрольные суммы нулевые: для разведки
     * достаточно формы пакета, серверу она показывает, что датаграммы мы шлём пакетами.
     */
    fun minimalUdpIpPacket(
        dstIp: ByteArray = byteArrayOf(1, 1, 1, 1),
        dstPort: Int = 53,
        payload: ByteArray = "wily-probe".toByteArray(Charsets.US_ASCII)
    ): ByteArray {
        require(dstIp.size == 4) { "dstIp must be 4 bytes" }
        val udpLen = 8 + payload.size
        val ipLen = 20 + udpLen
        val out = ByteArray(ipLen)
        out[0] = 0x45 // IPv4, IHL = 5 слов
        out[2] = ((ipLen shr 8) and 0xFF).toByte()
        out[3] = (ipLen and 0xFF).toByte()
        out[8] = 64 // TTL
        out[9] = 17 // протокол UDP
        dstIp.copyInto(out, 16)
        out[20] = ((4242 shr 8) and 0xFF).toByte()
        out[21] = (4242 and 0xFF).toByte()
        out[22] = ((dstPort shr 8) and 0xFF).toByte()
        out[23] = (dstPort and 0xFF).toByte()
        out[24] = ((udpLen shr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        payload.copyInto(out, 28)
        return out
    }

    /** Подсети MASQUE Cloudflare — те же, что уже используются пулом и whitelist-режимом. */
    const val DEFAULT_IP = "162.159.198.2"
    const val DEFAULT_PORT = 443

    /** Родной SNI MASQUE-эндпоинта Cloudflare (контрольная попытка). */
    const val CONTROL_SNI = "engage.cloudflareclient.com"

    /** Разрешённый домен для попытки фронтинга (SNI не родной, IP — тот же MASQUE). */
    const val FRONT_SNI = "ivi.ru"

    /** Родной SNI настоящего MASQUE-подключения (официальный клиент и usque). */
    const val CONSUMER_SNI = "consumer-masque.cloudflareclient.com"

    /** Zero Trust SNI: с ним спека Nova-Android фиксировала редкое успешное открытие CONNECT-IP. */
    const val ZT_SNI = "zt-masque.cloudflareclient.com"

    /** :authority настоящего MASQUE-запроса (ConnectURI официального клиента). */
    const val CONNECT_AUTHORITY = "cloudflareaccess.com:443"

    /** Регистрация одноразового устройства для доп. попыток — путь usque (API a-6.35-4471, beta20). */
    // Версия API — как у всех работающих открытых клиентов (usque, Aether, ByeByeRKN, garthnet):
    // v0a4471/a-6.35-4471. Пробник с beta7 сидел на v0a4616 (официальный клиент) — устройства
    // с него TLS принимались, но CONNECT сервер ресетил во всех формах; beta20 проверяет 4471.
    private const val CF_API = "https://api.cloudflareclient.com/v0a4471"

    fun defaultTargets(): List<Target> = listOf(
        // Порядок — по полевым журналам: beta4 на чистом пути (туннель опущен) показал, что
        // handshake с родным SNI engage.cloudflareclient.com умирает таймаутом в обоих
        // вариантах доверия, а разрешённый ivi.ru проходит (через поднятый туннель в beta3
        // проходили оба — трафик WG закрыт от фильтра). Поэтому рабочую попытку — первой.
        Target(DEFAULT_IP, DEFAULT_PORT, FRONT_SNI, "h2"),
        Target(DEFAULT_IP, DEFAULT_PORT, CONTROL_SNI, "h2"),
        Target(DEFAULT_IP, DEFAULT_PORT, FRONT_SNI, "http/1.1")
    )

    /**
     * Прогнать все попытки по очереди, всё писать в [log] (строка за строкой, в потоке
     * вызывающего — вызывающий сам уводит нас в фон и в UI-журнал).
     */
    fun run(
        targets: List<Target> = defaultTargets(),
        timeoutMs: Int = 6000,
        log: (String) -> Unit = {},
        isCancelled: () -> Boolean = { false },
        /**
         * Поднят ли сейчас туннель приложения: его сокеты идут через VPN, и регистрация
         * одноразового устройства (api.cloudflareclient.com) при этом проходит даже там,
         * где напрямую этот API фильтруется. Без туннеля регистрация пробуется напрямик.
         */
        tunnelUp: Boolean = false,
        /**
         * Файл сохранённого одноразового устройства (beta16): регистрация без туннеля не проходит
         * в принципе (API фильтруется, фронтинг Cloudflare не роутит по Host — полевые журналы
         * beta14/beta15), поэтому устройство регистрируется один раз при доступном пути и
         * переиспользуется в следующих проверках — в том числе напрямик без туннеля.
         */
        savedDeviceFile: java.io.File? = null,
        /** Короткий вердикт одной строкой для экрана (не только журнал) — что в итоге с подключением. */
        onResult: (String) -> Unit = {}
    ) {
        log("=== MASQUE-ПРОБНИК (эксперимент) ===")
        log("Цель: проверить, принимает ли MASQUE-эндпоинт Cloudflare $DEFAULT_IP:$DEFAULT_PORT")
        log("TLS с нашим SNI и HTTP CONNECT. Аккаунт и ключи НЕ используются и не отправляются:")
        log("только TCP/TLS/HTTP-разведка. Дальше по каждой попытке: → ушло / ← пришло / итог.")
        log("Проверка глобальная, по этапам: A — базовые попытки без серта; B — регистрация одноразового")
        log("устройства (напрямик, затем фронтингом); C — enrolled-матрица вариантов с этим сертом.")
        log("Если вариант доходит до HEADERS/DATA-ответа сервера, пробник сразу углубляется с него:")
        log("долгое ожидание и DATA-капсулы после HEADERS. Проверка может занять несколько минут.")
        log(if (tunnelUp)
            "Туннель поднят: сокеты приложения идут через него, регистрация напрямик — через него же."
        else
            "Туннель опущен: всё пробуется напрямую; MASQUE и должен работать без основного туннеля.")
        certInfoSeen.clear()
        systemTrustTriedSni.clear()
        val summaries = mutableListOf<String>()
        val records = mutableListOf<AttemptRecord>()
        var attemptCounter = 0

        fun nextLabel(): String {
            attemptCounter += 1
            return "[$attemptCounter]"
        }

        /** Сон кусками с проверкой отмены — паузы между попытками и при троттлинге. */
        fun sleepUnlessCancelled(ms: Int) {
            var left = ms
            while (left > 0 && !isCancelled()) {
                val chunk = minOf(200, left)
                try {
                    Thread.sleep(chunk.toLong())
                } catch (e: InterruptedException) {
                    break
                }
                left -= chunk
            }
        }

        fun attemptOnce(label: String, target: Target, cert: ClientCert?): AttemptResult {
            log("")
            log("$label → ЦЕЛЬ ${target.ip}:${target.port}, SNI=${target.sni}, ALPN=${target.alpn}" +
                if (cert != null) " (+ клиентский серт)" else "")
            log("$label → Вариант: ${describeTarget(target)}")
            if (isCancelled()) {
                log("$label → прервано до старта попытки")
                val cancelled = AttemptResult("не пробовали (прервано)", ByteArray(0))
                records += AttemptRecord(label, target, cert != null, cancelled, Level.FAIL)
                return cancelled
            }
            val result = try {
                probeOne(target, timeoutMs, { line -> log("$label $line") }, cert)
            } catch (e: Exception) {
                AttemptResult("необработанная ошибка разведки: ${e.javaClass.simpleName}: ${e.message}", ByteArray(0))
            }
            val level = levelOf(target, result)
            log("$label → ИТОГ попытки [${level.label}]: ${result.summary}")
            records += AttemptRecord(label, target, cert != null, result, level)
            // Пауза между попытками: пачка быстрых mTLS-коннектов с одного egress сервер душит
            // таймаутами handshake (полевой журнал beta12: после ~15 быстрых попыток TLS умер
            // до конца прогона — поздние варианты матрицы по факту не проверялись).
            sleepUnlessCancelled(1200)
            return result
        }

        fun lastLevel(): Level = records.last().level

        // Углубление с дошедшего варианта: сервер ответил на CONNECT — проверяем, что будет
        // при долгом ожидании и при DATA-капсулах после HEADERS (формат датаграмм настоящего канала).
        fun deepDive(baseLabel: String, base: Target, cert: ClientCert, reached: Level) {
            log("")
            log("=== УГЛУБЛЕНИЕ С $baseLabel (достигнуто: ${reached.label}) ===")
            log("Сервер ответил на CONNECT — проверяю дальше именно с этого варианта: долгое ожидание")
            log("и DATA-капсулы (context-id 0) сразу после HEADERS.")
            val followUps = listOf(
                "долгое ожидание ответа (10 с)" to base.copy(readTimeoutMs = 10000),
                "DATA-капсула: context-id 0 + текст" to
                    base.copy(dataAfterHeaders = capsuleForContext0("WILY-PROBE-PING".toByteArray(Charsets.US_ASCII))),
                "DATA-капсула: context-id 0 + минимальный IP/UDP-пакет" to
                    base.copy(dataAfterHeaders = capsuleForContext0(minimalUdpIpPacket())),
                "DATA-капсула: пустой датаграм-пин (только context-id 0)" to
                    base.copy(dataAfterHeaders = byteArrayOf(0))
            )
            for ((name, followTarget) in followUps) {
                if (isCancelled()) {
                    log("→ Углубление прервано (проверка отменена пользователем)")
                    break
                }
                val label = nextLabel()
                log("")
                log("→ Углубление $label: $name")
                val result = attemptOnce(label, followTarget, cert)
                val level = lastLevel()
                summaries += "$label УГЛУБЛЕНИЕ с $baseLabel SNI=${followTarget.sni} ($name) — ${result.summary}"
                if (level.rank > reached.rank) {
                    log("→ Углубление сработало: уровень вырос (${reached.label} → ${level.label})")
                }
                if (level == Level.DATA_RESP) {
                    log("→ Сервер прислал DATA в ответ на капсулу — формат датаграмм виден в кадрах выше; углубление дальше не дёргаю")
                    break
                }
            }
        }

        // ---------------- Этап A: базовые попытки без серта ----------------
        log("")
        log("=== ЭТАП A. БАЗОВЫЕ ПОПЫТКИ БЕЗ СЕРТА ===")
        targets.forEach { target ->
            val label = nextLabel()
            val result = attemptOnce(label, target, cert = null)
            summaries += "$label ${target.ip}:${target.port} SNI=${target.sni} ALPN=${target.alpn} — ${result.summary}"
        }

        // ---------------- Этап B: регистрация одноразового устройства ----------------
        // Полевые журналы beta3–beta5: без серта — certificate_required, с незарегистрированным
        // самоподписанным — certificate_unknown: публичный ключ сверяется с зарегистрированными
        // устройствами. Пробуем всегда (глобальная проверка), транспорты — в registerThrowawayDevice.
        log("")
        log("=== ЭТАП B. РЕГИСТРАЦИЯ ОДНОРАЗОВОГО УСТРОЙСТВА ===")
        var device: EnrolledDevice? = null
        var registrationError: String? = null
        var reusedSaved = false
        val savedLoaded = savedDeviceFile?.let { file ->
            runCatching {
                if (file.exists()) deserializeDevice(file.readText()) else null
            }.getOrNull()
        }
        if (savedLoaded != null) {
            device = savedLoaded
            reusedSaved = true
            log("→ Одноразовое устройство уже зарегистрировано ранее (id=${savedLoaded.deviceId}) —")
            log("  использую сохранённое: регистрация не нужна, цепочка работает и без туннеля.")
            log("  (напрямик без туннеля регистрация не проходит: API фильтруется, фронтинг — нет:")
            log("   Cloudflare роутит по SNI, не по Host — полевые журналы beta14/beta15)")
        } else {
            log("Эндпоинт сверяет публичный ключ клиентского серта с зарегистрированными устройствами")
            log("(цепочку/CA он не проверяет: CertificateRequest выше без списка CA). Регистрирую")
            log("одноразовое анонимное устройство у Cloudflare и прописываю в него EC-ключ этой пробы...")
            val enrolled = runCatching { registerThrowawayDevice({ line -> log(line) }, tunnelUp = tunnelUp) }
            device = if (enrolled.isSuccess) enrolled.getOrThrow() else null
            if (device != null) {
                if (savedDeviceFile != null) {
                    runCatching { savedDeviceFile.writeText(serializeDevice(device)) }
                    log("→ Устройство сохранено (${savedDeviceFile.name}): следующие проверки смогут идти")
                    log("  без туннеля, без повторной регистрации — именно так MASQUE и должен работать как запасной путь")
                }
            } else {
                val err = enrolled.exceptionOrNull()
                registrationError = err?.let { "${it.javaClass.simpleName}: ${it.message}" } ?: "неизвестная ошибка"
                log("→ Одноразовое устройство не зарегистрировалось ни одним транспортом: $registrationError; enrolled-этап пропущен")
            }
        }
        if (device == null && !tunnelUp) {
            log("→ Подсказка: api.cloudflareclient.com на чистом пути может быть закрыт фильтрацией (как handshake")
            log("  с родным SNI на этапе A). Поднимите туннель и запустите проверку ещё раз: устройство")
            log("  зарегистрируется через него и СОХРАНИТСЯ — следующие проверки пойдут напрямик с сохранённым сертом.")
        }

        // ---------------- Этап C: enrolled-матрица вариантов ----------------
        if (device != null) {
            val cert = device.cert
            val masqueHeaders = listOf("cf-connect-proto" to "cf-connect-ip", "pq-enabled" to "false")
            log("")
            log("=== ЭТАП C. ENROLLED-МАТРИЦА (сертификат одноразового устройства) ===")
            log("Порядок: сначала разрешённый SNI на 162.159.198.2, сразу за ним — полная матрица на")
            log("IP из DNS engage (beta13: тот узел отвечает настоящим HTTP со :status, а не RST),")
            log("затем родной MASQUE и engage на 198.2. По каждому варианту смотрим HTTP-:status ответа;")
            log("если вариант дойдёт до 2xx — сразу углубление с него капсулами. Одиночный TLS-провал —")
            log("повтор варианта после короткой паузы; SNI пропускается только после трёх провалов подряд.")

            val enrolledIp = device.endpointIp ?: DEFAULT_IP

            fun variantsFor(sni: String): List<Pair<String, Target>> {
                val base = Target(enrolledIp, DEFAULT_PORT, sni, "h2", authority = CONNECT_AUTHORITY,
                    protocol = "connect-ip", extraHeaders = masqueHeaders, connectProtocolSetting = true,
                    goPrelude = true)
                // Точная семантика прежней рабочей реализации (см. buildLegacyMasqueHeaders):
                // ни один вариант матрицы до beta17 её целиком не повторял (plain-вариант
                // выше нёс SETTINGS-флаг, прелюдию и authority с «:443»).
                val legacy = base.copy(
                    protocol = "",
                    authority = "cloudflareaccess.com",
                    connectProtocolSetting = false,
                    goPrelude = false,
                    settingsAck = false,
                    fullGoSettings = false,
                    legacyOrder = true
                )
                return listOf(
                    "legacy beta4: старая рабочая реализация (без :protocol, без :443 в authority, пустой SETTINGS, без прелюдии)" to legacy,
                    "база: connect-ip + cf-заголовки + SETTINGS-флаг + прелюдия Go" to base,
                    "plain CONNECT без :protocol (обычный туннель)" to base.copy(protocol = ""),
                    "индексированный HPACK как у Go" to base.copy(indexedHeaders = true),
                    "connect-udp вместо connect-ip" to base.copy(protocol = "connect-udp")
                )
            }

            fun runVariant(label: String, name: String, target: Target) {
                log("")
                log("→ Вариант enrolled: $name")
                var result = attemptOnce(label, target, cert)
                var level = lastLevel()
                summaries += "$label ENROLLED SNI=${target.sni} IP=${target.ip} ($name) — ${result.summary}"
                // Одиночный TLS-провал чаще транзиентен (сетевой глюк/троттлинг), чем «SNI мёртв»:
                // пауза и повтор того же варианта (beta13: один транзиентный провал выкосил ivi-матрицу).
                if (level == Level.FAIL && !isCancelled()) {
                    log("→ TLS не поднялся; пауза 3 с и повтор варианта")
                    sleepUnlessCancelled(3000)
                    if (!isCancelled()) {
                        val retryLabel = nextLabel()
                        result = attemptOnce(retryLabel, target, cert)
                        level = lastLevel()
                        summaries += "$retryLabel ENROLLED SNI=${target.sni} IP=${target.ip} ПОВТОР ($name) — ${result.summary}"
                    }
                }
                if (level == Level.FAIL && records.size >= 3 &&
                    records.takeLast(3).all { it.level == Level.FAIL }) {
                    log("→ Три TLS-провала подряд — похоже на троттлинг со стороны сервера; пауза 15 с")
                    sleepUnlessCancelled(15000)
                }
                if (level.rank >= Level.HEADERS_RESP.rank) {
                    deepDive(label, target, cert, level)
                }
            }

            // Полная матрица на IP из DNS engage: этот узел (beta13) отвечает настоящим HTTP —
            // :status в ответе покажет, какая форма запроса ему нужна (authority? протокол? SNI?).
            fun runEngageIpStage() {
                val resolved = runCatching { InetAddress.getAllByName(CONTROL_SNI) }
                    .onFailure { e ->
                        log("→ DNS $CONTROL_SNI → ошибка разрешения: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    .getOrDefault(emptyArray<InetAddress>())
                val ips = resolved.filterIsInstance<Inet4Address>().map { it.hostAddress }
                log("→ DNS $CONTROL_SNI → ${ips.joinToString(", ").ifBlank { "(пустых IPv4 нет)" }}")
                val engageIp = ips.firstOrNull { it != DEFAULT_IP } ?: "162.159.192.1"
                if (ips.isEmpty()) log("→ DNS пуст — пробую фиксированный 162.159.192.1 (полевой журнал beta13)")
                log("")
                log("=== ЭТАП C2. IP $engageIp (engage) — ФОРМА ЗАПРОСА ===")
                log("Узел отвечает HTTP (:status) вместо RST — перебираю формы запроса именно для него:")
                log("authority (cloudflareaccess vs engage), plain/extended CONNECT, протоколы, прелюдия.")
                val eBase = Target(engageIp, DEFAULT_PORT, CONTROL_SNI, "h2", authority = CONNECT_AUTHORITY,
                    protocol = "connect-ip", extraHeaders = masqueHeaders, connectProtocolSetting = true,
                    goPrelude = true)
                val engageVariants = listOf(
                    "legacy beta4 (без :protocol, authority без :443, пустой SETTINGS, без прелюдии)" to
                        eBase.copy(
                            protocol = "",
                            authority = "cloudflareaccess.com",
                            connectProtocolSetting = false,
                            goPrelude = false,
                            settingsAck = false,
                            fullGoSettings = false,
                            legacyOrder = true
                        ),
                    "база (authority cloudflareaccess.com)" to eBase,
                    ":authority = engage.cloudflareclient.com (по SNI)" to
                        eBase.copy(authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "plain CONNECT без :protocol, authority=engage" to
                        eBase.copy(protocol = "", authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "plain CONNECT без :protocol, authority=cloudflareaccess" to
                        eBase.copy(protocol = ""),
                    "connect-udp, authority=engage" to
                        eBase.copy(protocol = "connect-udp", authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "без прелюдии, authority=engage" to
                        eBase.copy(goPrelude = false, authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "индексированный HPACK, authority=engage" to
                        eBase.copy(indexedHeaders = true, authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "без cf-заголовков, authority=engage" to
                        eBase.copy(extraHeaders = emptyList(), authority = "$CONTROL_SNI:$DEFAULT_PORT")
                )
                for ((name, target) in engageVariants) {
                    if (isCancelled()) return
                    val label = nextLabel()
                    runVariant(label, name, target)
                }
                if (!isCancelled()) {
                    val l1 = nextLabel()
                    runVariant(l1, "SNI consumer-masque на IP $engageIp, authority=SNI",
                        eBase.copy(sni = CONSUMER_SNI, authority = "$CONSUMER_SNI:$DEFAULT_PORT"))
                }
                if (!isCancelled()) {
                    val l2 = nextLabel()
                    runVariant(l2, "SNI consumer-masque на IP $engageIp, база cloudflareaccess",
                        eBase.copy(sni = CONSUMER_SNI))
                }
                if (!isCancelled()) {
                    val l3 = nextLabel()
                    runVariant(l3, "SNI ivi.ru на IP $engageIp, база", eBase.copy(sni = FRONT_SNI))
                }
                if (!isCancelled()) {
                    val h1a = Target(engageIp, DEFAULT_PORT, CONTROL_SNI, "http/1.1",
                        authority = "$CONTROL_SNI:$DEFAULT_PORT")
                    val label = nextLabel()
                    log("")
                    log("→ Вариант enrolled HTTP/1.1 на IP $engageIp: plain CONNECT, authority=engage")
                    val result = attemptOnce(label, h1a, cert)
                    summaries += "$label ENROLLED HTTP/1.1 SNI=$CONTROL_SNI IP=$engageIp (plain CONNECT, authority=engage) — ${result.summary}"
                }
            }

            log("→ IP enrolled-матрицы: $enrolledIp (эндпоинт устройства из enroll; хардкод по умолчанию — $DEFAULT_IP)")
            val sniOrder = listOf(FRONT_SNI, CONSUMER_SNI, ZT_SNI, CONTROL_SNI)
            for ((sniIndex, sni) in sniOrder.withIndex()) {
                var consecutiveDead = 0
                for ((name, target) in variantsFor(sni)) {
                    if (isCancelled()) {
                        log("→ Enrolled-матрица прервана (проверка отменена пользователем)")
                        break
                    }
                    val label = nextLabel()
                    runVariant(label, name, target)
                    if (lastLevel() == Level.FAIL) {
                        consecutiveDead += 1
                        log("→ Вариант не поднял TLS (подряд провалов с учётом повтора: $consecutiveDead из 3 до пропуска SNI $sni)")
                        if (consecutiveDead >= 3) {
                            log("→ SNI $sni подряд не проходит TLS — пропускаю его остальные варианты")
                            break
                        }
                    } else {
                        consecutiveDead = 0
                    }
                }
                if (sniIndex == 0 && !isCancelled()) runEngageIpStage()
                if (isCancelled()) break
            }

            // HTTP/1.1 CONNECT с сертом на 198.2 — отдельный простой канал проверки, authority пробуем разную.
            if (!isCancelled()) {
                log("")
                log("=== ЭТАП C3. HTTP/1.1 CONNECT С СЕРТОМ (authority) ===")
                val h1Variants = listOf(
                    "authority = IP эндпоинта" to
                        Target(enrolledIp, DEFAULT_PORT, FRONT_SNI, "http/1.1",
                            authority = "$enrolledIp:$DEFAULT_PORT"),
                    "authority = engage.cloudflareclient.com" to
                        Target(enrolledIp, DEFAULT_PORT, FRONT_SNI, "http/1.1",
                            authority = "$CONTROL_SNI:$DEFAULT_PORT"),
                    "SNI engage, authority по SNI" to
                        Target(enrolledIp, DEFAULT_PORT, CONTROL_SNI, "http/1.1")
                )
                for ((name, target) in h1Variants) {
                    if (isCancelled()) break
                    val label = nextLabel()
                    log("")
                    log("→ Вариант enrolled HTTP/1.1: $name")
                    val result = attemptOnce(label, target, cert)
                    summaries += "$label ENROLLED HTTP/1.1 SNI=${target.sni} ($name) — ${result.summary}"
                }
            }
        }

        // ---------------- Этап D: QUIC-разведка (UDP/443) ----------------
        // H2 CONNECT сервер ресетит во всех формах (beta12, включая plain CONNECT) — проверяю,
        // жив ли на тех же IP QUIC: Initial с битой версией вызывает VersionNegotiation со списком
        // версий сервера, Initial с версией 1 — Retry/Initial или тишину. Это НЕ установление
        // соединения: только диагностика, слушает ли UDP/443 вообще и что отвечает.
        val quicLive = mutableListOf<String>()
        log("")
        log("=== ЭТАП D. QUIC-РАЗВЕДКА (UDP/443, без установления соединения) ===")
        log("Сначала пакет с битой версией: живой QUIC-сервер отвечает VersionNegotiation со списком")
        log("своих версий. Затем Initial с версией 1 (1200 байт): Retry/Initial — сервер принял попытку")
        log("хэндшейка, тишина — пакет не понят/отброшен. Сеть при этом та же, что у остальных попыток" +
            if (tunnelUp) " (туннель поднят — UDP идёт через него)" else " (напрямик)")
        val quicIps = linkedSetOf(DEFAULT_IP, "162.159.198.1")
        val engageDns = runCatching { InetAddress.getAllByName(CONTROL_SNI) }
            .onFailure { e -> log("→ DNS $CONTROL_SNI → ошибка: ${e.javaClass.simpleName}: ${e.message}") }
            .getOrDefault(emptyArray<InetAddress>())
        engageDns.filterIsInstance<Inet4Address>().forEach { quicIps += it.hostAddress }
        log("→ QUIC пробую на IP: ${quicIps.joinToString(", ")}")
        for (ip in quicIps) {
            if (isCancelled()) break
            val vnDesc = quicProbe(ip, DEFAULT_PORT, 0xDEADBEEF.toInt(), 16, 3000) { line -> log(line) }
            if (!vnDesc.startsWith("тишина")) quicLive += "$ip/udp VN → $vnDesc"
            sleepUnlessCancelled(1000)
            if (isCancelled()) break
            val v1Desc = quicProbe(ip, DEFAULT_PORT, 0x00000001, 1100, 3000) { line -> log(line) }
            if (!v1Desc.startsWith("тишина")) quicLive += "$ip/udp v1 → $v1Desc"
            sleepUnlessCancelled(1000)
        }
        if (quicLive.isEmpty()) {
            log("→ QUIC (UDP/443) ни на одном IP не ответил")
        } else {
            log("→ QUIC отвечает на: ${quicLive.joinToString("; ")}")
        }

        // ---------------- Этап E: QUIC-хэндшейк (beta21) ----------------
        // Минимальный первый шаг QUIC-стека без HTTP/3: настоящий Initial с ClientHello,
        // Retry, ServerHello, серверный полёт и клиентский серт устройства — см. QuicHandshakeProbe.
        var quicHsBest = "не запускался"
        // ВНИМАНИЕ: голый run { } здесь НЕЛЬЗЯ — внутри MasqueProbe.run он разрешается
        // в рекурсивный вызов самого MasqueProbe.run (у того все параметры с дефолтами,
        // лямбда уходит в onResult) и пробник после этапа D молча стартовал заново
        // (полевой журнал beta21: «зависло и дальше не идёт» на границе D→E).
        fun stageE() {
            log("")
            log("=== ЭТАП E. QUIC HANDSHAKE: Initial с настоящим ClientHello + mTLS (без HTTP/3) ===")
            log("Проверяем на чистом Kotlin: пропускает ли сеть QUIC Initial с белым SNI ($FRONT_SNI),")
            log("принимает ли QUIC-шлюз такой ClientHello, доходит ли рукопожатие до серверного полёта")
            log("и клиентского серта устройства. Это разведка перед решением о QUIC-стеке, не сам стек.")
            val hsIp = device?.endpointIp?.takeIf { it.isNotBlank() } ?: DEFAULT_IP
            val hsAttempts = listOf(hsIp to FRONT_SNI, hsIp to ZT_SNI, "162.159.198.1" to FRONT_SNI).distinct()
            val hsOutcomes = mutableListOf<String>()
            for ((ip, sni) in hsAttempts) {
                if (isCancelled()) break
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled)
                }.getOrElse { e ->
                    log("→ QUIC-HS $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            if (hsOutcomes.isNotEmpty()) quicHsBest = hsOutcomes.joinToString(" | ")
        }
        stageE()

        // Сохранённое устройство, не принятое ни на одном варианте (отозвано/истекло), чистим:
        // следующий запуск зарегистрирует заново, вместо вечного переиспользования мёртвого серта.
        if (reusedSaved) {
            val enrolledRecs = records.filter { it.cert }
            if (enrolledRecs.isNotEmpty() && enrolledRecs.all { it.level == Level.FAIL }) {
                log("")
                log("→ Сохранённое устройство не принимается ни на одном варианте (TLS с сертом умирает везде) —")
                log("  очищаю сохранённое; следующий запуск зарегистрирует устройство заново")
                if (savedDeviceFile != null) runCatching { savedDeviceFile.delete() }
            }
        }

        // ---------------- Итог и вердикт ----------------
        log("")
        log("=== ИТОГ MASQUE-ПРОБНИКА ===")
        summaries.forEach { log("• $it") }
        val best = records.maxByOrNull { it.level.rank }
        val certRequired = records.any { it.level == Level.CERT_REQUIRED }
        val enrolledAttempts = records.count { it.cert }
        val rstCount = records.count { it.cert && it.level == Level.RST_STREAM }
        val certAccepted = records.any { it.cert && it.level.rank >= Level.RST_STREAM.rank }
        val bestDesc = best?.let {
            "${it.label} (SNI=${it.target.sni}, ALPN=${it.target.alpn}, proto=${it.target.protocol}): ${it.level.label}"
        }.orEmpty()
        val verdict = when {
            best?.level == Level.DATA_RESP ->
                "MASQUE: сервер принял enrolled CONNECT и отвечает DATA — канал возможен! Лучший вариант: $bestDesc; детали — в журнале"
            best?.level == Level.HEADERS_RESP ->
                "MASQUE: сервер ответил HEADERS на enrolled CONNECT (лучший вариант: $bestDesc), DATA пока нет — детали в журнале"
            best?.level == Level.HTTP1_OK ->
                "MASQUE: HTTP/1.1 CONNECT принят (200) — возможен обычный CONNECT-канал; детали — в журнале"
            best?.level == Level.HTTP_ERROR ->
                "MASQUE: сервер отвечает настоящим HTTP без RST, но CONNECT отклоняет со статусом ошибки — форма/маршрут запроса для этого узла ещё не та; лучший вариант: $bestDesc"
            certAccepted ->
                "MASQUE: TLS с зарегистрированным сертом проходит, но extended CONNECT сервер отклоняет на всех вариантах (RST: $rstCount из $enrolledAttempts enrolled-попыток) — детали в журнале"
            registrationError != null && !tunnelUp ->
                "MASQUE: регистрация устройства не прошла ни напрямик, ни фронтингом — поднимите туннель и повторите проверку"
            registrationError != null ->
                "MASQUE: регистрация устройства не прошла (напрямик и фронтинг) — детали и подсказки в журнале"
            certRequired ->
                "MASQUE: НЕ подключается — сервер требует клиентский сертификат (mTLS). TCP/TLS и SNI проходят, но без клиентского серта дальше нельзя; детали — в журнале"
            else ->
                "MASQUE: подключиться не удалось — см. причины попыток выше в журнале"
        }
        log("ВЕРДИКТ: $verdict")
        log("Лучший достигнутый уровень: ${best?.level?.label ?: "ничего"} — $bestDesc")
        log("Всего попыток: ${records.size} (с сертом: $enrolledAttempts, из них RST: $rstCount)")
        when {
            best?.level == Level.DATA_RESP -> {
                log("Главный вывод: эндпоинт принял запрос и шлёт кадры DATA по stream 1 — CONNECT установлен,")
                log("сервер ждёт/шлёт капсулы датаграмм. Формат капсул — по журналу углубления выше, это уже план настоящего канала.")
            }
            best?.level == Level.HEADERS_RESP -> {
                log("Главный вывод: сервер ответил HEADERS на наш CONNECT — запрос разобран и, по форме ответа, принят,")
                log("но DATA не пошёл: смотреть :status в HEADERS-ответе (hex выше) и результат углубления с капсулами.")
            }
            best?.level == Level.HTTP1_OK -> {
                log("Главный вывод: обычный HTTP/1.1 CONNECT сервер с сертом принял — простой рабочий канал через эндпоинт есть;")
                log("вопрос дальше только в нагрузке поверх него. Детали — выше по журналу.")
            }
            best?.level == Level.HTTP_ERROR -> {
                log("Главный вывод: на лучшем варианте нет RST — сервер разобрал запрос и ответил настоящим HTTP со статусом ошибки (см. :status выше).")
                log("Эндпоинт живой и HTTP-совместимый, но наш CONNECT он не принимает: для этого узла нужна другая форма запроса")
                log("(authority/протокол/SNI) — перебор по нему выше в этапе C2, смотреть :status по каждому варианту.")
            }
            best?.level == Level.RST_STREAM && quicLive.isNotEmpty() -> {
                log("Главный вывод: H2 CONNECT сервер отклоняет RST_STREAM PROTOCOL_ERROR во всех формах (проверено выше всё),")
                log("но QUIC на UDP/443 отвечает: ${quicLive.joinToString("; ")}.")
                log("То есть живой MASQUE-путь на этих IP — HTTP/3 поверх QUIC; следующий шаг — QUIC-стек: Initial")
                log("с настоящим ClientHello, mTLS-хэндшейк, HTTP/3 extended CONNECT-IP. Это отдельная большая работа.")
            }
            certAccepted -> {
                log("Главный вывод: сервер принимает TLS с сертом одноразового зарегистрированного устройства (mTLS пройден),")
                log("но extended CONNECT отклоняет на всех проверенных вариантах (протокол/прелюдия/заголовки/authority — по журналу).")
                log("Следующие кандидаты: HTTP/3-вариант эндпоинта или иной формат запроса — решать по кадрам выше.")
            }
            registrationError != null && !tunnelUp -> {
                log("Главный вывод: MASQUE-эндпоинт с разрешённым SNI отвечает и ждёт клиентский серт, но зарегистрировать одноразовое")
                log("устройство не вышло ни напрямик, ни фронтингом (api.cloudflareclient.com на чистом пути недоступен).")
                log("Поднимите туннель и повторите проверку: регистрация и пробы с сертом пойдут через него.")
            }
            registrationError != null -> {
                log("Главный вывод: зарегистрировать одноразовое устройство не удалось ни одним транспортом — enrolled-этап не состоялся.")
                log("Причина (таймаут/HTTP-код) — выше в этапе B; повторите проверку позже или с другим состоянием туннеля.")
            }
            certRequired -> {
                log("Главный вывод: TCP и TLS до MASQUE-эндпоинта доходят при разрешённом SNI (сервер отдаёт")
                log("один и тот же сертификат masque.cloudflareclient.com), ALPN выбирается, но затем сервер требует клиентский сертификат.")
            }
            else -> {
                log("Следующий шаг: по журналу выше видно, на каком этапе умирают попытки (TCP/TLS/ответ) — от этого зависит доработка.")
            }
        }
        if (quicHsBest != "не запускался") {
            log("QUIC-хэндшейк (этап E): $quicHsBest")
        }
        onResult(verdict)
    }

    // ------------------------------------------------------------ одна попытка

    private class TlsConnect(val ssl: SSLSocket?, val tcpFailed: Boolean)

    /** SNI, для которых в текущем запуске уже печатали серт сервера (копия в журнал — одна на SNI). */
    private val certInfoSeen = mutableSetOf<String>()

    /** SNI, по которым с сертом устройства уже пробовали системное доверие (см. probeOne). */
    private val systemTrustTriedSni = mutableSetOf<String>()

    /** Клиентский серт одноразового зарегистрированного устройства (см. [registerThrowawayDevice]). */
    internal class ClientCert(val chain: Array<X509Certificate>, val key: PrivateKey)

    private fun probeOne(target: Target, timeoutMs: Int, log: (String) -> Unit, clientCert: ClientCert? = null): AttemptResult {
        if (clientCert != null) {
            log("→ Предъявляю клиентский серт одноразового зарегистрированного устройства (EC; ключи пользователя не участвуют)")
        }
        // С сертом устройства системное доверие к самоподписанному серту сервера заведомо
        // не пройдёт: после первой попытки с данным SNI в этой проверке enrolled-попытки идут
        // сразу trust-all — вдвое меньше строк журнала и времени (полевой журнал beta11:
        // двойной handshake на каждую из ~17 попыток забивал экранный журнал под завязку).
        val skipSystemTrust = clientCert != null && target.sni in systemTrustTriedSni
        var attempt = if (skipSystemTrust) {
            log("→ TLS сразу с trust-all (для SNI=${target.sni} системное доверие уже пробовали в этой проверке)")
            connectTls(target, timeoutMs, trustAll = true, log, clientCert)
        } else {
            connectTls(target, timeoutMs, trustAll = false, log, clientCert)
        }
        if (clientCert != null) systemTrustTriedSni += target.sni
        if (!skipSystemTrust && attempt.ssl == null && !attempt.tcpFailed) {
            log("→ TLS с системным доверием не вышел; повторяю ТОЛЬКО для разведки серта")
            log("  с trust-all (для настоящего канала так нельзя, результат помечен ниже)")
            attempt = connectTls(target, timeoutMs, trustAll = true, log, clientCert)
            if (attempt.ssl != null) {
                log("← ВНИМАНИЕ: соединение поднялось лишь с trust-all — системному хранилищу")
                log("  сертификат не доверен; его пин (выше) — кандидат на будущий пиннинг, сверять вручную")
            }
        }
        val ssl = attempt.ssl
            ?: return AttemptResult(
                if (attempt.tcpFailed) "TCP не подключился (см. причину выше)"
                else "TLS не состоялся даже с trust-all (см. причину выше)",
                ByteArray(0)
            )

        return try {
            if (target.alpn == "h2") probeH2(ssl, target, timeoutMs, log) else probeH1(ssl, target, timeoutMs, log)
        } finally {
            runCatching { ssl.close() }
        }
    }

    /** TCP → TLS с заданным SNI/ALPN. Имя хоста не сверяем: серт изучаем руками и пишем в журнал. */
    private fun connectTls(
        target: Target,
        timeoutMs: Int,
        trustAll: Boolean,
        log: (String) -> Unit,
        clientCert: ClientCert? = null
    ): TlsConnect {
        val plain = Socket()
        val tcpStart = System.nanoTime()
        try {
            plain.connect(InetSocketAddress(target.ip, target.port), timeoutMs)
        } catch (e: Exception) {
            log("← TCP НЕ подключился за ${elapsedMs(tcpStart)} мс: ${e.javaClass.simpleName}: ${e.message}")
            runCatching { plain.close() }
            return TlsConnect(null, tcpFailed = true)
        }
        log("← TCP подключился за ${elapsedMs(tcpStart)} мс")

        val ctx = SSLContext.getInstance("TLS")
        val keyManagers = arrayOf<KeyManager>(LoggingKeyManager(log, clientCert?.chain, clientCert?.key))
        if (trustAll) ctx.init(keyManagers, arrayOf<TrustManager>(TRUST_ALL), null)
        else ctx.init(keyManagers, null, null)
        val ssl = ctx.socketFactory.createSocket(plain, target.sni, target.port, true) as SSLSocket
        try {
            runCatching {
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(target.sni))
                params.applicationProtocols = arrayOf(target.alpn)
                params.endpointIdentificationAlgorithm = null
                ssl.sslParameters = params
            }
            ssl.soTimeout = timeoutMs
            log("→ TLS ClientHello: SNI=${target.sni}, ALPN=${target.alpn}" +
                if (trustAll) " (trust-all, разведка)" else "")
            val tlsStart = System.nanoTime()
            ssl.startHandshake()
            val session = runCatching { ssl.session }.getOrNull()
            log("← TLS OK за ${elapsedMs(tlsStart)} мс: протокол=${session?.protocol ?: "?"}, " +
                "шифр=${session?.cipherSuite ?: "?"}, ALPN выбран сервером=${negotiatedAlpn(ssl)}")
            if (certInfoSeen.add(target.sni)) {
                log("← Сертификат сервера: ${certificateInfo(ssl)}")
            } else {
                log("← Сертификат сервера: тот же, что в первой попытке с SNI=${target.sni} (см. выше)")
            }
        } catch (e: Exception) {
            log("← TLS НЕ удался (${if (trustAll) "trust-all" else "системное доверие"}): " +
                "${e.javaClass.simpleName}: ${e.message}")
            runCatching { ssl.close() }
            return TlsConnect(null, tcpFailed = false)
        }
        return TlsConnect(ssl, tcpFailed = false)
    }

    /** После TLS(h2): HTTP/2 preface + пустой SETTINGS + HEADERS extended CONNECT; читаем ответ кадрами. */
    private fun probeH2(ssl: SSLSocket, target: Target, timeoutMs: Int, log: (String) -> Unit): AttemptResult {
        val authority = target.authority ?: "${target.sni}:${target.port}"
        val headersPayload = when {
            target.legacyOrder -> buildLegacyMasqueHeaders(authority, target.extraHeaders)
            target.indexedHeaders -> buildConnectIndexedHeaders(authority, target.protocol, target.extraHeaders)
            else -> buildConnectUdpHeaders(authority, target.protocol, target.extraHeaders)
        }
        val effTimeoutMs = target.readTimeoutMs ?: timeoutMs
        val settingsPayload = when {
            target.fullGoSettings -> fullGoSettingsPayload()
            target.connectProtocolSetting -> byteArrayOf(0, 8, 0, 0, 0, 1) // ENABLE_CONNECT_PROTOCOL (0x8) = 1
            else -> ByteArray(0)
        }
        val settingsFrame = frame(type = 4, flags = 0, streamId = 0, payload = settingsPayload)
        val headersFrame = frame(type = 1, flags = 0x4, streamId = 1, payload = headersPayload)
        val io = ssl.outputStream
        var preludeData = ByteArray(0)
        if (target.goPrelude) {
            // Как Go http2-транспорт: preface+SETTINGS, ждём серверные SETTINGS, WINDOW_UPDATE
            // соединения, и только потом HEADERS (возможен и PRIORITY на stream 1).
            io.write(http2ClientPreface() + settingsFrame)
            io.flush()
            ssl.soTimeout = 900
            val (pre, _) = readUntilIdle(ssl.inputStream, 900)
            ssl.soTimeout = effTimeoutMs
            preludeData = pre
            if (target.settingsAck) {
                io.write(frame(type = 4, flags = 0x1, streamId = 0, payload = ByteArray(0)))
                io.flush()
                log("→ SETTINGS ACK на серверные SETTINGS отправлен")
            }
            io.write(frame(type = 8, flags = 0, streamId = 0,
                payload = byteArrayOf(0x3F, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()))) // WINDOW_UPDATE +2^30-1
            io.flush()
            if (target.priorityFrame) {
                io.write(frame(type = 2, flags = 0, streamId = 1, payload = byteArrayOf(0, 0, 0, 0, 15)))
                io.flush()
            }
            io.write(headersFrame)
            io.flush()
            log("→ УШЛО (HTTP/2, прелюдия Go): preface + SETTINGS " +
                (if (target.connectProtocolSetting) "(ENABLE_CONNECT_PROTOCOL=1) " else "") +
                "+ ожидание серверных SETTINGS (${preludeData.size} байт) " +
                (if (target.settingsAck) "+ SETTINGS ACK " else "") +
                "+ WINDOW_UPDATE" +
                (if (target.priorityFrame) " + PRIORITY stream=1" else "") +
                " + HEADERS stream=1: :method=CONNECT, :protocol=${target.protocol}, :scheme=https, " +
                ":authority=$authority, :path=/" +
                if (target.extraHeaders.isNotEmpty())
                    " + " + target.extraHeaders.joinToString(", ") { "${it.first}: ${it.second}" }
                else "")
        } else {
            val request = http2ClientPreface() + settingsFrame + headersFrame
            log("→ УШЛО (HTTP/2, ${request.size} байт): preface «PRI * HTTP/2.0» (24 байта) + SETTINGS " +
                (if (target.connectProtocolSetting) "(ENABLE_CONNECT_PROTOCOL=1) " else "(пустой) ") +
                "+ HEADERS stream=1: :method=CONNECT, :protocol=${target.protocol}, :scheme=https, " +
                ":authority=$authority, :path=/" +
                if (target.extraHeaders.isNotEmpty())
                    " + " + target.extraHeaders.joinToString(", ") { "${it.first}: ${it.second}" }
                else "")
            io.write(request)
            io.flush()
        }
        target.dataAfterHeaders?.let { payload ->
            io.write(frame(type = 0, flags = 0, streamId = 1, payload = payload))
            io.flush()
            log("→ DATA stream=1 после HEADERS (${payload.size} байт): hex=${hex(payload, 64)}")
        }
        log("→ HEADERS payload (HPACK, hex): ${hex(headersPayload, 192)}")
        log("→ Записано в сокет; жду ответ сервера до ${effTimeoutMs} мс...")

        val readStart = System.nanoTime()
        val (restData, howEnded) = readUntilIdle(ssl.inputStream, effTimeoutMs, stopOnRstStream = true)
        val data = preludeData + restData
        log("← ПРИШЛО: ${data.size} байт за ${elapsedMs(readStart)} мс (конец чтения: $howEnded)")
        if (data.isEmpty()) {
            val alertTok = Regex("[A-Z0-9_]*ALERT_[A-Z_]+").find(howEnded)?.value
            if ("CERTIFICATE_REQUIRED" in howEnded) {
                log("← Пояснение: сервер закрыл соединение TLS alert «certificate_required» —")
                log("  для MASQUE нужен клиентский сертификат (mTLS). Сам HTTP/2 запрос без него")
                log("  сервер разбирать не стал. Допустимые CA — в строке CertificateRequest выше.")
            } else if (alertTok != null) {
                log("← Пояснение: сервер прислал TLS alert $alertTok — соединение закрыто на TLS-уровне,")
                log("  HTTP/2 запрос не разобран. Что именно не принято — см. попытку выше.")
            }
            return AttemptResult(when {
                "CERTIFICATE_REQUIRED" in howEnded ->
                    "TLS OK, но сервер требует клиентский сертификат (mTLS): TLS alert certificate_required, HTTP/2 HEADERS не разобран"
                alertTok != null ->
                    "TLS OK, сервер закрыл соединение алертом $alertTok на HTTP/2 HEADERS"
                howEnded.startsWith("EOF") ->
                    "TLS OK, сервер закрыл соединение без ответа (EOF) на HTTP/2 HEADERS"
                howEnded.startsWith("таймаут") ->
                    "TLS OK, HTTP/2: сервер не ответил ни байта за ${effTimeoutMs} мс по HEADERS CONNECT-UDP"
                else -> "TLS OK, чтение HTTP/2 ответа оборвалось: $howEnded"
            }, data)
        }
        val frames = parseFrames(data)
        frames.forEach { f ->
            log("  ← кадр ${f.typeName} stream=${f.streamId} flags=0x${f.flags.toString(16)} " +
                "len=${f.payload.size} payload(hex)=${hex(f.payload, 96)}")
        }
        val tail = data.size - consumedBytes(data)
        if (tail > 0) {
            log("  ← неполный хвост после кадров: $tail байт, hex=${hex(data.copyOfRange(data.size - tail, data.size), 96)}")
        }
        if (frames.isEmpty()) {
            log("  ← ни одного целого кадра HTTP/2 не распарсилось; сырой ответ (hex)=${hex(data, 192)}")
        }
        val runs = printableRuns(data)
        if (runs.isNotEmpty()) log("  ← Печатные строки в ответе: ${runs.take(400)}") else log("  ← Печатных строк в ответе нет")
        val names = frames.map { it.typeName }
        val headersSeen = frames.any { it.type == 1 }
        val status = frames.firstOrNull { it.type == 1 && it.streamId == 1 }?.let { hpackStatus(it.payload) }
        return AttemptResult(if (headersSeen) {
            "TLS OK (ALPN=${negotiatedAlpn(ssl)}), сервер ответил HTTP/2 кадрами $names" +
                (if (status != null) " (:status=$status)" else "") +
                " — HEADERS-ответ на CONNECT-UDP есть, нужен разбор :status (см. hex выше)"
        } else {
            "TLS OK (ALPN=${negotiatedAlpn(ssl)}), сервер прислал только $names, HEADERS-ответа нет"
        }, data)
    }

    /** HTTP/1.1 CONNECT: шлём CONNECT на тот же хост и печатаем заголовок ответа дословно. */
    private fun probeH1(ssl: SSLSocket, target: Target, timeoutMs: Int, log: (String) -> Unit): AttemptResult {
        val authority = target.authority ?: "${target.sni}:${target.port}"
        val request = "CONNECT $authority HTTP/1.1\r\nHost: $authority\r\n\r\n"
        log("→ УШЛО (HTTP/1.1 CONNECT, ${request.toByteArray(Charsets.US_ASCII).size} байт):")
        request.split("\r\n").forEach { line -> if (line.isNotEmpty()) log("  → $line") }
        ssl.outputStream.write(request.toByteArray(Charsets.US_ASCII))
        ssl.outputStream.flush()
        log("→ Записано; жду заголовок ответа до ${timeoutMs} мс...")

        val readStart = System.nanoTime()
        val (data, howEnded) = readUntilIdle(ssl.inputStream, timeoutMs, maxBytes = 8192, stopAtHeaderEnd = true)
        log("← ПРИШЛО: ${data.size} байт за ${elapsedMs(readStart)} мс (конец чтения: $howEnded)")
        if (data.isEmpty()) {
            val alertTok = Regex("[A-Z0-9_]*ALERT_[A-Z_]+").find(howEnded)?.value
            if ("CERTIFICATE_REQUIRED" in howEnded) {
                log("← Пояснение: сервер закрыл соединение TLS alert «certificate_required» —")
                log("  для MASQUE нужен клиентский сертификат (mTLS). Сам HTTP/1.1 CONNECT без него")
                log("  сервер разбирать не стал. Допустимые CA — в строке CertificateRequest выше.")
            } else if (alertTok != null) {
                log("← Пояснение: сервер прислал TLS alert $alertTok — соединение закрыто на TLS-уровне,")
                log("  HTTP/1.1 CONNECT не разобран. Что именно не принято — см. попытку выше.")
            }
            return AttemptResult(when {
                "CERTIFICATE_REQUIRED" in howEnded ->
                    "TLS OK, но сервер требует клиентский сертификат (mTLS): TLS alert certificate_required, HTTP/1.1 CONNECT не разобран"
                alertTok != null ->
                    "TLS OK, сервер закрыл соединение алертом $alertTok на HTTP/1.1 CONNECT"
                howEnded.startsWith("EOF") ->
                    "TLS OK, сервер закрыл соединение без ответа (EOF) на HTTP/1.1 CONNECT"
                howEnded.startsWith("таймаут") ->
                    "TLS OK, HTTP/1.1 CONNECT: сервер не ответил ни байта за ${timeoutMs} мс"
                else -> "TLS OK, чтение ответа HTTP/1.1 оборвалось: $howEnded"
            }, data)
        }
        val head = String(data, Charsets.US_ASCII).replace("\r", "")
        head.split("\n").forEach { line -> log("  ← $line") }
        val firstLine = head.lineSequence().firstOrNull().orEmpty()
        return AttemptResult(if (firstLine.contains(" 200")) {
            "HTTP/1.1 CONNECT принят (200) — обычный CONNECT-туннель сервер устанавливает"
        } else {
            "HTTP/1.1 CONNECT не принят: ответ «$firstLine»"
        }, data)
    }

    /**
     * Одна QUIC-разведка: шлём Initial-пробу на [ip]:[port]/udp и ждём ответ до [timeoutMs].
     * Соединение не устанавливается — только смотрим, отвечает ли сервер и чем именно.
     * Возвращаем описание ответа («тишина…» — если нетронутая тишина вместо пакета).
     */
    private fun quicProbe(
        ip: String,
        port: Int,
        version: Int,
        payloadLen: Int,
        timeoutMs: Int,
        log: (String) -> Unit
    ): String {
        val random = java.security.SecureRandom()
        val dcid = ByteArray(8).also { random.nextBytes(it) }
        val scid = ByteArray(8).also { random.nextBytes(it) }
        val packet = quicInitialProbePacket(version, dcid, scid, payloadLen)
        log("→ QUIC Initial-проба: версия 0x${"%08x".format(version)}, ${packet.size} байт в $ip:$port/udp...")
        val socket = java.net.DatagramSocket()
        socket.soTimeout = timeoutMs
        val answer = try {
            val addr = InetAddress.getByName(ip)
            socket.send(java.net.DatagramPacket(packet, packet.size, addr, port))
            val buf = ByteArray(2048)
            val resp = java.net.DatagramPacket(buf, buf.size)
            socket.receive(resp)
            resp.data.copyOf(resp.length)
        } catch (e: java.net.SocketTimeoutException) {
            ByteArray(0)
        } catch (e: Exception) {
            log("← QUIC $ip: ошибка отправки/приёма ${e.javaClass.simpleName}: ${e.message}")
            ByteArray(0)
        } finally {
            runCatching { socket.close() }
        }
        val desc = if (answer.isEmpty()) "тишина за ${timeoutMs} мс" else describeQuicResponse(answer)
        log("← QUIC $ip:$port: $desc" +
            if (answer.isNotEmpty()) "; ответ hex=${hex(answer, 48)}" else "")
        return desc
    }

    // ------------------------------------------------------------ чтение/сертификат

    /**
     * Читаем до таймаута тишины / EOF / лимита. Возвращаем байты и человеческое объяснение,
     * чем кончилось чтение, — для журнала это важно не меньше самих байт.
     */
    private fun readUntilIdle(
        input: java.io.InputStream,
        timeoutMs: Int,
        maxBytes: Int = 65536,
        stopAtHeaderEnd: Boolean = false,
        stopOnRstStream: Boolean = false
    ): Pair<ByteArray, String> {
        val acc = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var how = "таймаут ${timeoutMs} мс без новых данных"
        while (acc.size() < maxBytes) {
            val n = try {
                input.read(buf)
            } catch (e: SocketTimeoutException) {
                how = "таймаут ${timeoutMs} мс без новых данных"
                break
            } catch (e: Exception) {
                // Сообщение BoringSSL многострочное и с адресами — для журнала сжимаем в одну строку.
                how = "ошибка чтения ${e.javaClass.simpleName}: ${e.message?.replace('\n', ' ')?.take(240)}"
                break
            }
            if (n == -1) {
                how = "EOF — сервер закрыл соединение"
                break
            }
            if (n == 0) continue
            acc.write(buf, 0, n)
            if (stopAtHeaderEnd && headerEndIndex(acc.toByteArray()) >= 0) {
                how = "заголовок получен полностью"
                break
            }
            if (stopOnRstStream && parseFrames(acc.toByteArray()).any { it.type == 3 }) {
                how = "сервер прислал RST_STREAM — поток закрыт, дальше не читаем"
                break
            }
        }
        return acc.toByteArray() to how
    }

    private fun headerEndIndex(data: ByteArray): Int {
        for (i in 0..data.size - 4) {
            if (data[i] == '\r'.code.toByte() && data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() && data[i + 3] == '\n'.code.toByte()
            ) return i
        }
        return -1
    }

    private fun negotiatedAlpn(ssl: SSLSocket): String = runCatching {
        val method = ssl.javaClass.getMethod("getApplicationProtocol")
        (method.invoke(ssl) as? String)?.takeIf { it.isNotEmpty() } ?: "(сервер не выбрал)"
    }.getOrDefault("(API недоступно)")

    /** Кто на другом конце: subject/issuer/срок и пин по SPKI (SHA-256 от SubjectPublicKeyInfo). */
    private fun certificateInfo(ssl: SSLSocket): String {
        val session = runCatching { ssl.session }.getOrNull() ?: return "(сессия TLS недоступна)"
        val leaf = runCatching { session.peerCertificates.firstOrNull() }.getOrNull() as? X509Certificate
            ?: return "(сертификат не получен)"
        val pin = hex(MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded))
        return "subject=${leaf.subjectX500Principal.name}, issuer=${leaf.issuerX500Principal.name}, " +
            "действителен до ${leaf.notAfter}, SPKI SHA-256 пин=$pin"
    }

    private fun elapsedMs(startNanos: Long): Long = (System.nanoTime() - startNanos) / 1_000_000

    private val TRUST_ALL = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    /**
     * KeyManager только для разведки: по умолчанию клиентский сертификат НЕ предъявляет,
     * а CertificateRequest сервера пишет в журнал — какие типы ключей и допустимые CA сервер
     * называет. Если передан одноразовый [chain]/[key] (доп. попытка после certificate_required) —
     * предъявляет их: смотрим, пустит ли эндпоинт дальше хоть с каким-то сертом.
     */
    private class LoggingKeyManager(
        private val log: (String) -> Unit,
        private val chain: Array<X509Certificate>? = null,
        private val key: PrivateKey? = null
    ) : X509ExtendedKeyManager() {
        private var reported = false

        private fun report(keyType: Array<out String>?, issuers: Array<out Principal>?) {
            if (reported) return
            reported = true
            val cas = issuers?.mapNotNull { principal ->
                (principal as? X509Certificate)?.subjectX500Principal?.name ?: principal.name
            }.orEmpty()
            log("← Сервер запросил клиентский сертификат (CertificateRequest): типы ключей=" +
                "${keyType?.joinToString() ?: "?"}, допустимые CA (${cas.size}): " +
                cas.take(6).joinToString(" | ").ifEmpty { "(список не прислал — принимает любой)" })
        }

        override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? {
            report(keyType, issuers)
            return if (chain != null) "probe" else null
        }

        override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?): String? {
            report(keyType, issuers)
            return if (chain != null) "probe" else null
        }

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? = if (alias == "probe") chain else null

        override fun getPrivateKey(alias: String?): PrivateKey? = if (alias == "probe") key else null

        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            if (chain != null) arrayOf("probe") else null

        override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null

        override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String? = null

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
    }

    // --------------------------------- одноразовое устройство (доп. попытки с сертом)

    internal class EnrolledDevice(
        val cert: ClientCert,
        val deviceId: String,
        val peerPubKeyB64: String?,
        /** IP эндпоинта этого устройства из enroll-ответа (config.peers[0].endpoint) — свой адрес. */
        val endpointIp: String? = null
    )

    /** Сохраняемое устройство строками: id / серт DER / ключ PKCS8 (Base64) / IP эндпоинта (опц.). */
    internal fun serializeDevice(device: EnrolledDevice): String = listOf(
        device.deviceId,
        Crypto.base64(device.cert.chain.first().encoded),
        Crypto.base64(device.cert.key.encoded),
        device.endpointIp ?: ""
    ).joinToString("\n")

    /** Обратная сборка устройства из [serializeDevice]; любая битость — null (зарегистрируем заново). */
    internal fun deserializeDevice(text: String): EnrolledDevice? {
        val parts = text.trim().split("\n").map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.size < 3) return null
        val decoder = java.util.Base64.getDecoder()
        val certDer = runCatching { decoder.decode(parts[1]) }.getOrNull() ?: return null
        val keyBytes = runCatching { decoder.decode(parts[2]) }.getOrNull() ?: return null
        val cert = runCatching {
            java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(java.io.ByteArrayInputStream(certDer)) as X509Certificate
        }.getOrNull() ?: return null
        val key = runCatching {
            java.security.KeyFactory.getInstance("EC")
                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(keyBytes))
        }.getOrNull() ?: return null
        val endpointIp = parts.getOrNull(3)?.takeIf {
            Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(it)
        }
        return EnrolledDevice(ClientCert(arrayOf(cert), key), parts[0], null, endpointIp)
    }

    /**
     * Одноразовое устройство для дополнительной MASQUE-пробы — тот же путь, что у открытого
     * клиента usque: POST /reg создаёт анонимный аккаунт Cloudflare, PATCH /reg/{id} с Bearer
     * прописывает в него EC-ключ этой проверки (key_type secp256r1, tunnel_type masque) и сразу
     * включает обслуживание устройства (warp_enabled=true — без него зарегистрированный ключ
     * сервер не обслуживает: замер Nova-Android, beta19).
     * Полевые журналы beta3–beta5: без серта эндпоинт закрывает соединение alert
     * `certificate_required`, а с незарегистрированным самоподписанным — `certificate_unknown`:
     * сервер сверяет публичный ключ клиентского серта с зарегистрированными устройствами
     * (CertificateRequest при этом не называет допустимых CA — цепочки он не проверяет).
     * Серты/ключи пользователя не участвуют; аккаунт одноразовый, только для разведки.
     *
     * Транспорт регистрации пробуем по порядку: сначала напрямик (при поднятом туннеле
     * сокеты приложения идут через него, и API достижим), если не прошла — фронтингом
     * несколькими кандидатами (IP+SNI фронтового домена, Host: api.cloudflareclient.com;
     * полевой журнал beta14: кандидат «IP API + чужой SNI» получил handshake failure —
     * такой SNI на том IP edge не обслуживает, поэтому IP берём домена фронтинга),
     * чтобы вся цепочка работала без основного туннеля: это и есть
     * сценарий «MASQUE как запасной путь, когда туннель мёртв».
     */
    internal fun registerThrowawayDevice(
        log: (String) -> Unit,
        timeoutMs: Int = 10000,
        tunnelUp: Boolean = false
    ): EnrolledDevice {
        var lastError: Exception? = null
        try {
            return registerOnce(log, timeoutMs, transport = null)
        } catch (e: Exception) {
            lastError = e
            log("→ Прямая регистрация не прошла (${e.javaClass.simpleName}: ${e.message});" +
                if (tunnelUp) " хотя туннель поднят — пробую фронтинг тем же путём." else "")
        }
        // Фронтинг-кандидаты по очереди (полевой журнал beta14: единственный кандидат
        // «IP API + SNI ivi.ru» получил handshake failure — такой SNI на том IP не обслуживается).
        // Классический приём: TLS к IP фронтового домена с его же SNI, Host — api.cloudflareclient.com.
        for ((ip, sni) in frontCandidates(log)) {
            if (lastError != null) log("→ Фронтинг-кандидат: IP=${ip.hostAddress} SNI=$sni Host=api.cloudflareclient.com")
            try {
                return registerOnce(log, timeoutMs, transport = ip to sni)
            } catch (e: Exception) {
                lastError = e
                log("→ Фронтинг ${ip.hostAddress} SNI=$sni не прошёл (${e.javaClass.simpleName}: ${e.message})")
            }
        }
        throw lastError ?: IllegalStateException("нет фронтинг-кандидатов (DNS не разрешил хосты)")
    }

    /** Пары (IP, SNI) для фронтинга регистрации — от самых вероятных к запасным. */
    private fun frontCandidates(log: (String) -> Unit): List<Pair<java.net.InetAddress, String>> {
        fun ipv4(host: String): java.net.InetAddress? =
            runCatching { java.net.InetAddress.getAllByName(host).firstOrNull { it is Inet4Address } }
                .onFailure { e ->
                    log("→ Фронтинг: DNS $host не разрешился (${e.javaClass.simpleName}: ${e.message})")
                }
                .getOrNull()
        val out = mutableListOf<Pair<java.net.InetAddress, String>>()
        val apiIp = ipv4("api.cloudflareclient.com")
        if (apiIp != null) out += apiIp to "one.one.one.one"
        ipv4(FRONT_SNI)?.let { out += it to FRONT_SNI }
        if (apiIp != null) out += apiIp to FRONT_SNI
        return out
    }

    private fun registerOnce(
        log: (String) -> Unit,
        timeoutMs: Int,
        transport: Pair<java.net.InetAddress, String>?
    ): EnrolledDevice {
        fun apiCall(method: String, path: String, json: String?, bearer: String?): Pair<Int, String> =
            if (transport != null) {
                cfApiFronted(method, path, json, bearer, timeoutMs, log, transport.first, transport.second)
            } else {
                cfApi(method, CF_API + path, json, bearer, timeoutMs)
            }
        val kp = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val random = java.security.SecureRandom()
        val wgRandom = ByteArray(32).also { random.nextBytes(it) }
        val serial = ByteArray(8).also { random.nextBytes(it) }
        val tos = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", java.util.Locale.US)
            .format(java.util.Date())
        val regBody = "{\"key\":\"" + Crypto.base64(wgRandom) + "\",\"install_id\":\"\",\"fcm_token\":\"\"," +
            "\"tos\":\"" + tos + "\",\"model\":\"PC\",\"serial_number\":\"" + hex(serial) + "\"," +
            "\"os_version\":\"\",\"key_type\":\"curve25519\",\"tunnel_type\":\"wireguard\",\"locale\":\"en_US\"}"
        log("→ POST $CF_API/reg" +
            (if (transport != null) " (фронтинг ${transport.first.hostAddress}, SNI=${transport.second})" else "") +
            " — одноразовый аккаунт для этой пробы...")
        val (code1, body1) = apiCall("POST", "/reg", regBody, bearer = null)
        if (code1 != 200) throw IllegalStateException("POST /reg ответил HTTP $code1: ${body1.take(220)}")
        val deviceId = jsonStringField(body1, "id")
            ?: throw IllegalStateException("в ответе /reg нет id: ${body1.take(220)}")
        val token = jsonStringField(body1, "token")
            ?: throw IllegalStateException("в ответе /reg нет token: ${body1.take(220)}")
        log("→ Одноразовый аккаунт создан (id=$deviceId, type=${jsonStringField(body1, "type") ?: "?"}, " +
            "warp_enabled=${jsonBoolField(body1, "warp_enabled")}); прописываю EC-ключ пробы...")
        // warp_enabled=true СРАЗУ в enroll: спека Nova-Android (замер 2026-08) показала, что без
        // этого поля enroll возвращает warp_enabled=false — устройство зарегистрировано, но НЕ
        // обслуживается (CONNECT-IP: молчание/RST/access_denied при живом TLS). Поле "warp":true
        // сервер молча игнорирует — работает именно warp_enabled.
        val enrollBody = "{\"key\":\"" + Crypto.base64(kp.public.encoded) + "\"," +
            "\"key_type\":\"secp256r1\",\"tunnel_type\":\"masque\",\"warp_enabled\":true}"
        val (code2, body2) = apiCall("PATCH", "/reg/$deviceId", enrollBody, bearer = token)
        if (code2 != 200) throw IllegalStateException("PATCH /reg/$deviceId ответил HTTP $code2: ${body2.take(220)}")
        val peerPubKeyB64 = jsonStringField(body2, "public_key")
        val warpAfterEnroll = jsonBoolField(body2, "warp_enabled")
        log("→ Ключ устройства прописан; warp_enabled после enroll=$warpAfterEnroll, " +
            "enabled=${jsonBoolField(body2, "enabled")}, ключ эндпоинта: ${peerPubKeyB64 ?: "(нет в ответе)"}")
        if (warpAfterEnroll != true) {
            log("→ warp_enabled не включён enroll'ом — отправляю отдельный PATCH {\"warp_enabled\":true}...")
            val (code3, body3) = apiCall("PATCH", "/reg/$deviceId", "{\"warp_enabled\":true}", bearer = token)
            log("→ Ответ на включение WARP: HTTP $code3, warp_enabled=${jsonBoolField(body3, "warp_enabled")}" +
                if (code3 == 200) "" else ": ${body3.take(160)}")
        }
        // Свой IP эндпоинта устройства (config.peers[0].endpoint.v4 вида "162.159.198.2:0"):
        // чужие/сканированные адреса этому аккаунту не выдавались и отвечают access_denied (Nova).
        val endpointIp = Regex("""v4"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3}):\d+""").find(body2)?.groupValues?.get(1)
        log("→ Эндпоинт устройства из enroll: ${endpointIp ?: "(не распарсился, будет $DEFAULT_IP)"}")
        val cert = ClientCert(
            arrayOf(selfSignedEcCertificate(kp,
                notAfterMs = System.currentTimeMillis() + 365L * 24 * 3600 * 1000)),
            kp.private
        )
        return EnrolledDevice(cert, deviceId, peerPubKeyB64, endpointIp)
    }

    /** HTTP к API регистрации: те же заголовки, что у официального Android-клиента. */
    private fun cfApi(method: String, url: String, json: String?, bearer: String?, timeoutMs: Int): Pair<Int, String> {
        val conn = (java.net.URL(url).openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("User-Agent", "WARP for Android")
            setRequestProperty("CF-Client-Version", "a-6.35-4471")
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            if (bearer != null) setRequestProperty("Authorization", "Bearer $bearer")
            if (json != null) {
                doOutput = true
                outputStream.use { it.write(json.toByteArray(Charsets.UTF_8)) }
            }
        }
        val code = conn.responseCode
        val text = (if (code in 200..299) conn.inputStream else conn.errorStream)
            ?.readBytes()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return code to text
    }

    /**
     * Регистрация фронтингом напрямик: TLS к IP api.cloudflareclient.com с SNI разрешённого
     * домена и HTTP/1.1-запрос с Host: api.cloudflareclient.com. Нужно там, где сам хост API
     * фильтруется (полевой журнал beta6: прямой POST — таймаут), а разрешённые домены проходят:
     * Cloudflare-edge роутит API по Host. Чистая разведка, trust-all (серт на IP+SNI чужой).
     */
    private fun cfApiFronted(
        method: String,
        path: String,
        json: String?,
        bearer: String?,
        timeoutMs: Int,
        log: (String) -> Unit,
        ip: java.net.InetAddress,
        sni: String
    ): Pair<Int, String> {
        val host = "api.cloudflareclient.com"
        log("→ Фронтинг: подключаюсь к ${ip.hostAddress}:$DEFAULT_PORT с SNI=$sni (Host: $host)...")
        val plain = Socket()
        plain.connect(InetSocketAddress(ip, DEFAULT_PORT), timeoutMs)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(TRUST_ALL), null)
        val ssl = ctx.socketFactory.createSocket(plain, sni, DEFAULT_PORT, true) as SSLSocket
        runCatching {
            val params = ssl.sslParameters
            params.serverNames = listOf(SNIHostName(sni))
            params.applicationProtocols = arrayOf("http/1.1")
            params.endpointIdentificationAlgorithm = null
            ssl.sslParameters = params
        }
        ssl.soTimeout = timeoutMs
        ssl.startHandshake()
        log("→ Фронтинг: TLS до ${ip.hostAddress}:443 с SNI=$sni OK (${certificateInfo(ssl)})")
        val body = json?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
        val head = buildString {
            append("$method $path HTTP/1.1\r\n")
            append("Host: $host\r\n")
            append("User-Agent: WARP for Android\r\n")
            append("CF-Client-Version: a-6.35-4471\r\n")
            append("Content-Type: application/json; charset=UTF-8\r\n")
            if (bearer != null) append("Authorization: Bearer $bearer\r\n")
            append("Content-Length: ${body.size}\r\n")
            append("Connection: close\r\n\r\n")
        }
        val out = ssl.outputStream
        out.write(head.toByteArray(Charsets.US_ASCII))
        out.write(body)
        out.flush()
        val acc = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (true) {
            val n = ssl.inputStream.read(buf)
            if (n == -1) break
            acc.write(buf, 0, n)
            if (acc.size() > 1_000_000) break
        }
        runCatching { ssl.close() }
        val text = String(acc.toByteArray(), Charsets.UTF_8)
        val headerEnd = text.indexOf("\r\n\r\n").let { if (it >= 0) it + 4 else -1 }
        val statusLine = text.lineSequence().firstOrNull().orEmpty()
        val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
        log("→ Фронтинг: ответ HTTP $code, заголовок: ${statusLine.take(120)}")
        var respBody = if (headerEnd in 0..text.length) text.substring(headerEnd) else ""
        if (text.contains("Transfer-Encoding: chunked", ignoreCase = true)) {
            respBody = dechunk(respBody)
        }
        return code to respBody
    }

    /** Минимальный разбор chunked тела — только для ответа фронтинг-API. */
    private fun dechunk(s: String): String {
        val out = StringBuilder()
        var i = 0
        while (i < s.length) {
            val lineEnd = s.indexOf("\r\n", i)
            if (lineEnd < 0) break
            val size = s.substring(i, lineEnd).trim().toIntOrNull(16) ?: break
            if (size == 0) break
            val start = lineEnd + 2
            if (start + size > s.length) break
            out.append(s, start, start + size)
            i = start + size + 2
        }
        return out.toString()
    }

    /** Грубое извлечение строкового поля из JSON ответа API — для разведки достаточно. */
    private fun jsonStringField(body: String, field: String): String? =
        Regex("\"" + Regex.escape(field) + "\"\\s*:\\s*\"([^\"]*)\"").find(body)?.groupValues?.get(1)

    /** Булево поле JSON простым поиском (для warp_enabled/enabled в ответах регистрации). */
    internal fun jsonBoolField(body: String, field: String): Boolean? =
        Regex("\"" + Regex.escape(field) + "\"\\s*:\\s*(true|false)").find(body)
            ?.groupValues?.get(1)?.let { it == "true" }

    /**
     * Клиентский серт пробы: самоподписанный EC по шаблону настоящего клиента (usque
     * GenerateCert — serial 0, срок сейчас..+сутки, подпись своим же EC-ключом устройства).
     * Единственная вольность: вместо пустого subject у usque ставим CN=wily-probe — пустой
     * issuer DN не парсится JVM CertificateFactory (CI selftest), а серверу важна пара
     * (серт, ключ): публичный ключ из серта он сверяет с зарегистрированными устройствами.
     */
    internal fun selfSignedEcCertificate(
        keyPair: java.security.KeyPair,
        notBeforeMs: Long = System.currentTimeMillis(),
        notAfterMs: Long = System.currentTimeMillis() + 24L * 3600 * 1000
    ): X509Certificate {
        // ecdsa-with-SHA256 ::= SEQUENCE { OID 1.2.840.10045.4.3.2 } (параметров нет)
        fun algId() = derSeq(
            derTlv(0x06, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02))
        )
        fun name() = derSeq(
            derTlv(
                0x31,
                derSeq(derTlv(0x06, byteArrayOf(0x55, 0x04, 0x03)), derTlv(0x0C, "wily-probe".toByteArray(Charsets.UTF_8)))
            )
        )
        fun utc(ms: Long): ByteArray {
            val fmt = java.text.SimpleDateFormat("yyMMddHHmmss'Z'", java.util.Locale.US)
            fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
            return derTlv(0x17, fmt.format(java.util.Date(ms)).toByteArray(Charsets.US_ASCII))
        }
        val tbs = derSeq(
            derTlv(0xA0, derTlv(0x02, byteArrayOf(2))),          // version = v3
            derTlv(0x02, byteArrayOf(0)),                         // serial = 0
            algId(),                                              // signature algorithm
            name(),                                               // issuer (= subject, самоподписанный)
            derSeq(utc(notBeforeMs), utc(notAfterMs)),            // validity
            name(),                                               // subject
            keyPair.public.encoded                                // subjectPublicKeyInfo (уже DER)
        )
        val sig = java.security.Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private)
            update(tbs)
            sign()
        }
        val der = derSeq(tbs, algId(), derTlv(0x03, byteArrayOf(0) + sig))
        return java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(java.io.ByteArrayInputStream(der)) as X509Certificate
    }

    private fun derLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
        len < 0x10000 -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
        else -> byteArrayOf(0x83.toByte(), (len shr 16).toByte(), (len shr 8).toByte(), len.toByte())
    }

    private fun derTlv(tag: Int, content: ByteArray): ByteArray =
        byteArrayOf(tag.toByte()) + derLength(content.size) + content

    private fun derSeq(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        parts.forEach { out.write(it) }
        return derTlv(0x30, out.toByteArray())
    }

    // ------------------------------------------------------------ QUIC-разведка (чистые помощники)

    /** Varint QUIC (RFC 9000 §16): 1/2/4/8 байт по старшим битам первого байта. */
    fun quicVarint(value: Long): ByteArray {
        require(value >= 0) { "quic varint must be >= 0" }
        return when {
            value < 64 -> byteArrayOf(value.toByte())
            value < 16384 -> byteArrayOf(
                ((value shr 8) or 0x40).toByte(), (value and 0xFF).toByte()
            )
            value < 1073741824L -> byteArrayOf(
                ((value shr 24) or 0x80).toByte(),
                ((value shr 16) and 0xFF).toByte(),
                ((value shr 8) and 0xFF).toByte(),
                (value and 0xFF).toByte()
            )
            else -> byteArrayOf(
                ((value shr 56) or 0xC0).toByte(),
                ((value shr 48) and 0xFF).toByte(),
                ((value shr 40) and 0xFF).toByte(),
                ((value shr 32) and 0xFF).toByte(),
                ((value shr 24) and 0xFF).toByte(),
                ((value shr 16) and 0xFF).toByte(),
                ((value shr 8) and 0xFF).toByte(),
                (value and 0xFF).toByte()
            )
        }
    }

    /**
     * Пакет QUIC Initial для разведки: long header (0xC0), версия [version], DCID/SCID заданной
     * длины, пустой Token, Length, Packet Number = 0 (1 байт) и [payloadLen] нулевых байт payload.
     * Криптографически он невалиден — и не должен: с битой версией сервер отвечает plaintext
     * VersionNegotiation, с версией 1 — как минимум Retry/тишиной по своей логике защиты адреса.
     */
    fun quicInitialProbePacket(version: Int, dcid: ByteArray, scid: ByteArray, payloadLen: Int): ByteArray {
        val lengthValue = 1L + payloadLen // Packet Number (1 байт) + payload
        val out = ByteArrayOutputStream()
        out.write(0xC0)
        out.write((version ushr 24) and 0xFF)
        out.write((version ushr 16) and 0xFF)
        out.write((version ushr 8) and 0xFF)
        out.write(version and 0xFF)
        out.write(dcid.size)
        out.write(dcid)
        out.write(scid.size)
        out.write(scid)
        out.write(quicVarint(0)) // Token Length = 0
        out.write(quicVarint(lengthValue))
        out.write(0) // Packet Number = 0
        out.write(ByteArray(payloadLen))
        return out.toByteArray()
    }

    /** Человекочитаемое описание ответа QUIC-сервера (или его отсутствия) — для журнала и SelfCheck. */
    fun describeQuicResponse(data: ByteArray): String {
        if (data.isEmpty()) return "пусто"
        val b0 = data[0].toInt() and 0xFF
        if (b0 and 0x80 == 0) return "короткий заголовок (1-RTT), ${data.size} байт"
        if (data.size < 5) return "обрезанный long-header, ${data.size} байт"
        val version = ((data[1].toInt() and 0xFF) shl 24) or ((data[2].toInt() and 0xFF) shl 16) or
            ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        if (version == 0) {
            var off = 5
            if (off >= data.size) return "VersionNegotiation (обрезан)"
            val dcidLen = data[off].toInt() and 0xFF
            off += 1 + dcidLen
            if (off >= data.size) return "VersionNegotiation (обрезан)"
            val scidLen = data[off].toInt() and 0xFF
            off += 1 + scidLen
            val versions = mutableListOf<String>()
            while (off + 4 <= data.size) {
                val v = ((data[off].toInt() and 0xFF) shl 24) or ((data[off + 1].toInt() and 0xFF) shl 16) or
                    ((data[off + 2].toInt() and 0xFF) shl 8) or (data[off + 3].toInt() and 0xFF)
                versions += "0x%08x".format(v)
                off += 4
            }
            return "VersionNegotiation — версии сервера: ${versions.joinToString(", ")}"
        }
        val type = (b0 shr 4) and 0x3
        val typeName = when (type) {
            0 -> "Initial"
            1 -> "0-RTT"
            2 -> "Handshake"
            else -> "Retry"
        }
        return "long-header $typeName (version 0x%08x), ${data.size} байт".format(version)
    }

    // ------------------------------------------------------------ HTTP/2 и HPACK (чистые помощники)

    /** Точное клиентское преамбула HTTP/2 (24 байта). */
    fun http2ClientPreface(): ByteArray = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII)

    /** Кадр HTTP/2: 9-байтовый заголовок + payload. */
    fun frame(type: Int, flags: Int, streamId: Int, payload: ByteArray): ByteArray {
        val out = ByteArray(9 + payload.size)
        out[0] = ((payload.size shr 16) and 0xFF).toByte()
        out[1] = ((payload.size shr 8) and 0xFF).toByte()
        out[2] = (payload.size and 0xFF).toByte()
        out[3] = type.toByte()
        out[4] = flags.toByte()
        val sid = streamId and 0x7FFFFFFF
        out[5] = ((sid shr 24) and 0xFF).toByte()
        out[6] = ((sid shr 16) and 0xFF).toByte()
        out[7] = ((sid shr 8) and 0xFF).toByte()
        out[8] = (sid and 0xFF).toByte()
        payload.copyInto(out, 9)
        return out
    }

    class FrameInfo(val type: Int, val flags: Int, val streamId: Int, val payload: ByteArray) {
        val typeName: String
            get() = when (type) {
                0 -> "DATA"
                1 -> "HEADERS"
                2 -> "PRIORITY"
                3 -> "RST_STREAM"
                4 -> "SETTINGS"
                5 -> "PUSH_PROMISE"
                6 -> "PING"
                7 -> "GOAWAY"
                8 -> "WINDOW_UPDATE"
                9 -> "CONTINUATION"
                else -> "UNKNOWN(0x${type.toString(16)})"
            }
    }

    /** Сколько байт занимают целые кадры от начала потока (хвост меньше кадра не считаем). */
    fun consumedBytes(data: ByteArray): Int {
        var offset = 0
        while (data.size - offset >= 9) {
            val len = ((data[offset].toInt() and 0xFF) shl 16) or
                ((data[offset + 1].toInt() and 0xFF) shl 8) or
                (data[offset + 2].toInt() and 0xFF)
            if (data.size - offset < 9 + len) break
            offset += 9 + len
        }
        return offset
    }

    /** Разобрать поток на целые кадры; неполный хвост молча отбрасывается (размер — [consumedBytes]). */
    fun parseFrames(data: ByteArray): List<FrameInfo> {
        val frames = mutableListOf<FrameInfo>()
        var offset = 0
        while (data.size - offset >= 9) {
            val len = ((data[offset].toInt() and 0xFF) shl 16) or
                ((data[offset + 1].toInt() and 0xFF) shl 8) or
                (data[offset + 2].toInt() and 0xFF)
            if (data.size - offset < 9 + len) break
            val type = data[offset + 3].toInt() and 0xFF
            val flags = data[offset + 4].toInt() and 0xFF
            val sid = ((data[offset + 5].toInt() and 0xFF) shl 24) or
                ((data[offset + 6].toInt() and 0xFF) shl 16) or
                ((data[offset + 7].toInt() and 0xFF) shl 8) or
                (data[offset + 8].toInt() and 0xFF)
            val payload = data.copyOfRange(offset + 9, offset + 9 + len)
            frames += FrameInfo(type, flags, sid and 0x7FFFFFFF, payload)
            offset += 9 + len
        }
        return frames
    }

    /**
     * Заголовки extended CONNECT для CONNECT-UDP (RFC 9298 поверх RFC 9220) одним блоком:
     * все поля — literal without indexing с новым именем и сырыми (не Huffman) строками,
     * чтобы журнальный hex был читаемым и серверу не нужна была динамика.
     */
    /**
     * HEADERS extended CONNECT в стиле Go-транспорта: :method CONNECT (индекс 8), :scheme https
     * (индекс 7) и :path / (индекс 4) — индексированные поля статической таблицы, остальное
     * (включая :protocol, если задан) — literal without indexing новым именем.
     */
    /**
     * HEADERS как в старой реализации MASQUE-WARP (beta4-10.x, ветка arena/bcd7c42b):
     * порядок :method → :authority → :path → :scheme, дальше обычные заголовки
     * (cf-connect-proto/pq-enabled), псевдо-заголовка :protocol НЕТ в принципе —
     * сигнал CONNECT-IP несёт cf-connect-proto. Кодирование полей — обычный literal
     * without indexing (валидный HPACK; серверу важна семантика, не форма строки).
     */
    fun buildLegacyMasqueHeaders(
        authority: String,
        extraHeaders: List<Pair<String, String>> = emptyList()
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(hpackLiteralWithoutIndexing(":method", "CONNECT"))
        out.write(hpackLiteralWithoutIndexing(":authority", authority))
        out.write(hpackLiteralWithoutIndexing(":path", "/"))
        out.write(hpackLiteralWithoutIndexing(":scheme", "https"))
        extraHeaders.forEach { (name, value) -> out.write(hpackLiteralWithoutIndexing(name, value)) }
        return out.toByteArray()
    }

    fun buildConnectIndexedHeaders(
        authority: String,
        protocol: String = "connect-udp",
        extraHeaders: List<Pair<String, String>> = emptyList()
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x88) // индексированное поле 8: :method = CONNECT
        out.write(0x87) // индексированное поле 7: :scheme = https
        out.write(0x84) // индексированное поле 4: :path = /
        if (protocol.isNotEmpty()) out.write(hpackLiteralWithoutIndexing(":protocol", protocol))
        out.write(hpackLiteralWithoutIndexing(":authority", authority))
        extraHeaders.forEach { (name, value) -> out.write(hpackLiteralWithoutIndexing(name, value)) }
        return out.toByteArray()
    }

    /** Полный набор клиентских SETTINGS как у Go http2-транспорта (6 записей, включая 0x8=1). */
    fun fullGoSettingsPayload(): ByteArray {
        val entries = listOf(1 to 4096, 3 to 250, 4 to 1048576, 5 to 16384, 6 to 1048576, 8 to 1)
        val out = ByteArrayOutputStream()
        for ((id, value) in entries) {
            out.write((id shr 8) and 0xFF)
            out.write(id and 0xFF)
            out.write((value shr 24) and 0xFF)
            out.write((value shr 16) and 0xFF)
            out.write((value shr 8) and 0xFF)
            out.write(value and 0xFF)
        }
        return out.toByteArray()
    }

    /** Статическая таблица HPACK: индексы 8..14 — :status 200/204/206/304/400/404/500. */
    private val STATUS_INDEX = mapOf(
        8 to 200, 9 to 204, 10 to 206, 11 to 304, 12 to 400, 13 to 404, 14 to 500
    )

    /**
     * :status из HEADERS-пейлоада ответа: пробегаем поля HPACK до :status — индексированное
     * поле и literal с именем-индексом 8 (значение — сырая строка; Huffman не декодируем:
     * статус сервера шлют именно индексированным). Динамическую таблицу не ведём — для
     * разведки достаточно первого :status в блоке.
     */
    fun hpackStatus(payload: ByteArray): Int? {
        if (payload.isEmpty()) return null
        var pos = 0
        fun readInteger(prefixBits: Int): Int? {
            if (pos >= payload.size) return null
            val mask = (1 shl prefixBits) - 1
            var value = payload[pos].toInt() and mask
            pos++
            if (value < mask) return value
            var shift = 0
            while (pos < payload.size) {
                val b = payload[pos].toInt() and 0xFF
                pos++
                value += (b and 0x7F) shl shift
                shift += 7
                if (b and 0x80 == 0) return value
                if (shift > 28) return null
            }
            return null
        }
        fun readString(): String? {
            if (pos >= payload.size) return null
            val huffman = payload[pos].toInt() and 0x80 != 0
            val len = readInteger(7) ?: return null
            if (huffman) {
                pos += len
                return null
            }
            if (pos + len > payload.size) return null
            val text = String(payload, pos, len, Charsets.US_ASCII)
            pos += len
            return text
        }
        var guard = 0
        while (pos < payload.size && guard++ < 32) {
            val b0 = payload[pos].toInt() and 0xFF
            when {
                b0 and 0x80 != 0 -> {
                    val idx = readInteger(7) ?: return null
                    STATUS_INDEX[idx]?.let { return it }
                }
                b0 and 0xC0 == 0x40 -> {
                    val nameIdx = readInteger(6) ?: return null
                    if (nameIdx == 8) {
                        val v = readString() ?: return null
                        return v.toIntOrNull()
                    }
                    if (nameIdx == 0) {
                        val name = readString() ?: return null
                        val v = readString() ?: return null
                        if (name == ":status") return v.toIntOrNull()
                    } else {
                        readString() ?: return null
                    }
                }
                b0 and 0xE0 == 0x20 -> return null // dynamic table size update — дальше не ищем
                else -> {
                    val nameIdx = readInteger(4) ?: return null
                    if (nameIdx == 8) {
                        val v = readString() ?: return null
                        return v.toIntOrNull()
                    }
                    if (nameIdx == 0) {
                        val name = readString() ?: return null
                        val v = readString() ?: return null
                        if (name == ":status") return v.toIntOrNull()
                    } else {
                        readString() ?: return null
                    }
                }
            }
        }
        return null
    }

    fun buildConnectUdpHeaders(
        authority: String,
        protocol: String = "connect-udp",
        extraHeaders: List<Pair<String, String>> = emptyList()
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(hpackLiteralWithoutIndexing(":method", "CONNECT"))
        if (protocol.isNotEmpty()) out.write(hpackLiteralWithoutIndexing(":protocol", protocol))
        out.write(hpackLiteralWithoutIndexing(":scheme", "https"))
        out.write(hpackLiteralWithoutIndexing(":authority", authority))
        out.write(hpackLiteralWithoutIndexing(":path", "/"))
        extraHeaders.forEach { (name, value) -> out.write(hpackLiteralWithoutIndexing(name, value)) }
        return out.toByteArray()
    }

    fun hpackLiteralWithoutIndexing(name: String, value: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x00) // 0000 + индекс имени 0 => имя задаётся строкой ниже
        out.write(hpackString(name))
        out.write(hpackString(value))
        return out.toByteArray()
    }

    /** HPACK-строка без Huffman (H=0): префикс-длина (7 бит) + сырые байты UTF-8. */
    fun hpackString(value: String): ByteArray {
        val bytes = value.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(encodeHpackInteger(bytes.size, prefixBits = 7))
        out.write(bytes)
        return out.toByteArray()
    }

    /** Целое число HPACK (RFC 7541 §5.1) с заданной шириной префикса. */
    fun encodeHpackInteger(value: Int, prefixBits: Int): ByteArray {
        require(prefixBits in 1..7) { "prefixBits must be 1..7" }
        val maxPrefix = (1 shl prefixBits) - 1
        val out = ByteArrayOutputStream()
        if (value < maxPrefix) {
            out.write(value)
            return out.toByteArray()
        }
        out.write(maxPrefix)
        var rest = value - maxPrefix
        while (rest >= 128) {
            out.write((rest % 128) + 128)
            rest /= 128
        }
        out.write(rest)
        return out.toByteArray()
    }

    /** Шестнадцатеричный дамп для журнала с обрезкой хвоста («…(+N байт)»). */
    fun hex(data: ByteArray, maxBytes: Int = data.size): String {
        val digits = "0123456789abcdef"
        val shown = minOf(data.size, maxBytes.coerceAtLeast(0))
        val sb = StringBuilder(shown * 2 + 24)
        for (i in 0 until shown) {
            val v = data[i].toInt() and 0xFF
            sb.append(digits[v ushr 4]).append(digits[v and 0xF])
        }
        if (data.size > shown) sb.append("…(+").append(data.size - shown).append(" байт)")
        return sb.toString()
    }

    /** Печатные ASCII-прогоны из бинаря — то, что человек сможет прочитать в журнальном hex. */
    fun printableRuns(data: ByteArray, minRun: Int = 4): String {
        val result = StringBuilder()
        val current = StringBuilder()
        fun flush() {
            if (current.length >= minRun) {
                if (result.isNotEmpty()) result.append(" | ")
                result.append('"').append(current).append('"')
            }
            current.setLength(0)
        }
        for (b in data) {
            val v = b.toInt() and 0xFF
            if (v in 32..126) current.append(v.toChar()) else flush()
        }
        flush()
        return result.toString()
    }
}
