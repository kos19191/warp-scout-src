package dev.warpscout.core.net

import java.io.ByteArrayOutputStream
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
 * Если сервер закрыл попытки требованием клиентского сертификата (alert из полевых журналов
 * beta3/beta4), добавляется четвёртая попытка — та же первая, но с одноразовым
 * самоподписанным клиентским сертом: пустит ли дальше и что ответит на уровне HTTP.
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

    /** Одна попытка разведки. [alpn] — что просим в ClientHello: `h2` или `http/1.1`. */
    data class Target(val ip: String, val port: Int, val sni: String, val alpn: String)

    /** Подсети MASQUE Cloudflare — те же, что уже используются пулом и whitelist-режимом. */
    const val DEFAULT_IP = "162.159.198.2"
    const val DEFAULT_PORT = 443

    /** Родной SNI MASQUE-эндпоинта Cloudflare (контрольная попытка). */
    const val CONTROL_SNI = "engage.cloudflareclient.com"

    /** Разрешённый домен для попытки фронтинга (SNI не родной, IP — тот же MASQUE). */
    const val FRONT_SNI = "ivi.ru"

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
        /** Короткий вердикт одной строкой для экрана (не только журнал) — что в итоге с подключением. */
        onResult: (String) -> Unit = {}
    ) {
        log("=== MASQUE-ПРОБНИК (эксперимент) ===")
        log("Цель: проверить, принимает ли MASQUE-эндпоинт Cloudflare $DEFAULT_IP:$DEFAULT_PORT")
        log("TLS с нашим SNI и HTTP CONNECT. Аккаунт и ключи НЕ используются и не отправляются:")
        log("только TCP/TLS/HTTP-разведка. Дальше по каждой попытке: → ушло / ← пришло / итог.")
        log("Если сервер попросит клиентский сертификат, будет отдельная попытка с одноразовым")
        log("самоподписанным сертом, сгенерированным на устройстве только для этой проверки.")
        val summaries = mutableListOf<String>()

        fun attemptOnce(label: String, target: Target, cert: ClientCert?): String {
            log("")
            log("$label → ЦЕЛЬ ${target.ip}:${target.port}, SNI=${target.sni}, ALPN=${target.alpn}" +
                if (cert != null) " (+ клиентский серт)" else "")
            if (isCancelled()) {
                log("$label → прервано до старта попытки")
                return "не пробовали (прервано)"
            }
            val summary = try {
                probeOne(target, timeoutMs, { line -> log("$label $line") }, cert)
            } catch (e: Exception) {
                "необработанная ошибка разведки: ${e.javaClass.simpleName}: ${e.message}"
            }
            log("$label → ИТОГ попытки: $summary")
            return summary
        }

        targets.forEachIndexed { index, target ->
            val label = "[${index + 1}/${targets.size}]"
            val summary = attemptOnce(label, target, cert = null)
            summaries += "$label ${target.ip}:${target.port} SNI=${target.sni} ALPN=${target.alpn} — $summary"
        }

        // Сервер закрыл обычные попытки требованием клиентского серта (полевые журналы
        // beta3/beta4): пробуем ещё раз с одноразовым самоподписанным сертом — пройдёт ли
        // TLS дальше и что сервер ответит на уровне HTTP. Серты аккаунта не трогаем.
        var certSummary: String? = null
        if (summaries.any { "certificate_required" in it }) {
            log("")
            log("=== ДОП. ПОПЫТКА С КЛИЕНТСКИМ СЕРТОМ ===")
            log("Сервер требует клиентский сертификат (mTLS). Генерирую одноразовый самоподписанный")
            log("сертификат на устройстве (RSA-2048, только для этой разведки) и повторяю первую")
            log("HTTP/2 попытку уже с ним — смотрим, пустит ли сервер дальше и что ответит.")
            val generated = runCatching { generateClientCert() }
            val certTarget = targets.firstOrNull { it.alpn == "h2" }
            if (generated.isSuccess && certTarget != null) {
                val label = "[${targets.size + 1}/${targets.size + 1}]"
                val summary = attemptOnce(label, certTarget, generated.getOrThrow())
                certSummary = summary
                summaries += "$label ${certTarget.ip}:${certTarget.port} SNI=${certTarget.sni} ALPN=${certTarget.alpn} " +
                    "(с самоподписанным клиентским сертом) — $summary"
            } else {
                log("→ Сгенерировать клиентский серт не удалось: ${generated.exceptionOrNull()}; дополнительная попытка пропущена")
            }
        }

        log("")
        log("=== ИТОГ MASQUE-ПРОБНИКА ===")
        summaries.forEach { log("• $it") }
        val certRequired = summaries.any { "certificate_required" in it }
        val certAlert = certSummary?.let { Regex("TLSV1_ALERT_[A-Z_]+").find(it)?.value }
        val verdict = when {
            certSummary != null && "HEADERS-ответ на CONNECT-UDP есть" in certSummary ->
                "MASQUE: с клиентским сертом сервер пустил дальше и ответил по HTTP/2 — детали в журнале"
            certSummary != null ->
                "MASQUE: с самоподписанным клиентским сертом не подключается" +
                    (certAlert?.let { " (сервер: $it)" } ?: "") +
                    " — настоящий канал требует серт регистрации аккаунта; детали — в журнале"
            certRequired ->
                "MASQUE: НЕ подключается — сервер требует клиентский сертификат (mTLS). " +
                    "TCP/TLS и SNI проходят, но без клиентского серта аккаунта дальше нельзя; детали — в журнале"
            summaries.any { "HEADERS-ответ на CONNECT-UDP есть" in it } ->
                "MASQUE: сервер отвечает по HTTP/2 (HEADERS-ответ есть) — следующий шаг: CONNECT-UDP датаграммы"
            summaries.any { "принят (200)" in it } ->
                "MASQUE: HTTP/1.1 CONNECT принят сервером (200) — обычный CONNECT канал возможен"
            else ->
                "MASQUE: подключиться не удалось — см. причины попыток выше в журнале"
        }
        log("ВЕРДИКТ: $verdict")
        when {
            certSummary != null && "HEADERS-ответ на CONNECT-UDP есть" in certSummary -> {
                log("Главный вывод: сервер принял одноразовый самоподписанный клиентский серт на уровне TLS")
                log("и ответил кадрами HTTP/2. Дальше по журналу: :status ответа и формат CONNECT-UDP")
                log("датаграмм; для настоящего трафика всё равно понадобится регистрация MASQUE-аккаунта.")
            }
            certSummary != null -> {
                log("Главный вывод: сервер не пустил дальше даже с предъявленным клиентским сертом" +
                    (certAlert?.let { " (alert $it)" } ?: "") + ".")
                log("CertificateRequest выше называл типы ключей EC/RSA и пустой список CA — на уровне TLS")
                log("годится любой серт, но MASQUE-эндпоинт, судя по реакции, ждёт серт именно регистрации")
                log("аккаунта. Следующий шаг: регистрация MASQUE-аккаунта и клиентский серт от Cloudflare,")
                log("затем повтор этой же разведки уже с ним.")
            }
            certRequired -> {
                log("Главный вывод: TCP и TLS до MASQUE-эндпоинта доходят при любом SNI (сервер отдаёт")
                log("один и тот же сертификат masque.cloudflareclient.com), ALPN выбирается, но затем")
                log("сервер требует клиентский сертификат. Следующий шаг: регистрация MASQUE-аккаунта и")
                log("получение клиентского сертификата (допустимые CA — в строке CertificateRequest выше),")
                log("затем повтор этой же разведки уже с клиентским сертом.")
            }
            else -> {
                log("Следующий шаг доработки: по кадрам/hex выше определить :status HEADERS-ответа")
                log("и формат CONNECT-UDP датаграмм — от этого зависит конструкция настоящего канала.")
            }
        }
        onResult(verdict)
    }

    // ------------------------------------------------------------ одна попытка

    private class TlsConnect(val ssl: SSLSocket?, val tcpFailed: Boolean)

    /** Одноразовый клиентский серт для дополнительной попытки (см. [generateClientCert]). */
    internal class ClientCert(val chain: Array<X509Certificate>, val key: PrivateKey)

    private fun probeOne(target: Target, timeoutMs: Int, log: (String) -> Unit, clientCert: ClientCert? = null): String {
        if (clientCert != null) {
            log("→ Предъявляю одноразовый самоподписанный клиентский серт (разведка; ключи аккаунта не используются)")
        }
        var attempt = connectTls(target, timeoutMs, trustAll = false, log, clientCert)
        if (attempt.ssl == null && !attempt.tcpFailed) {
            log("→ TLS с системным доверием не вышел; повторяю ТОЛЬКО для разведки серта")
            log("  с trust-all (для настоящего канала так нельзя, результат помечен ниже)")
            attempt = connectTls(target, timeoutMs, trustAll = true, log, clientCert)
            if (attempt.ssl != null) {
                log("← ВНИМАНИЕ: соединение поднялось лишь с trust-all — системному хранилищу")
                log("  сертификат не доверен; его пин (выше) — кандидат на будущий пиннинг, сверять вручную")
            }
        }
        val ssl = attempt.ssl
            ?: return if (attempt.tcpFailed) "TCP не подключился (см. причину выше)"
            else "TLS не состоялся даже с trust-all (см. причину выше)"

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
            log("← Сертификат сервера: ${certificateInfo(ssl)}")
        } catch (e: Exception) {
            log("← TLS НЕ удался (${if (trustAll) "trust-all" else "системное доверие"}): " +
                "${e.javaClass.simpleName}: ${e.message}")
            runCatching { ssl.close() }
            return TlsConnect(null, tcpFailed = false)
        }
        return TlsConnect(ssl, tcpFailed = false)
    }

    /** После TLS(h2): HTTP/2 preface + пустой SETTINGS + HEADERS extended CONNECT; читаем ответ кадрами. */
    private fun probeH2(ssl: SSLSocket, target: Target, timeoutMs: Int, log: (String) -> Unit): String {
        val authority = "${target.sni}:${target.port}"
        val headersPayload = buildConnectUdpHeaders(authority)
        val request = http2ClientPreface() +
            frame(type = 4, flags = 0, streamId = 0, payload = ByteArray(0)) +
            frame(type = 1, flags = 0x4, streamId = 1, payload = headersPayload)
        log("→ УШЛО (HTTP/2, ${request.size} байт): preface «PRI * HTTP/2.0» (24 байта) + SETTINGS " +
            "(пустой) + HEADERS stream=1: :method=CONNECT, :protocol=connect-udp, :scheme=https, " +
            ":authority=$authority, :path=/")
        log("→ HEADERS payload (HPACK, hex): ${hex(headersPayload, 192)}")
        val io = ssl.outputStream
        io.write(request)
        io.flush()
        log("→ Записано в сокет; жду ответ сервера до ${timeoutMs} мс...")

        val readStart = System.nanoTime()
        val (data, howEnded) = readUntilIdle(ssl.inputStream, timeoutMs)
        log("← ПРИШЛО: ${data.size} байт за ${elapsedMs(readStart)} мс (конец чтения: $howEnded)")
        if (data.isEmpty()) {
            if ("CERTIFICATE_REQUIRED" in howEnded) {
                log("← Пояснение: сервер закрыл соединение TLS alert «certificate_required» —")
                log("  для MASQUE нужен клиентский сертификат (mTLS). Сам HTTP/2 запрос без него")
                log("  сервер разбирать не стал. Допустимые CA — в строке CertificateRequest выше.")
            }
            return when {
                "CERTIFICATE_REQUIRED" in howEnded ->
                    "TLS OK, но сервер требует клиентский сертификат (mTLS): TLS alert certificate_required, HTTP/2 HEADERS не разобран"
                howEnded.startsWith("EOF") ->
                    "TLS OK, сервер закрыл соединение без ответа (EOF) на HTTP/2 HEADERS"
                howEnded.startsWith("таймаут") ->
                    "TLS OK, HTTP/2: сервер не ответил ни байта за ${timeoutMs} мс по HEADERS CONNECT-UDP"
                else -> "TLS OK, чтение HTTP/2 ответа оборвалось: $howEnded"
            }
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
        return if (headersSeen) {
            "TLS OK (ALPN=${negotiatedAlpn(ssl)}), сервер ответил HTTP/2 кадрами $names — " +
                "HEADERS-ответ на CONNECT-UDP есть, нужен разбор :status (см. hex выше)"
        } else {
            "TLS OK (ALPN=${negotiatedAlpn(ssl)}), сервер прислал только $names, HEADERS-ответа нет"
        }
    }

    /** HTTP/1.1 CONNECT: шлём CONNECT на тот же хост и печатаем заголовок ответа дословно. */
    private fun probeH1(ssl: SSLSocket, target: Target, timeoutMs: Int, log: (String) -> Unit): String {
        val authority = "${target.sni}:${target.port}"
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
            if ("CERTIFICATE_REQUIRED" in howEnded) {
                log("← Пояснение: сервер закрыл соединение TLS alert «certificate_required» —")
                log("  для MASQUE нужен клиентский сертификат (mTLS). Сам HTTP/1.1 CONNECT без него")
                log("  сервер разбирать не стал. Допустимые CA — в строке CertificateRequest выше.")
            }
            return when {
                "CERTIFICATE_REQUIRED" in howEnded ->
                    "TLS OK, но сервер требует клиентский сертификат (mTLS): TLS alert certificate_required, HTTP/1.1 CONNECT не разобран"
                howEnded.startsWith("EOF") ->
                    "TLS OK, сервер закрыл соединение без ответа (EOF) на HTTP/1.1 CONNECT"
                howEnded.startsWith("таймаут") ->
                    "TLS OK, HTTP/1.1 CONNECT: сервер не ответил ни байта за ${timeoutMs} мс"
                else -> "TLS OK, чтение ответа HTTP/1.1 оборвалось: $howEnded"
            }
        }
        val head = String(data, Charsets.US_ASCII).replace("\r", "")
        head.split("\n").forEach { line -> log("  ← $line") }
        val firstLine = head.lineSequence().firstOrNull().orEmpty()
        return if (firstLine.contains(" 200")) {
            "HTTP/1.1 CONNECT принят (200) — обычный CONNECT-туннель сервер устанавливает"
        } else {
            "HTTP/1.1 CONNECT не принят: ответ «$firstLine»"
        }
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
        stopAtHeaderEnd: Boolean = false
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

    // --------------------------------------------- одноразовый клиентский серт (разведка)

    /**
     * Одноразовый самоподписанный клиентский сертификат (RSA-2048, CN=wily-probe),
     * сгенерированный на устройстве только для дополнительной MASQUE-пробы: сервер после
     * пустого серта закрывает соединение alert `certificate_required`, а CertificateRequest
     * называет типы ключей EC/RSA и пустой список допустимых CA (полевой журнал beta4).
     * Проба покажет, пустит ли эндпоинт дальше хоть с каким-то клиентским сертом и что
     * ответит на уровне HTTP. Настоящие ключи аккаунта не участвуют.
     */
    internal fun generateClientCert(): ClientCert {
        val kp = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        return ClientCert(arrayOf(selfSignedCertificate(kp)), kp.private)
    }

    /** Самоподписанный X.509: DER собираем руками (BouncyCastle в приложении нет). */
    internal fun selfSignedCertificate(
        keyPair: java.security.KeyPair,
        cn: String = "wily-probe",
        notBeforeMs: Long = System.currentTimeMillis() - 24L * 3600 * 1000,
        notAfterMs: Long = System.currentTimeMillis() + 365L * 24 * 3600 * 1000
    ): X509Certificate {
        // sha256WithRSAEncryption ::= SEQUENCE { OID 1.2.840.113549.1.1.11, NULL }
        fun algId() = derSeq(
            derTlv(0x06, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)),
            byteArrayOf(0x05, 0x00)
        )
        fun name() = derSeq(
            derTlv(
                0x31,
                derSeq(derTlv(0x06, byteArrayOf(0x55, 0x04, 0x03)), derTlv(0x0C, cn.toByteArray(Charsets.UTF_8)))
            )
        )
        fun utc(ms: Long): ByteArray {
            val fmt = java.text.SimpleDateFormat("yyMMddHHmmss'Z'", java.util.Locale.US)
            fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
            return derTlv(0x17, fmt.format(java.util.Date(ms)).toByteArray(Charsets.US_ASCII))
        }
        val tbs = derSeq(
            derTlv(0xA0, derTlv(0x02, byteArrayOf(2))),          // version = v3
            derTlv(0x02, byteArrayOf(1)),                         // serial = 1
            algId(),                                              // signature algorithm
            name(),                                               // issuer
            derSeq(utc(notBeforeMs), utc(notAfterMs)),            // validity
            name(),                                               // subject
            keyPair.public.encoded                                // subjectPublicKeyInfo (уже DER)
        )
        val sig = java.security.Signature.getInstance("SHA256withRSA").run {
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
    fun buildConnectUdpHeaders(authority: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(hpackLiteralWithoutIndexing(":method", "CONNECT"))
        out.write(hpackLiteralWithoutIndexing(":protocol", "connect-udp"))
        out.write(hpackLiteralWithoutIndexing(":scheme", "https"))
        out.write(hpackLiteralWithoutIndexing(":authority", authority))
        out.write(hpackLiteralWithoutIndexing(":path", "/"))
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
