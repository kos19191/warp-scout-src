package dev.warpscout.core.net

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import dev.warpscout.core.crypto.Crypto

/**
 * MASQUE-пробник: проверка живого пути к MASQUE-эндпоинту Cloudflare.
 *
 * До beta27 пробник перебирал TCP-варианты (HTTP/2 CONNECT установленной формы, enrolled-
 * матрицу, engage-IP, HTTP/1.1 CONNECT) — полевые журналы beta3–beta26 доказали тупик:
 * extended CONNECT сервер отклоняет RST_STREAM во всех формах. Этапы A/C/C2/C3/D и все
 * HTTP/2-хелперы удалены в beta27, остался один живой кандидат — этап E: настоящий
 * QUIC-хэндшейк (UDP/443, транспорт HTTP/3 без HTTP/3) на чистом Kotlin, см.
 * [dev.warpscout.core.net.QuicHandshakeProbe]. История удалённых проверок — в git.
 *
 * Для mTLS по-прежнему нужно одноразовое зарегистрированное устройство: этап B ниже
 * загружает сохранённое ([deserializeDevice]) или регистрирует новое
 * ([registerThrowawayDevice], путь usque, API v0a4471). Аккаунт и ключи пользователя
 * не используются и никуда не отправляются.
 *
 * Чистые QUIC-помощники ниже (varint, Initial-проба, разбор ответов) покрыты
 * [dev.warpscout.core.test.SelfCheck]; Initial-пробу и разбор использует также
 * [dev.warpscout.core.net.PerimeterProbe].
 */
object MasqueProbe {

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


    /** Регистрация одноразового устройства для доп. попыток — путь usque (API a-6.35-4471, beta20). */
    // Версия API — как у всех работающих открытых клиентов (usque, Aether, ByeByeRKN, garthnet):
    // v0a4471/a-6.35-4471. Пробник с beta7 сидел на v0a4616 (официальный клиент) — устройства
    // с него TLS принимались, но CONNECT сервер ресетил во всех формах; beta20 проверяет 4471.
    private const val CF_API = "https://api.cloudflareclient.com/v0a4471"

    /**
     * Этап B (устройство: загрузить сохранённое или зарегистрировать) + этап E (QUIC-хэндшейк):
     * всё писать в [log] (строка за строкой, в потоке вызывающего — вызывающий сам уводит
     * нас в фон и в UI-журнал).
     */
    /**
     * beta56: живой MASQUE-туннель для MasqueVpnService. Грузит/регистрирует устройство
     * (как [run]) и ведёт QUIC-сессию в живом насосе TUN<->DATAGRAM до отмены.
     * Возвращает финальный уровень сессии (CONNECT_200 и т.д.).
     */
    fun runLiveTunnel(
        savedDeviceFile: java.io.File?,
        log: (String) -> Unit,
        isCancelled: () -> Boolean,
        onSocketReady: (java.net.DatagramSocket) -> Unit,
        onTunnelReady: () -> Unit,
        tunIn: () -> ByteArray?,
        tunOut: (ByteArray) -> Unit,
        edgeIp: String = DEFAULT_IP,
        edgeSni: String = "www.cloudflare.com"
    ): String {
        log("=== MASQUE-TUN: живой туннель (beta56) ===")
        var device: EnrolledDevice? = savedDeviceFile?.let { f ->
            runCatching { if (f.exists()) deserializeDevice(f.readText()) else null }.getOrNull()
        }
        if (device == null) {
            log("→ Сохранённое устройство не найдено — регистрирую одноразовое (нужен прямой путь к api.cloudflareclient.com)")
            val enrolled = runCatching { registerThrowawayDevice({ line -> log(line) }, tunnelUp = false) }
            device = enrolled.getOrNull()
            if (device != null && savedDeviceFile != null) {
                runCatching { savedDeviceFile.writeText(serializeDevice(device!!)) }
                log("→ Устройство сохранено (${savedDeviceFile.name})")
            }
            if (device == null) {
                log("→ Регистрация не удалась: ${enrolled.exceptionOrNull()?.let { "${it.javaClass.simpleName}: ${it.message}" } ?: "неизвестно"}")
            }
        } else {
            log("→ Использую сохранённое устройство")
        }
        val outcome = QuicHandshakeProbe.run(
            edgeIp, DEFAULT_PORT, edgeSni, device, { line -> log(line) }, isCancelled,
            variant = 0, h3 = true, plainGet = false,
            liveTunnel = true, onSocketReady = onSocketReady, onTunnelReady = onTunnelReady,
            tunIn = tunIn, tunOut = tunOut
        )
        log("→ MASQUE-TUN итог: ${outcome.level}")
        return outcome.level
    }

    /** beta64: проба одного MASQUE-эджа для сканирования: полный CONNECT-IP хэндшейк, мс или -1. */
    fun probeEdgeLive(
        edgeIp: String,
        edgeSni: String = "www.cloudflare.com",
        savedDeviceFile: java.io.File?,
        log: (String) -> Unit,
        isCancelled: () -> Boolean = { false }
    ): Long {
        var device: EnrolledDevice? = savedDeviceFile?.let { f ->
            runCatching { if (f.exists()) deserializeDevice(f.readText()) else null }.getOrNull()
        }
        if (device == null) {
            val enrolled = runCatching { registerThrowawayDevice({ line -> log(line) }, tunnelUp = false) }
            device = enrolled.getOrNull()
            if (device != null && savedDeviceFile != null) {
                runCatching { savedDeviceFile.writeText(serializeDevice(device!!)) }
            }
        }
        if (device == null) {
            log("→ MASQUE-SCAN $edgeIp: нет устройства — пропуск")
            return -1
        }
        val t0 = System.currentTimeMillis()
        val outcome = runCatching {
            QuicHandshakeProbe.run(
                edgeIp, DEFAULT_PORT, edgeSni, device, { line -> log(line) }, isCancelled,
                variant = 0, h3 = true, plainGet = false
            )
        }.getOrNull()
        val ms = System.currentTimeMillis() - t0
        val ok = outcome?.level == "CONNECT_200"
        log("→ MASQUE-SCAN $edgeIp: " + if (ok) "$ms мс (CONNECT 200)" else "нет (${outcome?.level ?: "ошибка"})")
        return if (ok) ms else -1
    }

    fun run(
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
        log("=== MASQUE-ПРОБНИК: QUIC-ХЭНДШЕЙК (только этап E, beta27) ===")
        log("TCP-проверки убраны: этапы A/C/C2/C3 (HTTP/2 и HTTP/1.1 CONNECT во всех формах) полевые")
        log("журналы beta3–beta26 доказали тупиком (extended CONNECT — RST_STREAM всегда), этап D")
        log("(QUIC-разведка без соединения) поглощён этапом E. Остался живой кандидат: настоящий")
        log("QUIC-хэндшейк по UDP/443 (транспорт HTTP/3 без HTTP/3) на чистом Kotlin — см. этап E ниже.")
        log("Для mTLS нужно одноразовое зарегистрированное устройство (этап B): загружаю сохранённое")
        log("или регистрирую новое; ключи и аккаунт пользователя не используются.")
        log(if (tunnelUp)
            "Туннель поднят: сокеты приложения идут через него, регистрация — через него же."
        else
            "Туннель опущен: всё пробуется напрямую; MASQUE и должен работать без основного туннеля.")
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
                log("→ Одноразовое устройство не зарегистрировалось ни одним транспортом: $registrationError; этап E пойдёт без клиентского серта")
            }
        }
        if (device == null && !tunnelUp) {
            log("→ Подсказка: api.cloudflareclient.com на чистом пути может быть закрыт фильтрацией (как handshake")
            log("  с родным SNI в TCP-проверках). Поднимите туннель и запустите проверку ещё раз: устройство")
            log("  зарегистрируется через него и СОХРАНИТСЯ — следующие проверки пойдут напрямик с сохранённым сертом.")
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
            // beta33: SNI consumer-masque.cloudflareclient.com — его шлют официальный клиент
            // (разбор в usque RESEARCH по Wireshark) и все референсы (usque, usque-rs, Aether,
            // sing-box, masque-plus). MASQUE-бэкенд на 198.1/.2 (quiche), видимо, роутит по SNI:
            // валидный CH с чужим SNI (ivi.ru/zt-masque на consumer-эндпоинте) он молча дропает
            // уже после парсинга — битые CH успевают получить точные алерты ещё до роутинга.
            // REF20 — как usque на quic-go: ConnectionIDLength=20 + сброс PN после Retry.
            log("→ beta33: CONSUMER SNI BASE/RFCKEYS + 198.1 + www.cloudflare.com + REF20 (PN0/CID20)")
            val beta33Attempts = mutableListOf<Triple<String, String, String>>()
            beta33Attempts += Triple(hsIp, CONSUMER_SNI, "BASE")
            beta33Attempts += Triple(hsIp, CONSUMER_SNI, "RFCKEYS")
            if (hsIp != "162.159.198.1") beta33Attempts += Triple("162.159.198.1", CONSUMER_SNI, "BASE")
            beta33Attempts += Triple(hsIp, "www.cloudflare.com", "BASE")
            beta33Attempts += Triple(hsIp, CONSUMER_SNI, "REF20")
            for ((ip, sni, label) in beta33Attempts) {
                if (isCancelled()) break
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled,
                        rfcInitialKeys = label == "RFCKEYS",
                        resetPnAfterRetry = label == "REF20",
                        cidLen = if (label == "REF20") 20 else 8)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta33 $label $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni $label → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni $label]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta34: beta33-поле: SNI consumer-masque в этой сети дропается ДО Retry (NO_RESPONSE
            // на первом Initial — DPI по расшифрованному Initial режет именно WARP-SNI), www/ivi/zt
            // доходят до Retry, но валидный CH сервер не продолжает; RFCKEYS мёртв окончательно
            // (V1/V2 алертят только в hack-ветке: сервер выводит ключи от DCID пакета). Ищем SNI,
            // проходящий оба слоя: пул CF-имён Aether, wildcard *.cloudflareclient.com (приём
            // sing-box/hiddify), consumer-masque-proxy и www+GOCH (вариант 9: фингерпринт crypto/tls).
            log("→ beta34: пул Aether + wildcard cloudflareclient + proxy-SNI + www GOCH")
            val beta34Attempts = mutableListOf<Triple<String, String, Int>>()
            for (poolSni in listOf("cdnjs.cloudflare.com", "dash.cloudflare.com", "developers.cloudflare.com",
                "blog.cloudflare.com", "speed.cloudflare.com", "static.cloudflareinsights.com", "imagedelivery.net")) {
                beta34Attempts += Triple(hsIp, poolSni, 0)
            }
            val rnd34 = java.security.SecureRandom()
            fun hex4() = "%04x".format(rnd34.nextInt(0x10000))
            beta34Attempts += Triple(hsIp, "cdn-" + hex4() + ".cloudflareclient.com", 0)
            beta34Attempts += Triple(hsIp, "edge-" + hex4() + ".cloudflareclient.com", 0)
            beta34Attempts += Triple(hsIp, "consumer-masque-proxy.cloudflareclient.com", 0)
            beta34Attempts += Triple(hsIp, "www.cloudflare.com", 9)
            for ((ip, sni, variant) in beta34Attempts) {
                if (isCancelled()) break
                val label = if (variant == 9) "GOCH" else "BASE"
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled, variant = variant)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta34 $label $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni $label → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni $label]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta46: настоящий контроль без MASQUE — www.cloudflare.com по DNS (не 162.159.198.2!),
            // plainGet там не должен просить клиентский серт: чистый QUIC+H3 GET
            log("→ beta46: DNS-контроль GET (www.cloudflare.com, не MASQUE-edge)")
            if (!isCancelled()) {
                val wwwIp = try {
                    java.net.InetAddress.getAllByName("www.cloudflare.com").firstOrNull { it.hostAddress != hsIp }?.hostAddress ?: hsIp
                } catch (e: Exception) { hsIp }
                log("→ beta46: www.cloudflare.com → $wwwIp (MASQUE-edge=$hsIp)")
                val outcome = runCatching {
                    QuicHandshakeProbe.run(wwwIp, DEFAULT_PORT, "www.cloudflare.com", device, { line -> log(line) }, isCancelled, variant = 0, h3 = true, plainGet = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta46 DNS-контроль: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$wwwIp SNI=www.cloudflare.com DNS-контроль → ${outcome.level}"
                log("→ QUIC-HS итог [$wwwIp SNI=www.cloudflare.com DNS-контроль]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta45: контроль DPI/ТСПУ — коалесцирование Long+Short уже в коде QH;
            // контрольный GET без mTLS на www: HANDSHAKE_DONE/SETTINGS придут только если код QUIC+H3 исправен
            log("→ beta45: контрольный GET без mTLS (www.cloudflare.com)")
            if (!isCancelled()) {
                val outcome = runCatching {
                    QuicHandshakeProbe.run(hsIp, DEFAULT_PORT, "www.cloudflare.com", device, { line -> log(line) }, isCancelled, variant = 0, h3 = true, plainGet = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta45 GET-контроль: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$hsIp SNI=www.cloudflare.com GET-контроль → ${outcome.level}"
                log("→ QUIC-HS итог [$hsIp SNI=www.cloudflare.com GET-контроль]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta38: поверх MTLS_ACKED — HTTP/3 + CONNECT-IP в рабочей форме usque:
            // :method=CONNECT :protocol=cf-connect-ip :authority=cloudflareaccess.com :path=/,
            // SETTINGS 0x08/0x33/0x276=1; ответ сервера (SETTINGS/:status/капсулы/DATAGRAM) — в лог QH.
            log("→ beta38: H3 CONNECT-IP поверх mTLS (www/ivi/V10)")
            for ((ip38, sni38, variant38) in listOf(
                Triple(hsIp, "www.cloudflare.com", 0),
                Triple(hsIp, FRONT_SNI, 0),
                Triple(hsIp, "www.cloudflare.com", 10)
            )) {
                if (isCancelled()) break
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip38, DEFAULT_PORT, sni38, device, { line -> log(line) }, isCancelled, variant = variant38, h3 = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta38 CONNECT-IP $ip38 SNI=$sni38: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip38 SNI=$sni38 CONNECT-IP → ${outcome.level}"
                log("→ QUIC-HS итог [$ip38 SNI=$sni38 CONNECT-IP]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta36: TP без 0x00. quiche decode() (is_server=true) на клиентском
            // original_destination_connection_id возвращает InvalidTransportParam → соединение
            // бросается молча — это и была RETRY_ONLY на всех валидных CH (TLS-слой их принимал:
            // битые варианты ловили CONNECTION_CLOSE, валидные молчали после Retry). Параметр
            // убран из билдера глобально; здесь: контроль BASE www/ivi, X25519-доли (v10),
            // XONLY (v12: доля только X25519, гипотеза крупицы-2), ECH outer с/без TP
            // (beta35 ECH поймал 0x16d на outer без TP — fallback-расшифровка или нет?).
            log("→ beta36: TP w/o 0x00 — BASE www/ivi + X25519/XONLY www + ECH outer=1/0")
            for ((ip, sni, variant) in listOf(
                Triple(hsIp, "www.cloudflare.com", 0),
                Triple(hsIp, FRONT_SNI, 0),
                Triple(hsIp, "www.cloudflare.com", 10),
                Triple(hsIp, "www.cloudflare.com", 12)
            )) {
                if (isCancelled()) break
                val label = when (variant) { 10 -> "X25519"; 12 -> "XONLY"; else -> "BASE" }
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled, variant = variant)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta36 $label $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni $label → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni $label]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            for (outerVariant in listOf(1, 0)) {
                if (isCancelled()) break
                val ip = hsIp
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, "cloudflare-ech.com", device, { line -> log(line) }, isCancelled, variant = outerVariant, ech = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta36 ECH outer=$outerVariant $ip: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=cloudflare-ech.com ECH(outer=$outerVariant) → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=cloudflare-ech.com ECH outer=$outerVariant]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta35: три дискриминатора. (a) Вариант 10: доля X25519 в key_share рядом с P-256
            // (quiche нативно с X25519; у нас доля была только P-256). (b) GOCH без ext27:
            // beta34 GOCH поймал 0x132 — compress_certificate в QUIC запрещён (RFC 9001 §8.2).
            // (c) ECH: внешний SNI cloudflare-ech.com, внутренний CH с SNI consumer-masque
            // (HPKE по RFC 9849, конфиг из Aether) — DPI видит только внешний SNI; если сервер
            // примет inner, consumer-masque дойдёт до бэкенда в обход SNI-стоплиста сети.
            // NB: TP в beta34 проверены программным парсингом лога — 0x00 = DCID первого Initial,
            // 0x0f = SCID заголовка (поле DCID в Retry — эхо нашего SCID, не первого DCID).
            log("→ beta35: X25519-share www/ivi + GOCH(fixed) www + ECH (inner consumer-masque)")
            for ((ip, sni, variant) in listOf(
                Triple(hsIp, "www.cloudflare.com", 10),
                Triple(hsIp, FRONT_SNI, 10),
                Triple(hsIp, "www.cloudflare.com", 9)
            )) {
                if (isCancelled()) break
                val label = if (variant == 10) "X25519" else "GOCH"
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled, variant = variant)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta35 $label $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni $label → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni $label]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            val echIps = mutableListOf(hsIp)
            if (hsIp != "162.159.198.1") echIps += "162.159.198.1"
            for (ip in echIps) {
                if (isCancelled()) break
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, "cloudflare-ech.com", device, { line -> log(line) }, isCancelled, ech = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS beta35 ECH $ip: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=cloudflare-ech.com ECH(inner consumer-masque) → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=cloudflare-ech.com ECH]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta31: RFC-ключи Initial (от исходного DCID, без пересчёта после Retry) — beta30 с
            // пересчётом валидный CH получал тишину сервера, битые варианты — точные алерты.
            log("→ beta31: попытки с RFC-ключами Initial (RFC 9001 §5.2) на FRONT/ZT SNI")
            for ((ip, sni) in listOf(hsIp to FRONT_SNI, hsIp to ZT_SNI)) {
                if (isCancelled()) break
                val outcome = runCatching {
                    QuicHandshakeProbe.run(ip, DEFAULT_PORT, sni, device, { line -> log(line) }, isCancelled, rfcInitialKeys = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS RFCKEYS $ip SNI=$sni: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$ip SNI=$sni RFCKEYS → ${outcome.level}"
                log("→ QUIC-HS итог [$ip SNI=$sni RFCKEYS]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta32: дискриминатор ветки ключей сервера + engage-IP. RFCKEYS+V1/V2: точный алерт
            // (missing_extension/no_application_protocol) придёт, только если сервер расшифровывает
            // второй Initial ключами от исходного DCID (из токена Retry) — тогда тишина на валидном
            // CH означает, что полёт не отправляется/не доходит уже после принятия. Engage-IP
            // (162.159.192.1): если полёт дойдёт туда — блок точечный на MASQUE-IP 198.2.
            log("→ beta32: RFCKEYS+V1/V2 + engage-IP 162.159.192.1 (hack и RFC ключи)")
            for (v in listOf(1, 2)) {
                if (isCancelled()) break
                val vName = QuicHandshakeProbe.chVariantName(v)
                val outcome = runCatching {
                    QuicHandshakeProbe.run(hsIp, DEFAULT_PORT, FRONT_SNI, device, { line -> log(line) }, isCancelled, variant = v, rfcInitialKeys = true)
                }.getOrElse { e ->
                    log("→ QUIC-HS RFCKEYS V$v: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$hsIp SNI=$FRONT_SNI V$v($vName) RFCKEYS → ${outcome.level}"
                log("→ QUIC-HS итог [V$v $vName RFCKEYS]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            for (rfc in listOf(false, true)) {
                if (isCancelled()) break
                val engageIp = "162.159.192.1"
                val label = if (rfc) "RFCKEYS" else "BASE"
                val outcome = runCatching {
                    QuicHandshakeProbe.run(engageIp, DEFAULT_PORT, CONTROL_SNI, device, { line -> log(line) }, isCancelled, rfcInitialKeys = rfc)
                }.getOrElse { e ->
                    log("→ QUIC-HS engage $label: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$engageIp SNI=$CONTROL_SNI $label → ${outcome.level}"
                log("→ QUIC-HS итог [$engageIp SNI=$CONTROL_SNI $label]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            // beta29: бисекция ClientHello. Базовый CH строго чист (beta28-журнал: все поля и ext
            // по длинам сходятся, точка на кривой), но BoringSSL всё равно режет decode_error 0x132 —
            // значит, семантика какого-то одного элемента. Каждый вариант меняет ровно один элемент;
            // смена кода CONNECTION_CLOSE или ServerHello/HRR укажет виновный. Варианты — на hsIp/FRONT_SNI.
            log("→ beta29: бисекция ClientHello — варианты 1..8 по одному элементу: NO_TP, NO_ALPN, NO_PSKMODES, GROUPS_X25519, NO_SIGALGS, NO_SNI, CIPHER_1301, TP_MINIMAL")
            for (v in 1..8) {
                if (isCancelled()) break
                val vName = QuicHandshakeProbe.chVariantName(v)
                val outcome = runCatching {
                    QuicHandshakeProbe.run(hsIp, DEFAULT_PORT, FRONT_SNI, device, { line -> log(line) }, isCancelled, variant = v)
                }.getOrElse { e ->
                    log("→ QUIC-HS V$v $vName: необработанная ошибка ${e.javaClass.simpleName}: ${e.message}")
                    QuicHandshakeProbe.Outcome("CRASH", "${e.javaClass.simpleName}: ${e.message}")
                }
                hsOutcomes += "$hsIp SNI=$FRONT_SNI V$v($vName) → ${outcome.level}"
                log("→ QUIC-HS итог [V$v $vName]: ${outcome.level} — ${outcome.detail}")
                sleepUnlessCancelled(1000)
            }
            if (hsOutcomes.isNotEmpty()) quicHsBest = hsOutcomes.joinToString(" | ")
        }
        stageE()

        // ---------------- Итог (beta27: только этап E) ----------------
        log("")
        log("=== ИТОГ MASQUE-ПРОБНИКА (QUIC-хэндшейк, этап E) ===")
        if (quicHsBest != "не запускался") {
            log("QUIC-хэндшейк (этап E): $quicHsBest")
        }
        if (device == null && registrationError != null) {
            log("→ Регистрация устройства не прошла: $registrationError (этап E шёл без клиентского серта)")
        }
        val verdict = when {
            quicHsBest == "не запускался" ->
                "MASQUE-пробник: этап E (QUIC-хэндшейк) не запускался — см. журнал выше"
            "SERVER_HELLO" in quicHsBest || "SERVER_FLIGHT" in quicHsBest ->
                "MASQUE: QUIC-хэндшейк дошёл до SERVER_HELLO — серверный полёт получен (этап E), детали в журнале"
            device == null ->
                "MASQUE: этап E выполнен без устройства (регистрация не прошла) — итог хэндшейка в журнале"
            else ->
                "MASQUE: QUIC-хэндшейк (этап E) не завершился — итог по попыткам в журнале"
        }
        log("ВЕРДИКТ: $verdict")
        onResult(verdict)
    }

    /** Клиентский серт одноразового зарегистрированного устройства (см. [registerThrowawayDevice]). */
    internal class ClientCert(val chain: Array<X509Certificate>, val key: PrivateKey)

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
     * Регистрация фронтингом напрямик: TLS к IP с SNI разрешённого домена и HTTP/1.1-запрос
     * с Host: api.cloudflareclient.com. Нужно там, где сам хост API фильтруется (полевой
     * журнал beta6: прямой POST — таймаут), а разрешённые домены проходят: Cloudflare-edge
     * роутит API по Host.
     *
     * beta75: TLS здесь ПРОВЕРЯЕМ как обычный. До beta75 стоял trust-all без проверки имени —
     * и по такому соединению уходил Bearer-токен аккаунта, т.е. любой посредник с любым
     * сертификатом получал токен. Теперь: системный trust manager + проверка имени по SNI
     * (endpointIdentificationAlgorithm="HTTPS", peerHost=SNI), handshake обязан завершиться
     * ДО отправки запроса с токеном; ошибка сертификата = IOException с понятным текстом,
     * запрос (и токен) серверу не отправляется никогда. Режима без проверки нет.
     */
    internal fun cfApiFronted(
        method: String,
        path: String,
        json: String?,
        bearer: String?,
        timeoutMs: Int,
        log: (String) -> Unit,
        ip: java.net.InetAddress,
        sni: String,
        port: Int = DEFAULT_PORT
    ): Pair<Int, String> {
        val host = "api.cloudflareclient.com"
        log("→ Фронтинг: подключаюсь к ${ip.hostAddress}:$port с SNI=$sni (Host: $host), TLS с проверкой серта...")
        val plain = Socket()
        plain.connect(InetSocketAddress(ip, port), timeoutMs)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, null, null) // beta75: системное хранилище доверия, без самодельных менеджеров
        val ssl = ctx.socketFactory.createSocket(plain, sni, port, true) as SSLSocket
        // beta75: без runCatching — если параметры (в т.ч. проверку имени) применить не удалось,
        // исключение уходит наружу и кандидат отбрасывается, а не продолжается без проверки.
        val params = ssl.sslParameters
        params.serverNames = listOf(SNIHostName(sni))
        params.applicationProtocols = arrayOf("http/1.1")
        params.endpointIdentificationAlgorithm = "HTTPS" // beta75: имя сверяется с сертом по SNI (peerHost)
        ssl.sslParameters = params
        ssl.soTimeout = timeoutMs
        try {
            ssl.startHandshake()
        } catch (e: Exception) {
            runCatching { ssl.close() }
            if (e is javax.net.ssl.SSLHandshakeException || e is javax.net.ssl.SSLPeerUnverifiedException) {
                throw java.io.IOException("Фронтинг отклонён: TLS-сертификат не прошёл проверку (цепочка/имя при SNI=$sni): ${e.message}")
            }
            throw e
        }
        log("→ Фронтинг: TLS до ${ip.hostAddress}:$port с SNI=$sni OK (сертификат проверен)")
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

}
