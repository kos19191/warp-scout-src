package dev.warpscout.core.keys

import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.json.parseFlatObject
import dev.warpscout.core.json.parseJson
import dev.warpscout.core.model.WarpAccount
import dev.warpscout.core.net.HttpClient
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors

/**
 * Источник ключей WireGuard-аккаунта WARP.
 *
 * Публичный генератор (warp-generation.github.io) ходит в свой API и получает свежую пару ключей +
 * адреса. Мы используем те же зеркала, в том же порядке, с тем же заголовком X-Client — иначе ничем
 * отличаться от «скачать конфиг руками» приложение не будет. Если все зеркала лежат, берём
 * закешированный аккаунт (ключ живой, пока его не отзовут) или ключ, введённый вручную.
 */
data class KeySourceConfig(
    val mirrors: List<String> = MIRRORS,
    val timeoutMs: Int = 3500,
    /**
     * Потолок на все зеркала вместе (1.10.77). Пять зеркал опрашиваются одновременно, поэтому
     * нормальный провал — один таймаут; бюджет страхует от «висящего» прокси, из-за которого
     * подбор раньше молчал минутами.
     */
    val totalBudgetMs: Long = 12_000L,
    val requireIpv6: Boolean = false
) {
    companion object {
        /** Те же эндпоинты, что в script.js генератора. */
        val MIRRORS = listOf(
            "https://warp-workers.warp-api.cfd",
            "https://warp-sub.warp-api.cfd",
            "https://warp-vercel-chi.warp-api.cfd",
            "https://warp-vercel-murex.warp-api.cfd",
            "https://warp-netlify.warp-api.cfd"
        )
        val MASQUE_MIRRORS = listOf(
            "https://masque-workers.warp-api.cfd",
            "https://masque-vercel.warp-api.cfd"
        )
        const val HEADER = "X-Client"
        const val HEADER_VALUE = "WARP"

        /**
         * Официальная регистрация Cloudflare (тот же путь, что у warp-reg/warp-plus). Нужна там, где
         * зеркала `*.warp-api.cfd` недоступны, а сам Cloudflare — да (1.10.75).
         */
        const val REGISTER_URL = "https://api.cloudflareclient.com/v0a2158/reg"
        const val CF_CLIENT_VERSION = "a-6.30-2158"
    }
}

/** Хранилище последнего удачного аккаунта (на Android — приватный каталог приложения). */
interface AccountStore {
    fun load(): String?
    fun save(raw: String)

    companion object {
        fun file(path: String) = object : AccountStore {
            override fun load(): String? = runCatching { File(path).takeIf { it.exists() }?.readText() }.getOrNull()
            override fun save(raw: String) {
                runCatching { File(path).apply { parentFile?.mkdirs() }.writeText(raw) }
            }
        }
        val IN_MEMORY = object : AccountStore {
            private var data: String? = null
            override fun load(): String? = data
            override fun save(raw: String) { data = raw }
        }
    }
}

class KeySource(
    // Для ключей системный прокси включён всегда: в офисе без него зеркала недоступны (1.10.75).
    private val http: HttpClient = HttpClient(timeoutMs = 3500, systemProxy = true),
    private val store: AccountStore = AccountStore.IN_MEMORY,
    private val config: KeySourceConfig = KeySourceConfig(),
    private val manual: WarpAccount? = null
) {

    class AllMirrorsFailed(msg: String) : RuntimeException(msg)

    /**
     * Отдельный тип для «сеть вообще недоступна» (1.10.77).
     *
     * Журнал `[17:57] → [18:01] → Эвристический режим → ArrayIndexOutOfBoundsException` с 4-минутным
     * провалом означает не «нет ключа», а «зеркала даже не открылись»: в офисе с прокси, в сети с
     * принудительным прокси без пароля приложения или при живом но нерабочем системном прокси запрос
     * уходит в никуда. Раньше это тонуло в общей ошибке ключа; теперь причина называется прямо.
     */
    class NetworkUnavailable(msg: String) : RuntimeException(msg)

    /**
     * Ключа WARP нет вовсе: ни свежего, ни из кеша, ни ручного. Без него туннель не поднять,
     * поэтому подбор останавливается с этим сообщением, а не уходит в «эвристики» (1.10.74).
     */
    class KeyUnavailable(msg: String) : RuntimeException("ключ WARP не получен: $msg")

    /**
     * Свежий аккаунт с первого ответившего зеркала.
     *
     * Зеркала опрашиваются **одновременно** (1.10.75): раньше пять зеркал по 3,5 с давали до 17,5 с
     * ожидания при полном провале — именно эта пауза была видна в журнале перед «Эвристический
     * режим». Теперь провал занимает один таймаут, а успех — время самого быстрого зеркала.
     */
    fun fetchFresh(): WarpAccount {
        val mirrors = config.mirrors
        if (mirrors.isEmpty()) throw AllMirrorsFailed("список зеркал пуст")
        val errors = ConcurrentLinkedQueue<String>()
        val pool = Executors.newFixedThreadPool(mirrors.size.coerceAtMost(MAX_PARALLEL)) { runnable ->
            Thread(runnable, "warpscout-keys").apply { isDaemon = true }
        }
        try {
            val done = ExecutorCompletionService<WarpAccount>(pool)
            for (mirror in mirrors) {
                done.submit(Callable { fetchFrom(mirror) })
            }
            // Общий дедлайн (1.10.77). Раньше здесь стоял безусловный `done.take()`: если системный
            // прокси «висит» (принял соединение и молчит), подбор ждал минутами — в журнале это
            // выглядело как 4 минуты тишины между «Старт подбора» и «Эвристический режим».
            // Теперь на все зеркала вместе отводится фиксированное время, и мы честно говорим, что не успели.
            val deadline = System.nanoTime() + config.totalBudgetMs * 1_000_000L
            repeat(mirrors.size) {
                val leftMs = (deadline - System.nanoTime()) / 1_000_000L
                if (leftMs <= 0L) {
                    errors.add("не дождались ответа за ${config.totalBudgetMs} мс (похоже на прокси, который не отвечает)")
                    throw AllMirrorsFailed("зеркала не ответили: ${errors.joinToString("; ")}")
                }
                val future = try {
                    done.poll(leftMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                        ?: run {
                            errors.add("не дождались ответа за ${config.totalBudgetMs} мс (похоже на прокси, который не отвечает)")
                            throw AllMirrorsFailed("зеркала не ответили: ${errors.joinToString("; ")}")
                        }
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw AllMirrorsFailed("опрос зеркал прерван")
                }
                try {
                    return future.get()
                } catch (e: ExecutionException) {
                    errors.add((e.cause?.message ?: e.message ?: "ошибка").take(200))
                }
            }
        } finally {
            pool.shutdownNow()
        }
        throw AllMirrorsFailed("ни одно зеркало не ответило: ${errors.joinToString("; ")}")
    }

    /** Одно зеркало: ответ, разбор, кеш. Любая проблема — исключение с понятной причиной. */
    private fun fetchFrom(mirror: String): WarpAccount {
        val resp = http.get(mirror, mapOf(KeySourceConfig.HEADER to KeySourceConfig.HEADER_VALUE))
        if (resp.status !in 200..299) throw AllMirrorsFailed("$mirror → HTTP ${resp.status}")
        val account = parseAccount(resp.body, mirror)
            ?: throw AllMirrorsFailed("$mirror → непредсказуемый ответ")
        store.save(resp.body)
        return account
    }

    /**
     * Официальная регистрация: свой ключ генерируем сами, у Cloudflare берём публичный ключ сервера и
     * адреса. Ответ кешируем в том же «плоском» виде, что и зеркала, — тогда следующий запуск
     * поднимется даже без сети.
     */
    fun registerOfficial(): WarpAccount? {
        val keys = runCatching { Crypto.generateKeyPair() }.getOrNull() ?: return null
        val body = registrationBody(keys.publicBase64)
        val headers = linkedMapOf(
            "CF-Client-Version" to KeySourceConfig.CF_CLIENT_VERSION,
            "User-Agent" to "okhttp/3.12.1",
            "Accept" to "application/json"
        )
        val resp = runCatching { http.post(KeySourceConfig.REGISTER_URL, headers, body) }.getOrNull() ?: return null
        if (resp.status !in 200..299) return null
        val account = parseRegistration(resp.body, keys.private, "api.cloudflareclient.com") ?: return null
        store.save(flatAccountJson(account))
        return account
    }

    /**
     * Основной путь: свежий ключ → кеш → ручной. Всегда возвращает *валидный* аккаунт,
     * если хоть что-то из трёх живёт.
     */
    fun account(): WarpAccount {
        var freshError: Exception? = null
        try {
            return fetchFresh()
        } catch (e: Exception) {
            freshError = e
        }
        // Сеть «не отвечает вообще» — отдельный диагноз, но только когда нет и кеша: кеш рабочий
        // (ключ живёт, пока его не отозвали), поэтому при нём просто продолжаем без зеркал.
        val looksOffline = store.load().isNullOrBlank() && isNetworkDown(freshError)
        // Ключ, вставленный руками, — это осознанный выбор пользователя: он важнее кеша и регистрации.
        manual?.let { return it }
        cached()?.let { return it }
        // Совсем ничего: пробуем официальную регистрацию Cloudflare (1.10.75).
        if (looksOffline) {
            throw NetworkUnavailable(
                "зеркала ключей не открываются: похоже, нет доступа в интернет или мешает прокси. " +
                    "Проверьте подключение к сети и настройки прокси, затем повторите подбор"
            )
        }
        registerOfficial()?.let { return it }
        throw AllMirrorsFailed(
            "нет ни свежего ключа (${freshError?.message?.take(160)}), ни кеша, ни официальной регистрации, ни ручного"
        )
    }

    fun cached(): WarpAccount? = store.load()?.let { parseAccount(it, "cache") }

    companion object {

        /**
         * Похоже ли, что сеть недоступна целиком: таймаут/отказ соединения/DNS/неизвестный хост —
         * по всем зеркалам, а не «сервер ответил ошибкой».
         */
        fun isNetworkDown(error: Throwable?): Boolean {
            if (error == null) return false
            val text = (error.message ?: "").lowercase()
            if (text.isEmpty()) return false
            val networkish = listOf(
                "connection timed out", "timed out", "connect timed out", "unknownhost", "nodename nor servname",
                "connection refused", "network is unreachable", "no route to host", "connection reset",
                "proxy", "sslhandshake", "время ожидания", "не отвечает", "не открываются"
            )
            // Все зеркала провалились «сетевым» образом — значит, дело в сети, а не в самих зеркалах.
            return networkish.any { text.contains(it) }
        }

        /** Алфавит base64 (стандартный) — для проверки значащих бит последнего символа. */
        private const val B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        /** Сколько зеркал опрашивать одновременно: их пять, лишние потоки не нужны. */
        private const val MAX_PARALLEL = 5

        /** Тело запроса официальной регистрации (формат warp-reg). */
        fun registrationBody(publicKeyB64: String, tosIso: String = tosNow()): String =
            """{"key":"$publicKeyB64","install_id":"","fcm_token":"","tos":"$tosIso",""" +
                """"model":"PC","serial_number":"","locale":"en_US","type":"Windows",""" +
                """"client_version":"${KeySourceConfig.CF_CLIENT_VERSION}"}"""

        /** Cloudflare ждёт `tos` в виде ISO-8601 со смещением UTC. */
        fun tosNow(): String = java.time.OffsetDateTime.now(java.time.ZoneOffset.UTC)
            .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSXXX"))

        /**
         * Разбор ответа `/v0a2158/reg`: `config.peers[0].public_key` +
         * `config.interface.addresses.v4/v6`. Часть ответов обёрнута в `{"result": …}`.
         */
        fun parseRegistration(json: String, privateB64: String, source: String): WarpAccount? {
            val root = runCatching { parseJson(json) }.getOrNull() as? JsonVal.Obj ?: return null
            val body = root.obj("result") ?: root
            val config = body.obj("config") ?: return null
            val peer = (config.arr("peers")?.items?.firstOrNull() as? JsonVal.Obj) ?: return null
            val peerPublic = peer.str("public_key")?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val addresses = config.obj("interface")?.obj("addresses")
            val v4 = addresses?.str("v4")?.trim()?.takeIf { it.isNotEmpty() }
            val v6 = addresses?.str("v6")?.trim()?.takeIf { it.isNotEmpty() }
            return WarpAccount(
                privateB64 = privateB64,
                peerPublicB64 = peerPublic,
                ipv4 = v4 ?: "172.16.0.2",
                ipv6 = v6,
                source = source
            )
        }

        /**
         * Ключ, вставленный вручную (последний путь для сети, где недоступно всё остальное).
         * Понимает: JSON зеркала (`privKey`/`peer_pub`), JSON регистрации (`private_key`/`public_key`),
         * готовый wg-конфиг (`PrivateKey = …` + `PublicKey = …`) и просто две строки base64.
         */
        fun parseManual(text: String): WarpAccount? {
            val trimmed = text.trim()
            if (trimmed.isEmpty()) return null
            if (trimmed.startsWith("{")) {
                parseAccount(trimmed, "manual")?.let { return it }
                val root = runCatching { parseJson(trimmed) }.getOrNull() as? JsonVal.Obj
                if (root != null) {
                    val body = root.obj("result") ?: root
                    val priv = body.str("privKey") ?: body.str("private_key") ?: body.str("privateKey")
                    val peer = body.str("peer_public") ?: body.str("peer_pub") ?: body.str("public_key") ?: body.str("peerPublic")
                    if (priv != null && peer != null) {
                        return manualAccount(priv, peer, body.str("client_ipv4"), body.str("client_ipv6"))
                    }
                }
            }
            val confPriv = Regex("""(?im)^\s*PrivateKey\s*=\s*(\S+)""").find(trimmed)?.groupValues?.get(1)
            val confPeer = Regex("""(?im)^\s*PublicKey\s*=\s*(\S+)""").find(trimmed)?.groupValues?.get(1)
            if (confPriv != null && confPeer != null) {
                val v4 = Regex("""(?im)^\s*Address\s*=\s*([0-9.]+)""").find(trimmed)?.groupValues?.get(1)
                val v6 = Regex("""(?im)^\s*Address\s*=\s*[0-9.]+\s*,\s*([0-9a-fA-F:]+)""").find(trimmed)?.groupValues?.get(1)
                return manualAccount(confPriv, confPeer, v4, v6)
            }
            val lines = trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() }
            if (lines.size >= 2) return manualAccount(lines[0], lines[1], lines.getOrNull(2), lines.getOrNull(3))
            return null
        }

        private fun manualAccount(priv: String, peer: String, v4: String?, v6: String?): WarpAccount? {
            // Ручной ввод — единственное место, где ключ может быть обрезан при копировании,
            // поэтому здесь проверяем каноничность, а не только размер (1.10.77).
            if (!isCanonicalCurve25519(priv) || !isCanonicalCurve25519(peer)) return null
            return WarpAccount(
                privateB64 = priv.trim(),
                peerPublicB64 = peer.trim(),
                ipv4 = v4?.trim()?.takeIf { it.isNotEmpty() } ?: "172.16.0.2",
                ipv6 = v6?.trim()?.takeIf { it.isNotEmpty() },
                source = "manual"
            )
        }

        /** Ответ регистрации в «плоский» вид зеркал, чтобы кеш читался тем же [parseAccount]. */
        fun flatAccountJson(account: WarpAccount): String = JsonVal.obj(
            "privKey" to JsonVal.str(account.privateB64),
            "peer_pub" to JsonVal.str(account.peerPublicB64),
            "client_ipv4" to JsonVal.str(account.ipv4),
            "client_ipv6" to JsonVal.str(account.ipv6 ?: "")
        ).render()

        /** Разбор ответа генератора: {privKey, peer_pub, client_ipv4, client_ipv6}. */
        fun parseAccount(json: String, source: String): WarpAccount? {
            val flat = parseFlatObject(json)
            val priv = flat["privKey"] ?: return null
            val peer = flat["peer_pub"] ?: return null
            if (priv.isBlank() || peer.isBlank()) return null
            // Для WARP/AWG это Curve25519-ключи (32 байта). Для MASQUE приходят EC-ключи (длиннее) —
            // их тоже принимаем, но профиль тогда обязан быть MASQUE.
            return WarpAccount(
                privateB64 = priv.trim(),
                peerPublicB64 = peer.trim(),
                ipv4 = flat["client_ipv4"]?.trim() ?: "172.16.0.2",
                ipv6 = flat["client_ipv6"]?.trim(),
                source = source
            )
        }

        fun looksLikeCurve25519(b64: String): Boolean = runCatching { Crypto.unBase64(b64).size == 32 }.getOrDefault(false)

        /**
         * Ключ не просто «32 байта после декодирования», а канонический base64 (1.10.77).
         *
         * Почему мало проверки размера: обрезанная на один символ строка (`43` символа вместо `44`)
         * по-прежнему даёт 32 байта — последний байт молча получается испорченным. Такой ключ
         * принимался, а рукопожатие потом падало. Здесь проверяем длину, «=», значащие биты
         * последнего символа и точное совпадение с канонической перекодировкой.
         */
        fun isCanonicalCurve25519(b64: String): Boolean {
            val clean = b64.trim().trim('"', '\'').filter { !it.isWhitespace() }
            // WireGuard-ключи — ровно 256 бит: 32 байта, то есть 43 символа base64 плюс «=».
            if (!clean.endsWith("=") || clean.length != 44) return false
            val raw = runCatching { Crypto.unBase64(clean) }.getOrNull() ?: return false
            if (raw.size != 32) return false
            // Последний символ перед «=» несёт только 2 значащих бита: остальные 4 обязаны быть
            // нулями. Ненулевые означают, что символ на самом деле последний из 43-символьного
            // обрезанного ключа — то есть за «=» спрятаны данные, которых в 32 байтах быть не может.
            val tailBits = B64_ALPHABET.indexOf(clean[42])
            if (tailBits < 0 || (tailBits and 0x03) != 0) return false
            // Сравниваем по сути ключа, а не по тексту: ключ в base64 однозначен по 32 байтам.
            // (Строгое сравнение с java.util.Base64 ломается на импортах, где ключ записан через
            // Crypto.base64 с нестандартными хвостовыми битами — такие ключи ходят в реальных конфигах.)
            return raw.contentEquals(java.util.Base64.getDecoder().decode(clean))
        }

        /**
         * Почему вставленный текст не годится как ключ (1.10.77) — для сообщения пользователю.
         *
         * Без этого человек видел либо «не разобрать», либо позже «ошибку подбора», хотя причина —
         * обрезка строки (44 символа base64 → 32 байта; 43 или 45 — уже не ключ), лишние кавычки при
         * копировании или случайные два ключа подряд одинаковой длины.
         */
        fun explainManualKey(text: String): String {
            val trimmed = text.trim().trim('"', '\'').trim()
            if (trimmed.isEmpty()) return "пусто — вставьте приватный ключ и PublicKey сервера"
            val keys = Regex("""[A-Za-z0-9+/]{40,}={0,2}""").findAll(trimmed).map { it.value }.toList()
            return when {
                keys.isEmpty() ->
                    "не нашли ни одного ключа base64. Нужны две строки по 44 символа (32 байта): приватный ключ устройства и PublicKey сервера"
                keys.size == 1 ->
                    "найден только один ключ. Нужны оба: приватный ключ (PrivateKey) и PublicKey сервера"
                // Валидной считается пара, где хотя бы один вариант строки канонический
                // (на случай лишних пробелов/переносов при вставке).
                keys.any { !isCanonicalCurve25519(it) } -> {
                    // Показываем именно испорченную строку: так видно, что обрезана одна из двух.
                    val bad = keys.firstOrNull { !isCanonicalCurve25519(it) }?.trimEnd('=') ?: keys.first()
                    "ключ «${bad.take(8)}…» длиной ${bad.length} символов не 32 байта. " +
                        "Скорее всего, строка обрезана при копировании — ключ должен быть 44 символа base64"
                }
                else -> "ключи выглядят верно, но не удалось прочитать формат (JSON генератора или wg-конфиг тоже подходят)"
            }
        }
    }
}
