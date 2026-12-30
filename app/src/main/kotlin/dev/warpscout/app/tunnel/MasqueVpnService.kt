package dev.warpscout.app.tunnel

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import dev.warpscout.core.crypto.Crypto
import dev.warpscout.app.R
import dev.warpscout.core.net.MasqueProbe
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * beta56: живой MASQUE-туннель (CONNECT-IP по QUIC к Cloudflare, RFC 9484-стиль)
 * рядом с AWG (WarpVpnService). Beta-версия живёт в основном процессе: лог идёт
 * напрямую в журнал приложения через [logSink], устройство берётся из того же
 * файла, что и у MASQUE-пробника (masque-device3.txt).
 *
 * Порядок: сокет QUIC защищается protect() мгновенно после создания (ещё до
 * handshake), TUN поднимается только после CONNECT_200 (onTunnelReady) — иначе
 * пакеты handshake закольцевались бы в собственный туннель.
 */
class MasqueVpnService : VpnService() {

    private val cancelled = AtomicBoolean(false)
    private val tunToSession = ConcurrentLinkedQueue<ByteArray>()
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var tunReadCount = 0 // beta60: всего пакетов прочитано из TUN (для heartbeat)
    @Volatile private var edgeIndex = 0 // beta63: начальный эдж очереди (из intent)
    @Volatile private var currentEdgeIp: String = "" // beta68: эдж текущей сессии (для UI)
    @Volatile private var startReason = 0 // beta64: 0=ручной, 1=основной выход, 2=запасной (второй)
    @Volatile private var tunOutStream: FileOutputStream? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // foreground — первым действием: после startForegroundService() на это ~5 секунд.
        runCatching { startForegroundCompat("MASQUE: подключение…") }
        if (intent?.action == ACTION_STOP) {
            shutdown()
            runCatching { stopSelf() }
            return START_NOT_STICKY
        }
        edgeIndex = intent?.getIntExtra(EXTRA_EDGE, 0) ?: 0 // beta63
        startReason = intent?.getIntExtra(EXTRA_REASON, 0) ?: 0 // beta64
        if (running) return START_NOT_STICKY
        running = true
        val deviceFile = File(filesDir, "masque-device3.txt")
        Thread({
            // beta60: heartbeat TUN-read каждые 10 с (виден даже при нуле трафика и погашенном экране)
            Thread({
                while (!cancelled.get()) {
                    try { Thread.sleep(10_000) } catch (e: InterruptedException) { break }
                    // beta61: безусловно каждые 10 с (хвост экспорта обязан видеть счётчик)
                    logLine("MASQUE-TUN: TUN-read всего = $tunReadCount пакетов")
                }
            }, "ws-masque-tun-hb").apply { isDaemon = true; start() }
            // beta64: очередь эджей по рангу последнего скана (лучший первый), неранжированные — следом в исходном порядке.
            val rankedEdges: List<Pair<String, String>> = try {
                val mprefs = dev.warpscout.app.Prefs(applicationContext)
                val rank = mprefs.masqueEdgeRank.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                val sorted = if (rank.isEmpty()) EDGES else EDGES.sortedBy { val ix = rank.indexOf(it.first); if (ix < 0) Int.MAX_VALUE else ix }
                // beta70: отмеченный резерв — второй в очереди (первая замена после рабочей точки), как резервная у WARP.
                val backup = mprefs.masqueEdgeBackup
                if (backup.isNotBlank() && sorted.size > 1 && sorted.any { it.first == backup } && sorted[1].first != backup) {
                    val b = sorted.first { it.first == backup }
                    listOf(sorted[0], b) + sorted.filter { it.first != backup && it.first != sorted[0].first }
                } else sorted
            } catch (e: Exception) { EDGES }
            // beta57: переподключение; beta63: очередь MASQUE-эджей с ротацией (2 круга по 4 эджа), пауза 3 с.
            var attempt = 0
            var level = ""
            while (!cancelled.get() && attempt < 8) {
                attempt++
                val edge = rankedEdges[(edgeIndex + attempt - 1) % rankedEdges.size]
                currentEdgeIp = edge.first // beta68
                try {
                    logLine("MASQUE-TUN: попытка $attempt/8: эдж ${edge.first} (SNI ${edge.second})")
                    level = MasqueProbe.runLiveTunnel(
                        savedDeviceFile = deviceFile,
                        edgeIp = edge.first,
                        edgeSni = edge.second,
                        log = { line -> logLine(line) },
                        isCancelled = { cancelled.get() },
                        onSocketReady = { sock ->
                            val ok = runCatching { protect(sock) }.getOrDefault(false)
                            logLine("MASQUE-TUN: protect(sock) = $ok")
                        },
                        onTunnelReady = { establishTun() },
                        tunIn = { tunToSession.poll() },
                        tunOut = { pkt -> writeTun(pkt) }
                    )
                } catch (e: Exception) {
                    logLine("MASQUE-TUN: необработанная ошибка: ${e.javaClass.simpleName}: ${e.message}")
                    level = "CRASH"
                }
                closeTun()
                if (cancelled.get()) break // beta68: попыток — до 8 (2 круга по очереди), как в логе
                logLine("MASQUE-TUN: сессия завершена ($level) — перезапуск ${attempt + 1}/8 через 3 с")
                var waited = 0
                while (waited < 3000 && !cancelled.get()) {
                    try { Thread.sleep(200) } catch (e: InterruptedException) { break }
                    waited += 200
                }
            }
            logLine("MASQUE-TUN: сессия завершена ($level)")
            closeTun()
            liveEdge = "" // beta68
            running = false
            runCatching { stopSelf() }
        }, "ws-masque-tun").apply { isDaemon = true; start() }
        return START_NOT_STICKY
    }

    /** TUN поднимается после CONNECT_200: 172.16.0.2/32, MTU 1280, 0.0.0.0/0, DNS 1.1.1.1. */
    private fun establishTun() {
        val builder = Builder()
            .setSession("WilyScout MASQUE")
            .setMtu(1280)
            .addAddress("172.16.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addAddress("fd00::2", 128) // beta62: адрес нужен, чтобы маршрут ::/0 встал
            .addRoute("::", 0) // beta62: IPv6 туннелируется в никуда (читатель дропает не-IPv4) — нет утечки мимо туннеля
            .setBlocking(true) // beta61: fd обязан быть блокирующим, иначе read() может хоронить читателя
        applyPerApp(builder, startReason) // beta63/beta64: per-app как у AWG
        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            logLine("MASQUE-TUN: TUN не поднялся (establish() == null: нет разрешения VPN или другой туннель активен) — останавливаю сессию")
            cancelled.set(true)
            return
        }
        tunFd = pfd
        tunOutStream = FileOutputStream(pfd.fileDescriptor)
        tunUp = true
        liveEdge = currentEdgeIp // beta68: живой эдж виден UI (карточка точек)
        startForegroundCompat("MASQUE: туннель работает")
        logLine("MASQUE-TUN: TUN поднят (172.16.0.2/32, MTU 1280, маршрут 0.0.0.0/0, DNS 1.1.1.1, fd=${pfd.fd})")
        Thread({
            val buf = ByteArray(16384)
            val input = FileInputStream(pfd.fileDescriptor)
            var readCount = 0
            try {
                while (!cancelled.get()) {
                    val n = try {
                        input.read(buf)
                    } catch (e: Exception) {
                        // beta61: BlockingIOException (нет в Android classpath — по имени класса) не хоронит читателя
                        if (e.javaClass.simpleName == "BlockingIOException") { Thread.sleep(10); continue }
                        throw e
                    }
                    if (n < 0) {
                        if (cancelled.get() || tunFd == null) break
                        Thread.sleep(10); continue // beta61: пустой read != конец TUN
                    }
                    if (n == 0) continue
                    if ((buf[0].toInt() ushr 4) != 4) continue // beta56: только IPv4
                    tunToSession.offer(buf.copyOf(n))
                    readCount++
                    tunReadCount = readCount
                    // beta59: первые пакеты из TUN крупно + счётчик чтений
                    if (readCount <= 3) {
                        logLine("MASQUE-TUN: TUN-read #$readCount: $n Б hex=${Crypto.hex(buf.copyOf(minOf(48, n)))}")
                    } else if (readCount % 50 == 0) {
                        logLine("MASQUE-TUN: TUN-read: всего $readCount пакетов")
                    }
                }
            } catch (e: Exception) {
                if (!cancelled.get()) logLine("MASQUE-TUN: чтение TUN оборвалось: ${e.javaClass.simpleName}: ${e.message}")
            }
        }, "ws-masque-tun-rd").apply { isDaemon = true; start() }
        // beta61: самопроверка — собственный DNS-запрос НЕзащищённым сокетом обязан пройти TUN->насос->сервер->обратно
        Thread({
            try {
                Thread.sleep(1500)
                if (cancelled.get()) return@Thread
                val sock = java.net.DatagramSocket() // beta61: специально НЕ protect() — иначе мимо TUN
                try {
                    sock.soTimeout = 6000
                    val q = buildSelfDnsQuery()
                    sock.send(java.net.DatagramPacket(q, q.size, java.net.InetAddress.getByName("1.1.1.1"), 53))
                    logLine("MASQUE-TUN: самопроверка: DNS-запрос ушёл сокетом (1.1.1.1:53) — жду проход через TUN")
                    val rbuf = ByteArray(1500)
                    val respPkt = java.net.DatagramPacket(rbuf, rbuf.size)
                    sock.receive(respPkt)
                    logLine("MASQUE-TUN: САМОПРОВЕРКА ПРОЙДЕНА: DNS-ответ ${respPkt.length} Б вернулся через TUN от ${respPkt.address}")
                } finally { runCatching { sock.close() } }
            } catch (e: Exception) {
                if (!cancelled.get()) logLine("MASQUE-TUN: самопроверка DNS через TUN не ответила (${e.javaClass.simpleName}: ${e.message})")
            }
        }, "ws-masque-selftest").apply { isDaemon = true; start() }
    }

    /** beta61: DNS-запрос A example.com (id=0x4242) для самопроверки пути сокет->TUN. */
    private fun buildSelfDnsQuery(): ByteArray {
        val qname = byteArrayOf(7) + "example".toByteArray(Charsets.US_ASCII) + byteArrayOf(3) + "com".toByteArray(Charsets.US_ASCII) + byteArrayOf(0)
        val out = ByteArray(12 + qname.size + 4)
        out[0] = 0x42; out[1] = 0x42 // transaction id
        out[2] = 0x01 // RD=1
        out[5] = 1 // QDCOUNT=1
        System.arraycopy(qname, 0, out, 12, qname.size)
        out[out.size - 3] = 1 // QTYPE=A
        out[out.size - 1] = 1 // QCLASS=IN
        return out
    }

    /** beta63/beta64: per-app маршрутизация. Основной выход MASQUE (reason=1) — весь трафик;
     *  запасной (reason=2) — приложения, назначенные MASQUE; ручной — правила appsMode как у AWG. */
    private fun applyPerApp(builder: VpnService.Builder, reason: Int) {
        try {
            val prefs = dev.warpscout.app.Prefs(applicationContext)
            if (reason == 1) {
                logLine("MASQUE-TUN: приложения: основной выход MASQUE — весь трафик через MASQUE")
                return
            }
            if (reason == 2) {
                val mApps = prefs.masqueApps.filter { it != packageName }
                if (mApps.isNotEmpty()) {
                    runCatching { builder.addAllowedApplication(packageName) }
                    mApps.forEach { runCatching { builder.addAllowedApplication(it) } }
                    logLine("MASQUE-TUN: приложения: назначенные MASQUE (${mApps.size} + своё)")
                    return
                }
            }
            val selected = prefs.appsSelected.filter { it != packageName }
            when (prefs.appsMode) {
                dev.warpscout.app.Prefs.APPS_ONLY -> {
                    if (selected.isEmpty()) {
                        logLine("MASQUE-TUN: приложения: режим «только выбранные», но список пуст — идут все")
                    } else {
                        runCatching { builder.addAllowedApplication(packageName) }
                        selected.forEach { runCatching { builder.addAllowedApplication(it) } }
                        logLine("MASQUE-TUN: приложения: только выбранные (${selected.size} + своё)")
                    }
                }
                dev.warpscout.app.Prefs.APPS_EXCEPT -> {
                    selected.forEach { runCatching { builder.addDisallowedApplication(it) } }
                    logLine("MASQUE-TUN: приложения: все, кроме выбранных (${selected.size})")
                }
            }
        } catch (e: Exception) {
            logLine("MASQUE-TUN: per-app не применился: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun writeTun(pkt: ByteArray) {
        val fos = tunOutStream ?: return
        synchronized(fos) { fos.write(pkt) }
    }

    private fun closeTun() {
        tunUp = false
        runCatching { tunOutStream?.close() }
        runCatching { tunFd?.close() }
        tunOutStream = null
        tunFd = null
    }

    private fun shutdown() {
        cancelled.set(true)
        liveEdge = "" // beta68
        closeTun()
    }

    override fun onRevoke() {
        logLine("MASQUE-TUN: система отозвала VPN (поднят другой туннель?) — останавливаюсь")
        shutdown()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            runCatching { nm.deleteNotificationChannel("masque_vpn") } // beta69: сносим старый канал (важность у канала не меняется после создания)
            if (nm.getNotificationChannel(CHANNEL) == null) {
                val ch = NotificationChannel(CHANNEL, "MASQUE tunnel", NotificationManager.IMPORTANCE_MIN)
                ch.setShowBadge(false) // beta69: индикатор-точку на иконке приложения не показываем
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun startForegroundCompat(text: String) {
        createChannel()
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, dev.warpscout.app.MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            this, 1,
            Intent(this, MasqueVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_blank)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setContentIntent(open)
            .addAction(0, getString(R.string.notif_stop), stopPi)
            .build()
        // Тип — specialUse (см. манифест); на 34+ передаём явно.
        if (Build.VERSION.SDK_INT >= 34) {
            runCatching { startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) }
                .recoverCatching { startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC) }
                .recoverCatching { startForeground(NOTIF_ID, n) }
        } else {
            runCatching { startForeground(NOTIF_ID, n) }
        }
    }

    private fun logLine(line: String) {
        // beta58: таймстемп — иначе события MASQUE нельзя соотнести с журналом AWG по времени.
        val stamped = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US).format(java.util.Date()) + " " + line
        val sink = logSink
        if (sink != null) sink(stamped)
        else runCatching { dev.warpscout.app.TunnelDebug.stage(stamped) }
    }

    companion object {
        private const val ACTION_STOP = "dev.warpscout.app.tunnel.MASQUE_STOP"
        private const val CHANNEL = "masque_vpn_q" // beta69: новый id — старый канал мог остаться от старых бета с бейджем
        private const val NOTIF_ID = 4242

        @Volatile var running = false
        @Volatile var tunUp = false
        @Volatile var liveEdge: String = "" // beta68: эдж живого туннеля ("" — не работает)
        @Volatile var logSink: ((String) -> Unit)? = null

        /** beta57: старт + ожидание живого TUN (для автофолбэка и скана точек). */
        fun startAndAwaitUp(context: Context, timeoutMs: Long, reason: Int = 0, edgeIndex: Int = 0): Boolean {
            if (tunUp) return true
            val started = runCatching { start(context, edgeIndex, reason) }.isSuccess
            if (!started) return false
            val deadline = System.currentTimeMillis() + timeoutMs
            // beta63: grace-период старта сервиса — иначе poll видит running=false до onStartCommand
            // и возвращает ложный false, хотя сервис поднимается следом (поле beta62: 4-11 мс).
            val graceDeadline = System.currentTimeMillis() + 3000
            while (System.currentTimeMillis() < deadline) {
                if (tunUp) return true
                if (!running && System.currentTimeMillis() > graceDeadline) return tunUp
                try { Thread.sleep(150) } catch (e: InterruptedException) { break }
            }
            return tunUp
        }

        // beta63: очередь MASQUE-эджей Cloudflare (подсети 162.159.198/199.*)
        val EDGES: List<Pair<String, String>> = listOf(
            "162.159.198.2" to "www.cloudflare.com",
            "162.159.198.1" to "www.cloudflare.com",
            "162.159.199.2" to "www.cloudflare.com",
            "162.159.199.1" to "www.cloudflare.com"
        )
        private const val EXTRA_EDGE = "extra_edge"
        private const val EXTRA_REASON = "extra_reason" // beta64

        fun start(context: Context, edgeIndex: Int = 0, reason: Int = 0) {
            val i = Intent(context, MasqueVpnService::class.java).putExtra(EXTRA_EDGE, edgeIndex).putExtra(EXTRA_REASON, reason)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
        }

        fun stop(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, MasqueVpnService::class.java).setAction(ACTION_STOP)
                )
            }
            runCatching { context.stopService(Intent(context, MasqueVpnService::class.java)) }
        }
    }
}
