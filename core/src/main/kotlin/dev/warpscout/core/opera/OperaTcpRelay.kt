package dev.warpscout.core.opera

import dev.warpscout.core.dpi.ByteRing
import dev.warpscout.core.dpi.TcpPacket
import dev.warpscout.core.dpi.TlsHello
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.InetAddress
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.withLock

/**
 * Manages the active [OperaSession] and rotates across discovered proxies on repeated failures.
 * Never falls back to WARP or direct connections when no session is available (fail-closed).
 */
class OperaUpstreamPool(
    dialer: OperaDialer,
    private val connectTimeoutMs: Int = OperaApi.DEFAULT_TIMEOUT_MS,
    private val useTls: Boolean = true,
    private val socketFactory: SSLSocketFactory = OperaTls.defaultSocketFactory(),
    private val failThreshold: Int = 3,
    private val onAuthExpired: () -> Unit = {},
    private val onAllFailed: () -> Unit = {},
    private val log: (String) -> Unit = {},
    sniOverride: String? = null,
    private val onProxy502: ((OperaSession, OperaProxy) -> Unit)? = null,
) {
    private class AttemptPick(
        val session: OperaSession,
        val proxy: OperaProxy,
        val idx: Int,
        val isAlternate: Boolean,
    )

    private val dialerRef = AtomicReference(dialer)
    private val sniRef = AtomicReference<String?>(sniOverride)
    private val sessionRef = AtomicReference<OperaSession?>(null)
    private val lock = Any()
    private var proxyIndex = 0
    private var consecutiveFails = 0
    private val failed500Hosts = LinkedHashSet<String>()
    private val bad502Indices = HashSet<Int>()
    private var tcpFailWaveAtMs = 0L
    private var tcpWrapCount = 0
    private val authSignaled = AtomicBoolean(false)

    @Volatile private var dialSem: Semaphore? = null
    @Volatile private var minDialGapMs = 0L
    @Volatile private var maxDialGapMs = 0L
    @Volatile private var curDialGapMs = 0L
    @Volatile private var connectAttempts = 1
    @Volatile private var tcpConnectTimeoutMs = 0
    @Volatile private var failBurstWindowMs = 0L
    @Volatile private var maxTcpWraps = 0
    @Volatile private var onRetryHook: (() -> Unit)? = null
    private val dialPaceLock = Any()
    private var lastDialAtMs = 0L

    /** Replaces the outbound dialer and optional wire SNI override for subsequent tunnels. */
    fun setTransport(dialer: OperaDialer, sniOverride: String?) {
        dialerRef.set(dialer)
        sniRef.set(sniOverride)
    }

    /**
     * Configures optional concurrency cap, TCP SYN pacing, and SYN-level retries for direct mode.
     * Calling with defaults restores legacy single-attempt unlimited behavior.
     */
    fun setDialPolicy(
        maxConcurrentDials: Int = 0,
        minDialGapMs: Long = 0L,
        maxDialGapMs: Long = minDialGapMs,
        connectAttempts: Int = 1,
        tcpConnectTimeoutMs: Int = 0,
        failBurstWindowMs: Long = 0L,
        maxTcpWraps: Int = 0,
        onRetry: (() -> Unit)? = null,
    ) {
        this.dialSem = if (maxConcurrentDials > 0) Semaphore(maxConcurrentDials, true) else null
        val lo = minDialGapMs.coerceAtLeast(0L)
        val hi = maxDialGapMs.coerceAtLeast(lo)
        this.minDialGapMs = lo
        this.maxDialGapMs = hi
        synchronized(dialPaceLock) {
            this.curDialGapMs = lo
            this.lastDialAtMs = 0L
        }
        this.connectAttempts = connectAttempts.coerceIn(1, 6)
        this.tcpConnectTimeoutMs = tcpConnectTimeoutMs.coerceAtLeast(0)
        this.failBurstWindowMs = failBurstWindowMs.coerceAtLeast(0L)
        this.maxTcpWraps = maxTcpWraps.coerceIn(0, 4)
        this.onRetryHook = onRetry
    }

    fun setSession(session: OperaSession?, preferredIndex: Int = 0) {
        synchronized(lock) {
            sessionRef.set(session)
            proxyIndex = if (session != null && session.proxies.isNotEmpty()) {
                preferredIndex.coerceIn(0, session.proxies.lastIndex)
            } else 0
            consecutiveFails = 0
            failed500Hosts.clear()
            bad502Indices.clear()
            tcpFailWaveAtMs = 0L
            tcpWrapCount = 0
            authSignaled.set(false)
        }
    }

    fun currentSession(): OperaSession? = sessionRef.get()

    fun isReady(): Boolean = sessionRef.get()?.proxies?.isNotEmpty() == true

    fun currentProxy(): OperaProxy? = synchronized(lock) {
        val s = sessionRef.get() ?: return null
        if (s.proxies.isEmpty()) return null
        s.proxies[proxyIndex % s.proxies.size]
    }

    @Throws(IOException::class)
    fun openTunnel(
        targetHost: String,
        targetPort: Int,
        timeoutMs: Int = connectTimeoutMs,
        isAlive: () -> Boolean = { true },
    ): OperaTunnelStream {
        val totalBudgetMs = timeoutMs.coerceAtLeast(500)
        val deadlineMs = System.currentTimeMillis() + totalBudgetMs.toLong()
        val attempts = connectAttempts
        val perAttemptTcpTo = tcpConnectTimeoutMs
        var lastErr: IOException? = null
        var primarySession: OperaSession? = null
        var primaryIdx = 0

        for (attempt in 0 until attempts) {
            if (!isAlive()) throw IOException("соединение закрыто")
            val remNow = (deadlineMs - System.currentTimeMillis()).toInt()
            if (attempt > 0 && remNow < 600) break
            val pick = synchronized(lock) {
                val s = sessionRef.get()
                if (s == null || s.proxies.isEmpty()) throw IOException("Opera VPN не подключён")
                val n = s.proxies.size
                val curIdx = proxyIndex % n
                var pickIdx = curIdx
                if (attempt >= 2 && n > 1) {
                    val startOffset = attempt - 1
                    for (step in 0 until n - 1) {
                        val cand = (curIdx + startOffset + step) % n
                        if (cand == curIdx) continue
                        if (cand !in bad502Indices) {
                            pickIdx = cand
                            break
                        }
                    }
                }
                AttemptPick(s, s.proxies[pickIdx], pickIdx, pickIdx != curIdx)
            }
            if (attempt == 0) {
                primarySession = pick.session
                primaryIdx = pick.idx
            }

            val sem = dialSem
            val semReleased = AtomicBoolean(false)
            var semAcquired = false
            fun releaseSem() {
                if (sem != null && semAcquired && semReleased.compareAndSet(false, true)) {
                    sem.release()
                }
            }
            try {
                if (sem != null) {
                    while (!semAcquired) {
                        if (!isAlive()) throw IOException("соединение закрыто")
                        if (sessionRef.get() !== pick.session) throw IOException("Opera VPN не подключён")
                        val waitRem = deadlineMs - System.currentTimeMillis()
                        if (waitRem <= 200L) throw SocketTimeoutException("очередь подключения Opera переполнена")
                        val slice = minOf(waitRem, 250L)
                        semAcquired = try {
                            sem.tryAcquire(slice, TimeUnit.MILLISECONDS)
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                            throw IOException("соединение прервано")
                        }
                    }
                }
                val gap = curDialGapMs
                if (gap > 0L) {
                    val sleepMs = synchronized(dialPaceLock) {
                        val now = System.currentTimeMillis()
                        val waitUntil = maxOf(now, lastDialAtMs + curDialGapMs)
                        lastDialAtMs = waitUntil
                        waitUntil - now
                    }
                    if (sleepMs > 0L && !sleepChecked(sleepMs, deadlineMs - 250L, isAlive)) {
                        if (!isAlive()) throw IOException("соединение закрыто")
                        throw SocketTimeoutException("failed to connect: очередь подключения")
                    }
                }
                if (!isAlive()) throw IOException("соединение закрыто")
                val baseDialer = dialerRef.get()
                val pacedDialer = if (sem != null || maxDialGapMs > 0L) {
                    OperaDialer { h, p, to ->
                        try {
                            val d = baseDialer.connect(h, p, to)
                            if (maxDialGapMs > minDialGapMs) {
                                synchronized(dialPaceLock) {
                                    curDialGapMs = (curDialGapMs - 20L).coerceAtLeast(minDialGapMs)
                                }
                            }
                            d
                        } catch (de: IOException) {
                            if (maxDialGapMs > minDialGapMs && isTransientTcpConnectError(de)) {
                                synchronized(dialPaceLock) {
                                    curDialGapMs = (curDialGapMs + 40L).coerceAtMost(maxDialGapMs)
                                }
                            }
                            throw de
                        } finally {
                            releaseSem()
                        }
                    }
                } else {
                    baseDialer
                }
                val remCall = (deadlineMs - System.currentTimeMillis()).toInt().coerceAtLeast(500)
                val tcpTo = if (perAttemptTcpTo > 0) minOf(perAttemptTcpTo, remCall) else remCall
                val stream = OperaProxyClient.openTunnel(
                    proxy = pick.proxy,
                    session = pick.session,
                    targetHost = targetHost,
                    targetPort = targetPort,
                    dialer = pacedDialer,
                    timeoutMs = remCall,
                    useTls = useTls,
                    socketFactory = socketFactory,
                    sniOverride = sniRef.get(),
                    tcpConnectTimeoutMs = tcpTo,
                )
                releaseSem()
                synchronized(lock) {
                    if (sessionRef.get() === pick.session && proxyIndex == pick.idx) {
                        consecutiveFails = 0
                        failed500Hosts.clear()
                        tcpFailWaveAtMs = 0L
                        tcpWrapCount = 0
                    } else if (sessionRef.get() === pick.session && pick.isAlternate) {
                        tcpFailWaveAtMs = 0L
                        tcpWrapCount = 0
                    }
                }
                return stream
            } catch (e: OperaAuthException) {
                releaseSem()
                if (authSignaled.compareAndSet(false, true)) {
                    log("Opera VPN: прокси вернул 407 — запрашиваю обновление пароля")
                    runCatching { onAuthExpired() }
                }
                throw e
            } catch (e: OperaConnectException) {
                releaseSem()
                lastErr = e
                if (pick.isAlternate) {
                    if (e.statusCode == 502) {
                        val added = synchronized(lock) {
                            sessionRef.get() === pick.session && bad502Indices.add(pick.idx)
                        }
                        if (added) runCatching { onProxy502?.invoke(pick.session, pick.proxy) }
                        if (attempt + 1 < attempts) continue
                    }
                    throw e
                }
                if (e.statusCode == 500) {
                    recordFailure(pick.session, pick.idx, e, distinctHost500 = targetHost)
                } else if (e.isProxyFailure) {
                    recordFailure(pick.session, pick.idx, e)
                }
                throw e
            } catch (e: IOException) {
                releaseSem()
                lastErr = e
                if (!isAlive()) throw e
                val isTcpErr = isTransientTcpConnectError(e)
                if (isTcpErr && attempt + 1 < attempts && sessionRef.get() === pick.session) {
                    runCatching { onRetryHook?.invoke() }
                    val isTo = e is SocketTimeoutException || e.cause is SocketTimeoutException
                    val backoff = if (isTo) {
                        60L
                    } else {
                        (150L shl attempt.coerceAtMost(2)).coerceAtMost(600L)
                    }
                    if (!sleepChecked(backoff, deadlineMs - 500L, isAlive)) break
                    continue
                }
                val recSess = primarySession ?: pick.session
                val recIdx = if (recSess === pick.session && !pick.isAlternate) pick.idx else primaryIdx
                recordFailure(recSess, recIdx, e, isTcpConnect = isTcpErr)
                throw e
            } finally {
                releaseSem()
            }
        }
        val err = lastErr ?: SocketTimeoutException("failed to connect: истекло время ожидания")
        if (isAlive() && primarySession != null) {
            recordFailure(primarySession!!, primaryIdx, err, isTcpConnect = isTransientTcpConnectError(err))
        }
        throw err
    }

    private fun sleepChecked(ms: Long, stopAtMs: Long, isAlive: () -> Boolean): Boolean {
        var left = minOf(ms, stopAtMs - System.currentTimeMillis())
        if (left <= 0L) return isAlive() && System.currentTimeMillis() < stopAtMs
        while (left > 0L) {
            if (!isAlive()) return false
            val slice = minOf(left, 100L)
            try {
                Thread.sleep(slice)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
            left = minOf(left - slice, stopAtMs - System.currentTimeMillis())
        }
        return isAlive()
    }

    private fun recordFailure(
        session: OperaSession,
        idx: Int,
        e: IOException,
        distinctHost500: String? = null,
        isTcpConnect: Boolean = false,
    ) {
        var exhausted = false
        var switchedTo: OperaProxy? = null
        var marked502: OperaProxy? = null
        synchronized(lock) {
            if (sessionRef.get() !== session || proxyIndex != idx) return
            val is502 = e is OperaConnectException && e.statusCode == 502
            if (isTcpConnect && failBurstWindowMs > 0L) {
                val now = System.currentTimeMillis()
                if (tcpFailWaveAtMs != 0L && now - tcpFailWaveAtMs < failBurstWindowMs) return
                tcpFailWaveAtMs = now
            }
            val effThreshold = if (is502) minOf(failThreshold, 2).coerceAtLeast(1) else failThreshold
            val tripped = if (distinctHost500 != null) {
                // Individual Opera nodes return HTTP 500 for single unreachable/IPv6-only targets
                // (e.g. get-v6.2ip.io); only rotate once [failThreshold] distinct hosts fail in a row.
                failed500Hosts.add(distinctHost500.trim().lowercase(Locale.US))
                failed500Hosts.size >= effThreshold
            } else {
                consecutiveFails++
                consecutiveFails >= effThreshold
            }
            if (tripped) {
                val curProxy = session.proxies[proxyIndex]
                if (is502 && bad502Indices.add(proxyIndex)) {
                    marked502 = curProxy
                }
                consecutiveFails = 0
                failed500Hosts.clear()
                tcpFailWaveAtMs = 0L
                val n = session.proxies.size
                var nextIdx = -1
                for (i in proxyIndex + 1 until n) {
                    if (i !in bad502Indices) {
                        nextIdx = i
                        break
                    }
                }
                if (nextIdx >= 0) {
                    proxyIndex = nextIdx
                    switchedTo = session.proxies[nextIdx]
                } else if (distinctHost500 != null) {
                    // HTTP 500 proves the Opera proxy itself completed TLS and answered HTTP
                    // (e.g. Google telemetry / IPv6-only targets failing on Opera's side); wrap
                    // around and keep the tunnel alive instead of falsely pausing all apps.
                    val firstGood = (0 until n).firstOrNull { it !in bad502Indices }
                    if (firstGood != null) {
                        switchedTo = if (firstGood != proxyIndex) session.proxies[firstGood] else null
                        proxyIndex = firstGood
                    } else {
                        proxyIndex = 0
                        sessionRef.set(null)
                        exhausted = true
                    }
                } else if (isTcpConnect && tcpWrapCount < maxTcpWraps) {
                    val firstGood = (0 until n).firstOrNull { it !in bad502Indices }
                    if (firstGood != null) {
                        tcpWrapCount++
                        switchedTo = if (firstGood != proxyIndex) session.proxies[firstGood] else null
                        proxyIndex = firstGood
                    } else {
                        proxyIndex = 0
                        sessionRef.set(null)
                        exhausted = true
                    }
                } else {
                    proxyIndex = 0
                    sessionRef.set(null)
                    exhausted = true
                }
            }
        }
        if (marked502 != null) {
            runCatching { onProxy502?.invoke(session, marked502!!) }
        }
        if (switchedTo != null) {
            log("Opera VPN: сбои на сервере (${OperaApi.shortError(e)}), переключаюсь на ${switchedTo!!.tlsServerName} (${switchedTo!!.ip})")
        } else if (exhausted) {
            log("Opera VPN: серверы региона не отвечают — ставлю выход на паузу (fail-closed)")
            runCatching { onAllFailed() }
        }
    }

    companion object {
        fun isTransientTcpConnectError(e: Throwable): Boolean {
            if (e is ConnectException || e is NoRouteToHostException) return true
            val m = e.message?.lowercase(Locale.US).orEmpty()
            if (m.contains("enetunreach") || m.contains("ehostunreach") || m.contains("econnrefused") ||
                m.contains("network is unreachable") || m.contains("no route to host") ||
                m.contains("failed to connect") || m.contains("connect timed out")
            ) return true
            val c = e.cause
            return c != null && c !== e && isTransientTcpConnectError(c)
        }
    }
}

/**
 * Pure-Kotlin userspace TCP relay + strict UDP/QUIC blocker for Opera VPN's dedicated
 * `TunDispatcher` lane (IPv4 + IPv6, all TCP ports, no exposed local listening socket).
 *
 *  • TCP: terminates local TCP from the app's TUN packets (reusing [TcpPacket], [ByteRing],
 *    [TlsHello]), peeks TLS SNI (port 443 / TLS) or HTTP `Host` (port 80) when present so Opera
 *    can resolve the hostname on its side, falls back to the destination IP literal, and opens an
 *    HTTP/1.1 `CONNECT` tunnel via [openTunnel].
 *  • UDP 443 (QUIC): replies with ICMP/ICMPv6 Port Unreachable so browsers fall back to TCP/HTTPS.
 *  • Other UDP / non-TCP: dropped silently (fail-closed; DNS port 53 is kept on WARP earlier by
 *    `AppExitTable`).
 *  • When Opera is not ready ([isReady] returns false), TCP/UDP packets are dropped silently
 *    (fail-closed; never forwarded to WARP).
 */
class OperaTcpRelay(
    private val tunOut: OutputStream,
    private val isReady: () -> Boolean,
    private val openTunnel: (targetHost: String, targetPort: Int, timeoutMs: Int) -> OperaTunnelStream,
    private val connectTimeoutMs: Int = OperaApi.DEFAULT_TIMEOUT_MS,
    private val maxFlows: Int = MAX_FLOWS,
    private val allowBareIpv6: Boolean = true,
    private val clock: () -> Long = System::currentTimeMillis,
    private val log: (String) -> Unit = {},
    private val mtu: Int = 1280,
    private val openTunnelEx: ((targetHost: String, targetPort: Int, timeoutMs: Int, isAlive: () -> Boolean) -> OperaTunnelStream)? = null,
) : Closeable {

    private val random = SecureRandom()
    private val ipIdGen = AtomicInteger(1)
    private val flows = ConcurrentHashMap<FlowKey, Flow>()
    private val recentClosed = ConcurrentHashMap<FlowKey, Long>()
    private val stopped = AtomicBoolean(false)
    private val lastLogByKind = ConcurrentHashMap<String, AtomicLong>()
    @Volatile
    private var readerStream: InputStream? = null

    private val workerSeq = AtomicInteger(0)
    private val pool: ExecutorService = Executors.newCachedThreadPool(ThreadFactory { r ->
        Thread(r, "opera-relay-${workerSeq.incrementAndGet()}").apply { isDaemon = true }
    })

    private val timerThread = Thread({ timerLoop() }, "opera-relay-timer").apply {
        isDaemon = true
        start()
    }

    val opened = AtomicLong(0L)
    val connected = AtomicLong(0L)
    val failed = AtomicLong(0L)
    val failConnect = AtomicLong(0L)
    val failTls = AtomicLong(0L)
    val failHttp = AtomicLong(0L)
    val failOther = AtomicLong(0L)
    val dialRetries = AtomicLong(0L)
    val tunWriteErrors = AtomicLong(0L)
    val quicBlocked = AtomicLong(0L)
    val udpDropped = AtomicLong(0L)
    val blockedNotReady = AtomicLong(0L)
    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)

    /** Reads raw IPv4/IPv6 packets from [laneInput] until EOF or [stop]. */
    fun runLoop(laneInput: InputStream) {
        readerStream = laneInput
        val buf = ByteArray(65536)
        try {
            while (!stopped.get() && !Thread.currentThread().isInterrupted) {
                val n = try {
                    laneInput.read(buf, 0, buf.size)
                } catch (_: IOException) {
                    if (stopped.get()) break
                    break
                }
                if (n < 0) break
                if (n == 0) continue
                onPacket(buf, n)
            }
        } finally {
            readerStream = null
        }
    }

    /** Handles a single raw IP packet belonging to an Opera-assigned app. */
    fun onPacket(packet: ByteArray, len: Int) {
        if (stopped.get() || len < 1 || len > packet.size) return
        if (!isReady()) {
            blockedNotReady.incrementAndGet()
            return
        }
        val ver = (packet[0].toInt() ushr 4) and 0x0F
        if (ver != 4 && ver != 6) return

        // QUIC (UDP 443) -> ICMP Port Unreachable so apps immediately downgrade to HTTPS/TCP.
        if (TcpPacket.isUdpTo(packet, len, 443)) {
            quicBlocked.incrementAndGet()
            val icmp = TcpPacket.portUnreachable(packet, len)
            if (icmp != null) writeTun(icmp)
            return
        }

        val seg = TcpPacket.parse(packet, len)
        if (seg == null) {
            // Non-TCP (other UDP, ICMP, etc.) -> drop strictly (fail-closed).
            udpDropped.incrementAndGet()
            return
        }

        val key = FlowKey(seg.v6, seg.src, seg.sport, seg.dst, seg.dport)
        val existing = flows[key]
        if (existing != null) {
            existing.lock.withLock { onSegmentLocked(existing, seg) }
            return
        }

        if (seg.has(TcpPacket.RST)) return
        if (!seg.has(TcpPacket.SYN) || seg.has(TcpPacket.ACK)) {
            // Ignore stray FIN/ACK for recently closed flows; reset unknown established packets.
            val closedAt = recentClosed[key]
            if (closedAt == null || clock() - closedAt > RECENT_CLOSED_MS) {
                val rstAck = seg.seq + seg.dataLen + (if (seg.has(TcpPacket.FIN)) 1 else 0)
                sendRaw(
                    v6 = seg.v6,
                    src = seg.dst,
                    dst = seg.src,
                    sport = seg.dport,
                    dport = seg.sport,
                    seq = if (seg.has(TcpPacket.ACK)) seg.ack else 0,
                    ack = if (seg.has(TcpPacket.ACK)) 0 else rstAck,
                    flags = if (seg.has(TcpPacket.ACK)) TcpPacket.RST else (TcpPacket.RST or TcpPacket.ACK),
                    window = 0,
                )
            }
            return
        }

        // New TCP SYN.
        if (flows.size >= maxFlows) {
            sayLimited("Opera VPN: достигнут лимит соединений ($maxFlows) — новое отклонено (RST)")
            sendRaw(
                v6 = seg.v6,
                src = seg.dst,
                dst = seg.src,
                sport = seg.dport,
                dport = seg.sport,
                seq = 0,
                ack = seg.seq + 1,
                flags = TcpPacket.RST or TcpPacket.ACK,
                window = 0,
            )
            return
        }

        val now = clock()
        val iss = random.nextInt()
        val defaultMss = if (seg.v6) (mtu - 60).coerceIn(536, 1440) else (mtu - 40).coerceIn(536, 1460)
        val mss = if (seg.mss in 536..defaultMss) seg.mss else defaultMss
        val flow = Flow(
            key = key,
            iss = iss,
            rcvNxt = seg.seq + 1,
            sndUna = iss,
            sndNxt = iss + 1,
            appWnd = seg.window.coerceAtLeast(1),
            mss = mss,
            createdAt = now,
            lastActivityAt = now,
            lastSendAt = now,
        )
        if (flows.putIfAbsent(key, flow) != null) return
        opened.incrementAndGet()
        recentClosed.remove(key)

        // Reply SYN|ACK.
        flow.lock.withLock {
            sendRaw(
                v6 = key.v6,
                src = key.dst,
                dst = key.src,
                sport = key.dport,
                dport = key.sport,
                seq = iss,
                ack = flow.rcvNxt,
                flags = TcpPacket.SYN or TcpPacket.ACK,
                window = nextWindowLocked(flow),
                mss = mss,
            )
        }

        try {
            pool.execute { runUpstream(flow) }
        } catch (_: Exception) {
            flow.lock.withLock { closeLocked(flow, sendRst = true) }
        }
    }

    /** Immediately resets all active TCP flows (e.g. when Opera drops mid-session). */
    fun resetFlows() {
        val snapshot = flows.values.toList()
        for (f in snapshot) {
            f.lock.withLock { closeLocked(f, sendRst = true) }
        }
    }

    fun activeFlowCount(): Int = flows.size

    fun summary(): String {
        val failTotal = failed.get()
        val failDetail = if (failTotal > 0L) {
            val parts = ArrayList<String>(4)
            val fc = failConnect.get()
            if (fc > 0L) parts.add("tcp=$fc")
            val ft = failTls.get()
            if (ft > 0L) parts.add("tls=$ft")
            val fh = failHttp.get()
            if (fh > 0L) parts.add("http=$fh")
            val fo = failOther.get()
            if (fo > 0L) parts.add("other=$fo")
            if (parts.isNotEmpty()) " [${parts.joinToString(", ")}]" else ""
        } else ""
        val retries = dialRetries.get()
        val retryPart = if (retries > 0L) ", повторов TCP $retries" else ""
        val tunErrs = tunWriteErrors.get()
        val tunErrPart = if (tunErrs > 0L) ", ошибок tun $tunErrs" else ""
        return "Opera VPN: соединений ${opened.get()} (успешно ${connected.get()}, сбоев $failTotal$failDetail)$retryPart, " +
            "трафик ↑${formatBytes(bytesUp.get())} ↓${formatBytes(bytesDown.get())}, " +
            "QUIC отклонено ${quicBlocked.get()}, прочий UDP отброшен ${udpDropped.get()}" +
            (if (blockedNotReady.get() > 0L) ", придержано ${blockedNotReady.get()}" else "") +
            tunErrPart
    }

    override fun close() = stop()

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        runCatching { readerStream?.close() }
        resetFlows()
        timerThread.interrupt()
        pool.shutdownNow()
        runCatching { timerThread.join(300L) }
        runCatching { pool.awaitTermination(300L, TimeUnit.MILLISECONDS) }
    }

    private fun onSegmentLocked(f: Flow, seg: TcpPacket.Seg) {
        if (f.state == STATE_CLOSED) return
        val now = clock()
        f.lastActivityAt = now

        if (seg.has(TcpPacket.RST)) {
            closeLocked(f, sendRst = false)
            return
        }

        // Duplicate SYN while still in SYN_RCVD -> re-send SYN|ACK.
        if (seg.has(TcpPacket.SYN) && !seg.has(TcpPacket.ACK) && f.state == STATE_SYN_RCVD) {
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = f.iss,
                ack = f.rcvNxt,
                flags = TcpPacket.SYN or TcpPacket.ACK,
                window = nextWindowLocked(f),
                mss = f.mss,
            )
            f.lastSendAt = now
            return
        }

        if (!seg.has(TcpPacket.ACK)) return

        if (f.state == STATE_SYN_RCVD) {
            if (seg.ack != f.iss + 1) return
            f.state = STATE_ESTABLISHED
            f.sndUna = f.iss + 1
            f.appWnd = seg.window
            f.retries = 0
            f.rtoMs = INIT_RTO_MS
            f.cond.signalAll()
        } else {
            f.appWnd = seg.window
            val acked = seg.ack - f.sndUna
            val maxAckable = f.downSent + (if (f.finSent) 1 else 0)
            if (acked in 1..maxAckable) {
                val dataAcked = minOf(acked, f.downSent)
                if (dataAcked > 0) {
                    f.down.drop(dataAcked)
                    f.downSent -= dataAcked
                }
                if (f.finSent && acked > dataAcked) {
                    f.finAcked = true
                }
                f.sndUna += acked
                f.retries = 0
                f.rtoMs = INIT_RTO_MS
                f.lastSendAt = now
                f.cond.signalAll()
            }
        }

        var needAck = false
        if (seg.dataLen > 0) {
            val delta = f.rcvNxt - seg.seq
            if (delta >= 0) {
                val avail = seg.dataLen - delta
                if (avail > 0 && !f.upFin) {
                    val take = minOf(avail, f.up.free())
                    if (take > 0) {
                        f.up.write(seg.data, seg.dataOff + delta, take)
                        f.rcvNxt += take
                        needAck = true
                        f.cond.signalAll()
                    }
                    if (take < avail) needAck = true
                } else {
                    // Duplicate data (already received).
                    needAck = true
                }
            } else {
                // Out-of-order segment -> drop and send duplicate ACK.
                needAck = true
            }
        }

        if (seg.has(TcpPacket.FIN) && !f.upFin) {
            val finSeq = seg.seq + seg.dataLen
            if (finSeq == f.rcvNxt) {
                f.upFin = true
                f.rcvNxt++
                needAck = true
                f.cond.signalAll()
            }
        }

        val sent = flushDownLocked(f, now)
        if (needAck && !sent) {
            sendAckLocked(f)
        }
        if (f.finAcked && f.upFin) {
            closeLocked(f, sendRst = false)
        }
    }

    private fun runUpstream(f: Flow) {
        val peeked = peekTargetHost(f)
        if (stopped.get() || f.lock.withLock { f.state == STATE_CLOSED }) return
        if (peeked == null && f.key.v6 && !allowBareIpv6) {
            // Opera's free proxies reject bare IPv6 CONNECT literals with HTTP 500 after ~10 s;
            // reset immediately so apps (Happy Eyeballs) switch to IPv4 with SNI right away.
            f.lock.withLock { closeLocked(f, sendRst = true) }
            return
        }
        val targetHost = peeked ?: ipText(f.key.dst)
        if (targetHost.isEmpty()) {
            f.lock.withLock { closeLocked(f, sendRst = true) }
            return
        }

        val flowAlive: () -> Boolean = { !stopped.get() && !f.closed }
        val tunnel = try {
            val ex = openTunnelEx
            if (ex != null) {
                ex(targetHost, f.key.dport, connectTimeoutMs, flowAlive)
            } else {
                openTunnel(targetHost, f.key.dport, connectTimeoutMs)
            }
        } catch (e: IOException) {
            if (!flowAlive()) {
                f.lock.withLock { closeLocked(f, sendRst = false) }
                return
            }
            failed.incrementAndGet()
            val kind = when {
                e is OperaConnectException || e is OperaAuthException -> {
                    failHttp.incrementAndGet()
                    "http"
                }
                e is SSLException -> {
                    failTls.incrementAndGet()
                    "tls"
                }
                OperaUpstreamPool.isTransientTcpConnectError(e) -> {
                    failConnect.incrementAndGet()
                    "tcp"
                }
                else -> {
                    failOther.incrementAndGet()
                    "other"
                }
            }
            sayLimited("Opera VPN: не открыл $targetHost:${f.key.dport} (${OperaApi.shortError(e)})", kind)
            f.lock.withLock { closeLocked(f, sendRst = true) }
            return
        }

        val attachOk = f.lock.withLock {
            if (f.state == STATE_CLOSED || stopped.get()) {
                false
            } else {
                f.tunnel = tunnel
                if (f.state == STATE_ESTABLISHED && currentWindowLocked(f) > f.advWnd) {
                    sendAckLocked(f)
                }
                true
            }
        }
        if (!attachOk) {
            runCatching { tunnel.close() }
            return
        }

        connected.incrementAndGet()
        val downThread = try {
            val t = Runnable { runDownstream(f, tunnel) }
            pool.execute(t)
            true
        } catch (_: Exception) {
            false
        }
        if (!downThread) {
            f.lock.withLock { closeLocked(f, sendRst = true) }
            return
        }

        // Writer loop: push app bytes from f.up into the CONNECT tunnel.
        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = nextUp(f, buf)
                if (n < 0) break
                if (n == 0) continue
                tunnel.output.write(buf, 0, n)
                tunnel.output.flush()
                bytesUp.addAndGet(n.toLong())
            }
            // Note: SSLSocket.shutdownOutput() throws UnsupportedOperationException on JDK/Conscrypt.
            runCatching { tunnel.socket.shutdownOutput() }
            f.lock.withLock {
                f.upShut = true
                if (f.downFin && f.finAcked && f.upFin) {
                    closeLocked(f, sendRst = false)
                }
            }
        } catch (_: IOException) {
            f.lock.withLock { closeLocked(f, sendRst = true) }
        }
    }

    private fun runDownstream(f: Flow, tunnel: OperaTunnelStream) {
        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = tunnel.input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                pushDown(f, buf, n)
            }
            f.lock.withLock {
                if (f.state == STATE_ESTABLISHED) {
                    f.downFin = true
                    flushDownLocked(f, clock())
                    if (f.finAcked && f.upFin) closeLocked(f, sendRst = false)
                }
            }
        } catch (_: IOException) {
            f.lock.withLock {
                if (f.state != STATE_CLOSED) {
                    if (f.upFin && f.down.size == 0) {
                        f.downFin = true
                        flushDownLocked(f, clock())
                    } else {
                        closeLocked(f, sendRst = true)
                    }
                }
            }
        }
    }

    private fun nextUp(f: Flow, dst: ByteArray): Int {
        return f.lock.withLock {
            while (true) {
                if (f.state == STATE_CLOSED || stopped.get()) return@withLock -1
                if (f.up.size > 0) {
                    val n = f.up.read(dst, 0, dst.size)
                    val newWnd = currentWindowLocked(f)
                    f.lastActivityAt = clock()
                    if (f.state == STATE_ESTABLISHED && newWnd - f.advWnd >= minOf(UP_CAP / 4, 8 * f.mss)) {
                        sendAckLocked(f)
                    }
                    return@withLock n
                }
                if (f.upFin) return@withLock -1
                try {
                    f.cond.await(1L, TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    return@withLock -1
                }
            }
            @Suppress("UNREACHABLE_CODE")
            -1
        }
    }

    private fun pushDown(f: Flow, src: ByteArray, len: Int) {
        var off = 0
        while (off < len) {
            f.lock.withLock {
                while (f.down.free() == 0 && f.state != STATE_CLOSED && !stopped.get()) {
                    try {
                        f.cond.await(500L, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        return
                    }
                }
                if (f.state == STATE_CLOSED || stopped.get()) return
                val wrote = f.down.write(src, off, len - off)
                off += wrote
                bytesDown.addAndGet(wrote.toLong())
                f.lastActivityAt = clock()
                flushDownLocked(f, f.lastActivityAt)
            }
        }
    }

    /**
     * Briefly peeks the first client bytes without consuming them to extract a TLS SNI or HTTP Host
     * header for `CONNECT host:port`. Returns `null` to fall back to the destination IP literal.
     */
    private fun peekTargetHost(f: Flow): String? {
        val port = f.key.dport
        val waitMs = when (port) {
            443 -> SNI_WAIT_MS
            80 -> HTTP_WAIT_MS
            else -> OTHER_PORT_WAIT_MS
        }
        val deadline = clock() + waitMs
        f.lock.withLock {
            while (f.state != STATE_CLOSED && !stopped.get()) {
                val sz = f.up.size
                if (sz > 0) {
                    val first = f.up.byteAt(0)
                    if (first == 0x16) {
                        // TLS Handshake record: 5-byte header + payload length.
                        if (sz >= 5) {
                            val recLen = ((f.up.byteAt(3) shl 8) or f.up.byteAt(4)) + 5
                            val want = minOf(recLen, f.up.capacity, MAX_SNI_PEEK)
                            if (sz >= want) {
                                val peek = ByteArray(want)
                                f.up.peek(peek, 0, 0, want)
                                val sni = TlsHello.findSni(peek, want)?.name
                                return sni?.takeIf { OperaTls.isValidHostname(it) }
                            }
                        }
                    } else if (port == 80) {
                        val want = minOf(sz, MAX_HTTP_PEEK)
                        val peek = ByteArray(want)
                        f.up.peek(peek, 0, 0, want)
                        val host = parseHttpHost(peek)
                        if (host != null) return host
                        if (hasHeaderEnd(peek) || want >= MAX_HTTP_PEEK) return null
                    } else {
                        return null
                    }
                }
                if (f.upFin) {
                    // Client finished sending early — try parsing whatever arrived.
                    val szNow = f.up.size
                    if (szNow > 0 && f.up.byteAt(0) == 0x16) {
                        val want = minOf(szNow, MAX_SNI_PEEK)
                        val peek = ByteArray(want)
                        f.up.peek(peek, 0, 0, want)
                        return TlsHello.findSni(peek, want)?.name?.takeIf { OperaTls.isValidHostname(it) }
                    }
                    if (szNow > 0 && port == 80) {
                        val want = minOf(szNow, MAX_HTTP_PEEK)
                        val peek = ByteArray(want)
                        f.up.peek(peek, 0, 0, want)
                        return parseHttpHost(peek)
                    }
                    return null
                }
                val rem = deadline - clock()
                if (rem <= 0L) {
                    val szNow = f.up.size
                    if (szNow > 5 && f.up.byteAt(0) == 0x16) {
                        val want = minOf(szNow, MAX_SNI_PEEK)
                        val peek = ByteArray(want)
                        f.up.peek(peek, 0, 0, want)
                        return TlsHello.findSni(peek, want)?.name?.takeIf { OperaTls.isValidHostname(it) }
                    }
                    if (szNow > 0 && port == 80) {
                        val want = minOf(szNow, MAX_HTTP_PEEK)
                        val peek = ByteArray(want)
                        f.up.peek(peek, 0, 0, want)
                        return parseHttpHost(peek)
                    }
                    return null
                }
                try {
                    f.cond.await(minOf(rem, 100L), TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    return null
                }
            }
        }
        return null
    }

    private fun flushDownLocked(f: Flow, now: Long): Boolean {
        if (f.state != STATE_ESTABLISHED) return false
        var sentAny = false
        while (true) {
            val unsent = f.down.size - f.downSent
            val inFlight = f.downSent + (if (f.finSent) 1 else 0)
            val wndAvail = f.appWnd - inFlight
            if (unsent <= 0 || wndAvail <= 0) break
            val chunk = minOf(unsent, wndAvail, f.mss)
            val seq = f.sndUna + f.downSent
            val offsetInRing = f.downSent
            val isLastBuffered = chunk == unsent
            val attachFin = f.downFin && !f.finSent && isLastBuffered && (wndAvail > chunk)
            var flags = TcpPacket.ACK
            if (isLastBuffered) flags = flags or TcpPacket.PSH
            if (attachFin) flags = flags or TcpPacket.FIN
            val pkt = TcpPacket.build(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = seq,
                ack = f.rcvNxt,
                flags = flags,
                window = nextWindowLocked(f),
                ipId = ipIdGen.getAndIncrement() and 0xFFFF,
                dataLen = chunk,
            ) { out, off -> f.down.peek(out, off, offsetInRing, chunk) }
            writeTun(pkt)
            f.downSent += chunk
            f.sndNxt += chunk
            if (attachFin) {
                f.finSent = true
                f.sndNxt++
            }
            if (!sentAny && inFlight == 0) f.lastSendAt = now
            sentAny = true
        }
        if (f.downFin && !f.finSent && f.down.size == f.downSent) {
            val seq = f.sndUna + f.downSent
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = seq,
                ack = f.rcvNxt,
                flags = TcpPacket.FIN or TcpPacket.ACK,
                window = nextWindowLocked(f),
            )
            f.finSent = true
            f.sndNxt++
            f.lastSendAt = now
            sentAny = true
        }
        return sentAny
    }

    private fun retransmitLocked(f: Flow, now: Long) {
        if (f.state == STATE_SYN_RCVD) {
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = f.iss,
                ack = f.rcvNxt,
                flags = TcpPacket.SYN or TcpPacket.ACK,
                window = nextWindowLocked(f),
                mss = f.mss,
            )
            f.lastSendAt = now
            return
        }
        if (f.downSent > 0) {
            val chunk = minOf(f.downSent, f.mss)
            val attachFin = f.finSent && chunk == f.downSent
            val flags = TcpPacket.ACK or TcpPacket.PSH or (if (attachFin) TcpPacket.FIN else 0)
            val pkt = TcpPacket.build(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = f.sndUna,
                ack = f.rcvNxt,
                flags = flags,
                window = nextWindowLocked(f),
                ipId = ipIdGen.getAndIncrement() and 0xFFFF,
                dataLen = chunk,
            ) { out, off -> f.down.peek(out, off, 0, chunk) }
            writeTun(pkt)
            f.lastSendAt = now
        } else if (f.finSent && !f.finAcked) {
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = f.sndUna,
                ack = f.rcvNxt,
                flags = TcpPacket.FIN or TcpPacket.ACK,
                window = nextWindowLocked(f),
            )
            f.lastSendAt = now
        } else if (f.down.size > f.downSent && f.appWnd == 0) {
            // Zero-window probe (keepalive-style ACK at sndUna - 1) to elicit a window update.
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = f.sndUna - 1,
                ack = f.rcvNxt,
                flags = TcpPacket.ACK,
                window = nextWindowLocked(f),
            )
            f.lastSendAt = now
        }
    }

    private fun currentWindowLocked(f: Flow): Int {
        val free = f.up.free().coerceAtMost(65535)
        return if (f.tunnel == null) minOf(free, (INIT_UP_WND - f.up.size).coerceAtLeast(0)) else free
    }

    private fun nextWindowLocked(f: Flow): Int {
        val w = currentWindowLocked(f)
        f.advWnd = w
        return w
    }

    private fun sendAckLocked(f: Flow) {
        sendRaw(
            v6 = f.key.v6,
            src = f.key.dst,
            dst = f.key.src,
            sport = f.key.dport,
            dport = f.key.sport,
            seq = f.sndNxt,
            ack = f.rcvNxt,
            flags = TcpPacket.ACK,
            window = nextWindowLocked(f),
        )
    }

    private fun closeLocked(f: Flow, sendRst: Boolean) {
        if (f.state == STATE_CLOSED) return
        val rstSeq = f.sndNxt
        val rstAck = f.rcvNxt
        f.state = STATE_CLOSED
        f.closed = true
        flows.remove(f.key, f)
        recentClosed[f.key] = clock()
        val tunnel = f.tunnel
        f.tunnel = null
        f.cond.signalAll()
        if (tunnel != null) runCatching { tunnel.abort() }
        if (sendRst) {
            sendRaw(
                v6 = f.key.v6,
                src = f.key.dst,
                dst = f.key.src,
                sport = f.key.dport,
                dport = f.key.sport,
                seq = rstSeq,
                ack = rstAck,
                flags = TcpPacket.RST or TcpPacket.ACK,
                window = 0,
            )
        }
    }

    private fun sendRaw(
        v6: Boolean,
        src: ByteArray,
        dst: ByteArray,
        sport: Int,
        dport: Int,
        seq: Int,
        ack: Int,
        flags: Int,
        window: Int,
        mss: Int = 0,
    ) {
        val pkt = TcpPacket.build(
            v6 = v6,
            src = src,
            dst = dst,
            sport = sport,
            dport = dport,
            seq = seq,
            ack = ack,
            flags = flags,
            window = window,
            mss = mss,
            ipId = ipIdGen.getAndIncrement() and 0xFFFF,
        )
        writeTun(pkt)
    }

    private fun writeTun(pkt: ByteArray) {
        try {
            tunOut.write(pkt)
        } catch (_: Throwable) {
            tunWriteErrors.incrementAndGet()
        }
    }

    private fun timerLoop() {
        while (!stopped.get()) {
            try {
                Thread.sleep(TIMER_TICK_MS)
            } catch (_: InterruptedException) {
                break
            }
            val now = clock()
            for (f in flows.values) {
                f.lock.withLock {
                    if (f.state == STATE_CLOSED) return@withLock
                    val hasUnacked = f.state == STATE_SYN_RCVD || f.downSent > 0 || (f.finSent && !f.finAcked)
                    val zeroWnd = f.state == STATE_ESTABLISHED && f.down.size > f.downSent && f.appWnd == 0
                    val idleLimit = if (f.upFin || f.downFin) HALF_CLOSE_IDLE_MS else IDLE_TIMEOUT_MS
                    if (now - f.lastActivityAt > idleLimit) {
                        closeLocked(f, sendRst = true)
                    } else if ((hasUnacked || zeroWnd) && now - f.lastSendAt >= f.rtoMs) {
                        f.retries++
                        if (f.retries > MAX_RETRIES) {
                            closeLocked(f, sendRst = true)
                        } else {
                            retransmitLocked(f, now)
                            f.rtoMs = minOf(f.rtoMs * 2L, MAX_RTO_MS)
                        }
                    }
                }
            }
            if (recentClosed.size > 128) {
                val it = recentClosed.entries.iterator()
                while (it.hasNext()) {
                    if (now - it.next().value > RECENT_CLOSED_MS) it.remove()
                }
            }
        }
    }

    private fun sayLimited(line: String, kind: String = "general") {
        val now = clock()
        val slot = lastLogByKind.computeIfAbsent(kind) { AtomicLong(Long.MIN_VALUE) }
        val prev = slot.get()
        if ((prev == Long.MIN_VALUE || now - prev >= LOG_COOLDOWN_MS) && slot.compareAndSet(prev, now)) {
            runCatching { log(line) }
        }
    }

    private class FlowKey(
        val v6: Boolean,
        val src: ByteArray,
        val sport: Int,
        val dst: ByteArray,
        val dport: Int,
    ) {
        private val hash: Int = ((((if (v6) 1 else 0) * 31 + src.contentHashCode()) * 31 + sport) * 31 +
            dst.contentHashCode()) * 31 + dport

        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean = other is FlowKey &&
            v6 == other.v6 && sport == other.sport && dport == other.dport &&
            src.contentEquals(other.src) && dst.contentEquals(other.dst)
    }

    private class Flow(
        val key: FlowKey,
        val iss: Int,
        var rcvNxt: Int,
        var sndUna: Int,
        var sndNxt: Int,
        var appWnd: Int,
        val mss: Int,
        val createdAt: Long,
        var lastActivityAt: Long,
        var lastSendAt: Long,
    ) {
        val lock = ReentrantLock()
        val cond = lock.newCondition()
        val up = ByteRing(UP_CAP)
        val down = ByteRing(DOWN_CAP)
        var state: Int = STATE_SYN_RCVD
        @Volatile var closed: Boolean = false
        var advWnd: Int = INIT_UP_WND
        var downSent: Int = 0
        var upFin: Boolean = false
        var upShut: Boolean = false
        var downFin: Boolean = false
        var finSent: Boolean = false
        var finAcked: Boolean = false
        var retries: Int = 0
        var rtoMs: Long = INIT_RTO_MS
        var tunnel: OperaTunnelStream? = null
    }

    companion object {
        private const val STATE_SYN_RCVD = 0
        private const val STATE_ESTABLISHED = 1
        private const val STATE_CLOSED = 2

        private const val UP_CAP = 64 * 1024
        private const val INIT_UP_WND = 16 * 1024
        private const val DOWN_CAP = 128 * 1024
        private const val MAX_FLOWS = 96

        private const val SNI_WAIT_MS = 2_000L
        private const val HTTP_WAIT_MS = 800L
        private const val OTHER_PORT_WAIT_MS = 120L
        private const val MAX_SNI_PEEK = 16 * 1024
        private const val MAX_HTTP_PEEK = 4 * 1024

        private const val TIMER_TICK_MS = 200L
        private const val INIT_RTO_MS = 500L
        private const val MAX_RTO_MS = 8_000L
        private const val MAX_RETRIES = 6
        private const val IDLE_TIMEOUT_MS = 5 * 60_000L
        private const val HALF_CLOSE_IDLE_MS = 30_000L
        private const val RECENT_CLOSED_MS = 15_000L
        private const val LOG_COOLDOWN_MS = 5_000L

        internal fun hasHeaderEnd(bytes: ByteArray): Boolean {
            for (i in 0 until bytes.size - 1) {
                if (bytes[i] == '\n'.code.toByte() && bytes[i + 1] == '\n'.code.toByte()) return true
                if (i + 3 < bytes.size &&
                    bytes[i] == '\r'.code.toByte() && bytes[i + 1] == '\n'.code.toByte() &&
                    bytes[i + 2] == '\r'.code.toByte() && bytes[i + 3] == '\n'.code.toByte()
                ) return true
            }
            return false
        }

        /** Extracts a valid DNS hostname from an HTTP/1.x `Host:` header (ignoring port). */
        internal fun parseHttpHost(bytes: ByteArray): String? {
            val text = String(bytes, Charsets.ISO_8859_1)
            val lines = text.split('\n')
            // Skip request line (index 0).
            for (i in 1 until lines.size) {
                val line = lines[i].removeSuffix("\r")
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon <= 0) continue
                val name = line.substring(0, colon).trim()
                if (!name.equals("Host", ignoreCase = true)) continue
                val raw = line.substring(colon + 1).trim()
                if (raw.isEmpty() || raw.startsWith("[")) return null
                val host = raw.substringBefore(':').trim()
                return host.takeIf { OperaTls.isValidHostname(it) }
            }
            return null
        }

        private fun ipText(ip: ByteArray): String =
            runCatching { InetAddress.getByAddress(ip).hostAddress }.getOrNull().orEmpty()

        private fun formatBytes(b: Long): String = when {
            b >= 1024L * 1024L -> String.format(Locale.US, "%.1f МБ", b / (1024.0 * 1024.0))
            b >= 1024L -> "${b / 1024L} КБ"
            else -> "$b Б"
        }
    }
}
