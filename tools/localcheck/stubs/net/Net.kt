package dev.warpscout.core.net

import dev.warpscout.core.model.Endpoint
import java.net.Socket

fun interface TcpSocketFactory { fun create(endpoint: Endpoint): Socket }

object DefaultFactories {
    val tcp = TcpSocketFactory { Socket() }
}

data class NetSettings(
    val attempts: Int = 4,
    val timeoutMs: Int = 1200,
    val connectTimeoutMs: Int = 4000,
    val concurrency: Int = 48,
    val tcpFactory: TcpSocketFactory = DefaultFactories.tcp
)
