package dev.warpscout.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build

/**
 * Чужой VPN — включённый VPN другого приложения (с 1.10.45, просьба 25.11: «не давай сканировать
 * сеть, если другой VPN включён, — предупреждай, чтобы его отключили»).
 *
 * Почему подбор при чужом VPN не запускается, а не «обходит» его ([CleanNetwork]):
 *  • обойти чужой туннель Android разрешает, только если тот VPN сам это позволил
 *    (VpnService.Builder.allowBypass), — по умолчанию замеры молча шли бы через чужой туннель;
 *  • подбор сам поднимает туннель WarpScout для проверки изнутри (VpnTunnelVerifier), а приложению,
 *    которому разрешение на VPN уже давали, Android на это без спроса отключает чужой VPN — человек
 *    оставался без VPN вообще.
 * Выключить чужой VPN честно может только сам человек — ему и говорим.
 *
 * Исправление 1.10.51-beta4-9:
 *  • на Android 11+ система скрывает `ownerUid` (отдаёт `-1`) даже для собственного VPN. Если
 *    наше приложение всё ещё держит системное согласие на VPN (`VpnService.prepare(context) == null`),
 *    значит чужое приложение в этом профиле VPN не перехватывало — это либо наш собственный
 *    закрывающийся/припаркованный `tun0`, либо неактивный/системный интерфейс;
 *  • отсеиваем отключающиеся и пустые VPN-сети без маршрутов/адресов из устаревшего `cm.allNetworks`,
 *    а для реального срабатывания пишем диагностику в журнал.
 */
object ForeignVpn {

    /**
     * Имя интерфейса чужого VPN («tun0»; «VPN», если имени нет) или null — чужого VPN нет.
     * [ownUp] — свой туннель поднят или сервис его держит (подключается, ждёт повтора).
     * [ownClosing] — свой туннель только что выключали/закрывается (парковка `tun` или хвост ОС).
     */
    fun find(context: Context, ownUp: Boolean, ownClosing: Boolean = false): String? =
        runCatching { scan(context, ownUp, ownClosing) }.getOrNull()

    private fun scan(context: Context, ownUp: Boolean, ownClosing: Boolean): String? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        val me = android.os.Process.myUid()
        val active = cm.activeNetwork
        // Если VpnService.prepare(context) == null, текущее VPN-разрешение в системе принадлежит НАМ,
        // то есть никакое другое VPN-приложение этого профиля его не перехватывало.
        val weHoldVpnSlot = runCatching { VpnService.prepare(context) == null }.getOrDefault(false)
        @Suppress("DEPRECATION")
        val nets = cm.allNetworks
        for (n in nets) {
            val caps = runCatching { cm.getNetworkCapabilities(n) }.getOrNull() ?: continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            @Suppress("DEPRECATION")
            val netInfo = runCatching { cm.getNetworkInfo(n) }.getOrNull()
            if (netInfo != null && !netInfo.isConnected) continue
            val lp = runCatching { cm.getLinkProperties(n) }.getOrNull()
            val routes = lp?.routes.orEmpty()
            val addrs = lp?.linkAddresses.orEmpty()
            val isActive = (active != null && active == n)
            // Пустая/разбираемая сеть без адресов и маршрутов (и не активная) — хвост, не живой VPN.
            if (!isActive && routes.isEmpty() && addrs.isEmpty()) continue

            val owner = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) caps.ownerUid else -1
            if (owner == me) continue
            // Владелец скрыт (на Android 11+ это обычное поведение даже для СВОЕГО tun0):
            // 1) если свой туннель поднят или только закрывается — это наш tun;
            // 2) если системный слот VPN всё ещё за нами (`weHoldVpnSlot`) и сеть даже не является
            //    активной (например, хвост `tun0` после остановки или сторонний профиль Samsung Knox /
            //    Защищённая папка, не перехватывающий наш трафик) — не блокируем подбор.
            if (owner < 0 && (ownUp || ownClosing)) continue
            if (owner < 0 && weHoldVpnSlot && !isActive) continue

            val name = lp?.interfaceName?.takeIf { it.isNotBlank() } ?: "VPN"
            TunnelDebug.stage(
                "чужой VPN: $name (active=$isActive, routes=${routes.size}, addrs=${addrs.size}, " +
                    "owner=$owner, slotOurs=$weHoldVpnSlot, ownUp=$ownUp, ownClosing=$ownClosing)"
            )
            return name
        }
        return null
    }
}
