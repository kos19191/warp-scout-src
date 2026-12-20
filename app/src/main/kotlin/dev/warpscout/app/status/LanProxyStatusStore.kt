package dev.warpscout.app.status

import android.content.Context
import dev.warpscout.core.lan.LanProxyStatus
import java.io.File

/**
 * Атомарный снимок состояния LAN-прокси в `filesDir/lan-proxy-status.json`.
 *
 * Пишет только процесс `:vpn` (`WarpVpnService`), читает только процесс интерфейса (`LanShareActivity`
 * на фоновом потоке). При остановке туннеля или прокси файл очищается — история клиентов хранится
 * исключительно в оперативной памяти.
 */
object LanProxyStatusStore {

    private const val FILE = "lan-proxy-status.json"
    private val lock = Any()

    fun file(context: Context): File = File(context.applicationContext.filesDir, FILE)

    fun write(context: Context, status: LanProxyStatus) {
        synchronized(lock) {
            runCatching {
                val target = file(context)
                val tmp = File(target.parentFile, "$FILE.tmp")
                tmp.writeText(status.toJson(), Charsets.UTF_8)
                if (!tmp.renameTo(target)) {
                    target.writeText(status.toJson(), Charsets.UTF_8)
                    tmp.delete()
                }
            }
        }
    }

    fun clear(context: Context) {
        synchronized(lock) {
            runCatching {
                file(context).delete()
                File(context.applicationContext.filesDir, "$FILE.tmp").delete()
            }
        }
    }

    fun read(context: Context): LanProxyStatus {
        return runCatching {
            val f = file(context)
            if (!f.isFile) return@runCatching LanProxyStatus()
            LanProxyStatus.fromJson(f.readText(Charsets.UTF_8))
        }.getOrDefault(LanProxyStatus())
    }
}
