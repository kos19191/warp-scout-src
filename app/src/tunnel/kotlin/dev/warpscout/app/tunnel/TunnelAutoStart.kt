package dev.warpscout.app.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import dev.warpscout.app.TunnelDebug
import dev.warpscout.app.status.TunnelStatusBus

/**
 * Автоподъём туннеля после перезагрузки телефона и после обновления приложения.
 *
 * Зачем. И перезагрузка, и установка новой версии убивают процесс сервиса — туннель пропадал, и
 * вернуть его можно было только руками (на экране было «Туннель выключен: приложение обновилось —
 * нажми «Включить туннель»»). По умолчанию туннель возвращается сам, только если перед этим он был
 * включён и человек его не выключал. Отдельная настройка разрешает игнорировать ручное отключение
 * исключительно при загрузке устройства; при обновлении приложения оно по-прежнему учитывается.
 *
 * Что «был включён», знает последний снимок состояния сервиса: он лежит в файле и переживает и
 * обновление, и перезагрузку. Конфигурацию берём ту, на которой туннель реально работал последним
 * ([TunnelLastConfig]); решение «поднимать или нет» сервис перепроверяет сам (см.
 * `WarpVpnService.autoStartText`).
 */
class TunnelAutoStart : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val reason = when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED -> "телефон загрузился"
            Intent.ACTION_MY_PACKAGE_REPLACED -> "приложение обновилось"
            else -> return
        }
        // Приёмник не имеет права уронить процесс: любая ошибка — строка в журнале, не больше.
        runCatching {
            TunnelDebug.attach(context)
            // Эта отметка должна быть первой: ниже может понадобиться собрать тяжёлый снимок
            // настроек. В журнале отдельно видны доставка BOOT_COMPLETED и время подготовки снимка.
            TunnelDebug.stage("$reason: системное событие получено")
            val settingsStore = dev.warpscout.app.status.ServiceSettingsStore
            var settings = settingsStore.read(context)
            // При обычной загрузке готовый снимок уже записан переключателями — перестраивать все
            // маршруты и списки перед запуском не нужно. После обновления приложения новые поля
            // обязательно переносим из Prefs; отсутствующий снимок восстанавливаем как запасной путь.
            if (reason == "приложение обновилось" || settings == null) {
                val syncStarted = android.os.SystemClock.elapsedRealtime()
                runCatching { settingsStore.syncFromPrefs(context) }
                    .onFailure { t -> TunnelDebug.error("$reason: настройки сервиса не обновлены: ${t.message.orEmpty().take(120)}") }
                settings = settingsStore.read(context)
                val elapsed = android.os.SystemClock.elapsedRealtime() - syncStarted
                TunnelDebug.stage("$reason: подготовка снимка настроек — ${if (settings != null) "готов" else "не получен"}, ${elapsed} мс")
            }
            val bootAfterManualStop = reason == "телефон загрузился" && settings?.bootAfterManualStop == true
            val snap = TunnelStatusBus.read(context)
            if (snap == null && !bootAfterManualStop) {
                TunnelDebug.stage("$reason: снимка состояния туннеля нет — автоподъём пропущен")
                return
            }
            if (snap?.stoppedByUser == true && !bootAfterManualStop) {
                TunnelDebug.stage("$reason: туннель был выключен вручную — сам не включаю")
                return
            }
            // Туннель не был включён — не поднимаем. Исключение только для явной настройки
            // «всегда после загрузки»: она сознательно отменяет проверку прежнего состояния.
            if (snap != null && !snap.wanted && !snap.up && !bootAfterManualStop) {
                TunnelDebug.stage("$reason: в сохранённом состоянии туннель уже был выключен — автоподъём пропущен")
                return
            }
            // Автоподъём выключен в настройках (переключатель в расширенном режиме).
            if (settings != null && !settings.autoStart) {
                TunnelDebug.stage("$reason: автоподъём выключен в настройках — сам не включаю")
                return
            }
            val foreignVpn = dev.warpscout.app.ForeignVpn.find(context, ownUp = false)
            if (foreignVpn != null) {
                val detail = "$reason: автоподъём пропущен — работает другой VPN ($foreignVpn); чужой VPN не отключаю"
                TunnelDebug.error(detail, "нажми уведомление и отключи другой VPN/Always-on в настройках VPN")
                dev.warpscout.app.VpnConflictNotice.show(context, foreignVpn, reason)
                return
            }
            if (runCatching { VpnService.prepare(context) }.getOrNull() != null) {
                TunnelDebug.error(
                    "$reason: нет разрешения на VPN",
                    "открой приложение и нажми «Включить» — система спросит разрешение"
                )
                return
            }
            if (TunnelLastConfig.load(context) == null) {
                // Первое обновление на версию с автоподъёмом: файла ещё нет — его пишет только
                // удачный подъём. Тогда берём то, чем туннель поднимался по кнопке в последний раз.
                val fromPrefs = runCatching { dev.warpscout.app.Prefs(context).lastConfigText }.getOrDefault("")
                if (fromPrefs.contains("PrivateKey")) TunnelLastConfig.save(context, fromPrefs)
            }
            if (TunnelLastConfig.load(context) == null) {
                TunnelDebug.stage("$reason: туннель был включён, но рабочей конфигурации ещё нет — открой приложение")
                return
            }
            TunnelDebug.stage(
                "$reason: ${if (bootAfterManualStop) "разрешён подъём независимо от прежнего состояния" else "туннель был включён"} — поднимаю сам"
            )
            WarpVpnService.autoStart(context, reason, allowManualStop = bootAfterManualStop)
        }.onFailure { t ->
            runCatching { TunnelDebug.error("автоподъём ($reason) не удался: ${t.javaClass.simpleName} ${t.message.orEmpty().take(120)}") }
        }
    }
}
