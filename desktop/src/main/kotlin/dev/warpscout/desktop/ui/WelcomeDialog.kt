package dev.warpscout.desktop.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.storage.RouteMode

/**
 * Первый запуск: короткий выбор «быстрый старт или вручную».
 *
 * Зачем: у новичка главный экран выглядит как щит с одной кнопкой, и непонятно, что произойдёт.
 * В Android-версии для этого есть начальные экраны; здесь — их компактный аналог: три строки
 * о том, что будет сделано, и два варианта. Второй раз окно не показывается (флаг в настройках),
 * вернуться к нему можно кнопкой в настройках.
 */
@Composable
fun WelcomeDialog(controller: DesktopController, onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier.widthIn(max = 460.dp)
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Text(
                    "Добро пожаловать в WilyScout",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    "Программа сама находит рабочий сервер WARP и поднимает туннель — вводить ничего не нужно.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    QuickPoint(Icons.Rounded.Bolt, "Быстрый старт", "Подбор точки и подключение одной кнопкой на главной.")
                    QuickPoint(Icons.Rounded.Public, "Россия · всё", "Российские адреса напрямую, остальное — через туннель.")
                    QuickPoint(Icons.Rounded.Tune, "Если провайдер режет VPN", "В настройках есть диагностика сети и профили шума — видно, что именно блокирует.")
                }

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            controller.updateSettings {
                                it.copy(welcomeShown = true, routeMode = RouteMode.PRESET)
                            }
                            onDismiss()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Быстрый старт: Россия · всё")
                    }
                    OutlinedButton(
                        onClick = {
                            controller.updateSettings { it.copy(welcomeShown = true) }
                            onDismiss()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Настроить вручную")
                    }
                }
                Text(
                    "Это окно показывается один раз. Вернуть его можно в «Настройках».",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun QuickPoint(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, subtitle: String) {
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
