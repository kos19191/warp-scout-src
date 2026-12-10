package dev.warpscout.desktop.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.tunnel.OwnSitesCatalog

/**
 * Окно «Свои сайты»: свой выход для своих доменов — отдельно от списков категорий.
 *
 * Повод (1.10.69): домены дописывались в одну строку внутри «Второго выхода», и было непонятно,
 * куда именно уедет сайт. Плюс RuTracker с телефона открывался, а с компьютера нет: в пресете
 * «Обход РФ» он уходил напрямую через физическую карту, где провайдер его и режет, а не в туннель.
 *
 * Здесь две вкладки — «Через WARP» и «Через 2-й выход». Записи видно фишками: домен, подсеть
 * (`1.2.3.0/24`) или адрес. Всё, что добавлено в первую вкладку, вычитается из «напрямую»:
 * российский адрес всё равно пойдёт через туннель. Списки категорий остаются как были.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OwnSitesDialog(state: DesktopUiState, controller: DesktopController, onDismiss: () -> Unit) {
    val s = state.settings
    // 0 — через WARP, 1 — через второй выход
    var tab by remember { mutableStateOf(0) }
    var input by remember { mutableStateOf("") }

    val tunnelTokens = remember(s.ownSitesTunnel) { OwnSitesCatalog.tokens(s.ownSitesTunnel) }
    val secondTokens = remember(s.secondExitDomains) { OwnSitesCatalog.tokens(s.secondExitDomains) }
    val resolvedCount = remember(s.ownSitesTunnelCidrs) { OwnSitesCatalog.parseCidrs(s.ownSitesTunnelCidrs).size }

    fun addCurrent() {
        val token = input.trim()
        if (token.isEmpty()) return
        if (tab == 0) {
            controller.addOwnSite(token)
        } else {
            controller.updateSettings { it.copy(secondExitDomains = OwnSitesCatalog.addToken(it.secondExitDomains, token)) }
        }
        input = ""
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier.widthIn(min = 480.dp, max = 620.dp)
        ) {
            Column(
                modifier = Modifier
                    .padding(22.dp)
                    .heightIn(max = 620.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("Свои сайты", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    "Сайт или подсеть, которым нужен свой выход. Списки категорий работают как раньше — " +
                        "это дополнение к ним.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = tab == 0,
                        onClick = { tab = 0 },
                        leadingIcon = { Icon(Icons.Rounded.Public, contentDescription = null, modifier = Modifier.size(15.dp)) },
                        label = { Text("Через WARP", style = MaterialTheme.typography.labelSmall) }
                    )
                    FilterChip(
                        selected = tab == 1,
                        onClick = { tab = 1 },
                        leadingIcon = { Icon(Icons.Rounded.AltRoute, contentDescription = null, modifier = Modifier.size(15.dp)) },
                        label = { Text("Через 2-й выход", style = MaterialTheme.typography.labelSmall) }
                    )
                }

                Text(
                    if (tab == 0) {
                        "Эти адреса идут через основной туннель, даже если они российские. Так открываются " +
                            "сайты, которые блокируются по имени: RuTracker и подобные."
                    } else {
                        "Эти сайты идут через второй выход (свой сервер). Списки второго выхода остаются " +
                            "в разделе «Маршруты»."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (tab == 0) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Трекеры, заблокированные в РФ", style = MaterialTheme.typography.labelLarge)
                            Text(
                                OwnSitesCatalog.RU_BLOCKED_TRACKERS.joinToString(", "),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = s.ownSitesTrackers,
                            onCheckedChange = { controller.toggleOwnSitesTrackers() }
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        label = { Text("example.com, 1.2.3.0/24, 5.6.7.8") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        textStyle = MaterialTheme.typography.bodySmall
                    )
                    Button(onClick = { addCurrent() }, enabled = input.isNotBlank()) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Добавить", style = MaterialTheme.typography.labelMedium)
                    }
                }

                val tokens = if (tab == 0) tunnelTokens else secondTokens
                if (tokens.isEmpty()) {
                    Text(
                        "Пока пусто. Добавьте домен — он появится здесь фишкой.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        tokens.forEach { token ->
                            InputChip(
                                selected = false,
                                onClick = { input = token },
                                label = { Text(token, style = MaterialTheme.typography.labelSmall) },
                                trailingIcon = {
                                    Icon(
                                        Icons.Rounded.Close,
                                        contentDescription = "Убрать",
                                        modifier = Modifier
                                            .size(15.dp)
                                            .clickable {
                                                if (tab == 0) {
                                                    controller.removeOwnSite(token)
                                                } else {
                                                    controller.updateSettings {
                                                        it.copy(secondExitDomains = OwnSitesCatalog.withoutToken(it.secondExitDomains, token))
                                                    }
                                                }
                                            }
                                    )
                                }
                            )
                        }
                    }
                }

                if (tab == 0) {
                    Text("Быстро добавить:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("rutracker.org", "kinozal.tv", "nnmclub.to", "rutor.info").forEach { host ->
                            AssistChip(
                                onClick = { controller.addOwnSite(host) },
                                label = { Text(host, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }
                }

                val status = if (tab == 0) state.ownSitesStatus else state.secondExitStatus
                if (status.isNotBlank()) {
                    Text(status, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                }

                if (tab == 0) {
                    Text(
                        if (resolvedCount > 0) "Собрано адресов: $resolvedCount — они идут через туннель."
                        else "Адреса ещё не собраны — нажмите «Применить».",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Button(
                        onClick = {
                            if (tab == 0) controller.applyOwnSites(reconnectIfUp = true)
                            else controller.buildSecondExitRoutes(reconnectIfUp = true)
                        },
                        enabled = !state.ownSitesBusy && !state.secondExitBusy
                    ) {
                        if (state.ownSitesBusy || state.secondExitBusy) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        } else {
                            Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text("Применить", style = MaterialTheme.typography.labelMedium)
                    }
                    TextButton(onClick = onDismiss, modifier = Modifier.weight(1f)) {
                        Text("Готово", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }
}
