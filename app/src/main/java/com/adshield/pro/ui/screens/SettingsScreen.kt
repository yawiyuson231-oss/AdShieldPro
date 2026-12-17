package com.adshield.pro.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material.icons.filled.Power
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.adshield.pro.data.local.preferences.AppSettingsState
import com.adshield.pro.data.local.preferences.DarkThemePreference
import com.adshield.pro.domain.model.AppExclusionInfo
import com.adshield.pro.domain.model.AppDnsPolicy
import com.adshield.pro.domain.model.DnssecMode
import com.adshield.pro.domain.model.NetworkTransportPolicy
import com.adshield.pro.engine.dns.DnsBenchmarkReport
import com.adshield.pro.engine.dns.DnsDiagnosticReport
import com.adshield.pro.engine.dns.dnsExtendedErrorLabel
import com.adshield.pro.ui.components.CompactStatusChip
import com.adshield.pro.ui.components.StatusPill
import com.adshield.pro.ui.model.ProtectionPipelineStatus
import com.adshield.pro.domain.model.DnsProtocol
import com.adshield.pro.domain.model.DnsProviderPreset
import com.adshield.pro.domain.model.DnsResolverConfig
import com.adshield.pro.engine.platform.SystemTileEngine
import com.adshield.pro.ui.theme.CyberCyan
import com.adshield.pro.ui.theme.EmeraldPrimary
import com.adshield.pro.ui.theme.WarningAmber
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun SettingsScreen(
    showAboutScreen: Boolean,
    onOpenAbout: () -> Unit,
    onCloseAbout: () -> Unit,
    onOpenQuickTiles: () -> Unit = {},
    onOpenAppFirewall: () -> Unit = {},
    hasQuickTilePermission: Boolean = false,
    settings: AppSettingsState,
    installedApps: List<AppExclusionInfo>,
    onUpdateResolverConfig: (DnsResolverConfig) -> Unit,
    onToggleCnameUncloaking: (Boolean) -> Unit = {},
    onLoadInstalledApps: () -> Unit,
    onToggleAppExclusion: (String, Boolean) -> Unit,
    onSetAppDnsPolicy: (String, AppDnsPolicy) -> Unit,
    onSetTransportProtected: (NetworkTransportPolicy, Boolean) -> Unit,
    protectionStatus: ProtectionPipelineStatus? = null,
    onSetEmergencyAllowlistOnly: (Boolean) -> Unit,
    dnsDiagnosticReport: DnsDiagnosticReport?,
    isRunningDnsDiagnostics: Boolean,
    onRunDnsDiagnostics: (String) -> Unit,
    dnsBenchmarkReport: DnsBenchmarkReport? = null,
    isRunningDnsBenchmark: Boolean = false,
    onRunDnsBenchmark: (String) -> Unit = {},
    onApplyBenchmarkedPreset: (DnsProviderPreset) -> Unit = {},
    onToggleAutoStartBoot: (Boolean) -> Unit,
    onChangeThemePreference: (DarkThemePreference) -> Unit,
    onExportBackupJson: suspend () -> String,
    onRestoreBackupJson: (String) -> Unit,
    onBuildDiagnosticReport: suspend () -> String = { "" }
) {
    if (showAboutScreen) {
        AboutScreen(onBack = onCloseAbout)
        return
    }

    var showAppExclusionDialog by remember { mutableStateOf(false) }
    var showBackupDialog by remember { mutableStateOf(false) }
    var showEmergencyConfirm by remember { mutableStateOf(false) }
    var showPrivacyPolicyDialog by remember { mutableStateOf(false) }
    var backupJsonBuffer by remember { mutableStateOf("") }

    var diagnosticDomain by remember { mutableStateOf("cloudflare.com") }
    var customDohInput by remember(settings.resolverConfig) {
        mutableStateOf(settings.resolverConfig.customDohUrl)
    }
    var customDotInput by remember(settings.resolverConfig) {
        mutableStateOf(settings.resolverConfig.customDotHost)
    }
    var customIpv4Input by remember(settings.resolverConfig) {
        mutableStateOf(settings.resolverConfig.customPrimaryIpv4)
    }

    val coroutineScope = rememberCoroutineScope()
    val context = LocalContext.current
    // Saveable: an activity recreation (rotation, theme change) while the system picker is open
    // would otherwise drop the report and silently write nothing when the user comes back.
    var pendingDiagnosticReport by rememberSaveable { mutableStateOf<String?>(null) }
    var diagnosticStatus by rememberSaveable { mutableStateOf<String?>(null) }

    // The report text is prepared before the picker opens so the user's chosen file is written in
    // one step and a cancelled picker never leaves a half-written document behind.
    val diagnosticReportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        val report = pendingDiagnosticReport
        pendingDiagnosticReport = null
        if (uri == null || report == null) return@rememberLauncherForActivityResult
        coroutineScope.launch {
            val written = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri, "wt")?.use { stream ->
                        stream.write(report.toByteArray(Charsets.UTF_8))
                    } != null
                }.getOrDefault(false)
            }
            diagnosticStatus = if (written) {
                "Diagnostic report exported."
            } else {
                "Could not write the report to that location."
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    text = "Network, Apps & Privacy Settings",
                    style = MaterialTheme.typography.headlineMedium,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (protectionStatus != null) {
                    Spacer(Modifier.width(8.dp))
                    CompactStatusChip(protectionStatus)
                }
            }
            Text(
                text = "Configure Encrypted DNS, Per-App VPN Exclusions, and Backup/Restore",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        // BEGIN reviewed evolution settings extension
        item { com.adshield.pro.ui.evolution.EvolutionSettingsCard() }
        // END reviewed evolution settings extension

        // Encrypted DNS Protocol & Resolver Card
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Dns, contentDescription = null, tint = CyberCyan)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Encrypted Upstream DNS Protocol",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }

                    DnsProtocol.entries.forEach { protocol ->
                        val selected = settings.resolverConfig.protocol == protocol
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onUpdateResolverConfig(settings.resolverConfig.copy(protocol = protocol))
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = selected,
                                onClick = {
                                    onUpdateResolverConfig(settings.resolverConfig.copy(protocol = protocol))
                                }
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = protocol.label,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = protocol.description,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Upstream DNS Provider (With Privacy Disclosure):",
                        style = MaterialTheme.typography.titleMedium
                    )

                    DnsProviderPreset.entries.forEach { preset ->
                        val selected = settings.resolverConfig.preset == preset
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) {
                                EmeraldPrimary.copy(alpha = 0.14f)
                            } else {
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onUpdateResolverConfig(settings.resolverConfig.copy(preset = preset))
                                }
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = preset.displayName,
                                        style = MaterialTheme.typography.titleMedium,
                                        color = if (selected) EmeraldPrimary else MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = preset.primaryIpv4,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = CyberCyan
                                    )
                                }
                                Text(
                                    text = preset.providerSummary,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = if (preset.forwardsClientSubnet) {
                                        "CDN accuracy: forwards a truncated client subnet, so video CDNs pick an edge near you."
                                    } else {
                                        "CDN accuracy: forwards no client subnet; edge choice follows the resolver location."
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (preset.forwardsClientSubnet) CyberCyan else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "Privacy: ${preset.privacyDisclosure}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    if (settings.resolverConfig.preset == DnsProviderPreset.CUSTOM) {
                        OutlinedTextField(
                            value = customDohInput,
                            onValueChange = { customDohInput = it },
                            label = { Text("Custom DoH Endpoint (https://...)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = customDotInput,
                            onValueChange = { customDotInput = it },
                            label = { Text("Custom DoT Hostname (Port 853)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = customIpv4Input,
                            onValueChange = { customIpv4Input = it },
                            label = { Text("Custom Primary IPv4 Address") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = {
                                onUpdateResolverConfig(
                                    settings.resolverConfig.copy(
                                        customDohUrl = customDohInput,
                                        customDotHost = customDotInput,
                                        customPrimaryIpv4 = customIpv4Input
                                    )
                                )
                            }
                        ) {
                            Text("Save Custom Resolver")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp)
                        ) {
                            Text(
                                text = "IPv6 Dual-Stack DNS Routing",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "Filters both IPv4 (A) and IPv6 (AAAA) DNS queries",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = settings.resolverConfig.enableIpv6,
                            onCheckedChange = {
                                onUpdateResolverConfig(settings.resolverConfig.copy(enableIpv6 = it))
                            }
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp)
                        ) {
                            Text(
                                text = "Geo-accurate DNS for video (ECS)",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "Media hostnames resolve through the first provider that forwards a client subnet, so a video CDN returns an edge near you. Ordinary browsing keeps the configured order. This reveals a truncated subnet to authoritative servers.",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = settings.resolverConfig.preferGeoAccurateMediaDns,
                            onCheckedChange = {
                                onUpdateResolverConfig(
                                    settings.resolverConfig.copy(preferGeoAccurateMediaDns = it)
                                )
                            }
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp)
                        ) {
                            Text(
                                text = "DNS Alias Shield",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "Checks CNAME, HTTPS, and SVCB replies for destinations on your blocklists. Respects allowlists and playback safeguards without sending extra DNS queries.",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = settings.cnameUncloakingEnabled,
                            onCheckedChange = onToggleCnameUncloaking
                        )
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Resolver Resilience & DNSSEC", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Failover is ordered and validated; responses are never merged. Encrypted DNS never falls back to plaintext. Health scores come only from real query outcomes.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Automatic encrypted provider failover", style = MaterialTheme.typography.bodyLarge)
                            Text("DoH or DoT only. A slow or failed request may also go to a backup selected below.", style = MaterialTheme.typography.labelSmall)
                        }
                        Switch(
                            checked = settings.resolverConfig.failoverEnabled,
                            onCheckedChange = { enabled ->
                                onUpdateResolverConfig(settings.resolverConfig.copy(failoverEnabled = enabled))
                            }
                        )
                    }
                    if (settings.resolverConfig.failoverEnabled) {
                        DnsProviderPreset.entries.filter {
                            it != DnsProviderPreset.CUSTOM && it != settings.resolverConfig.preset
                        }.forEach { preset ->
                            FilterChip(
                                selected = preset.id in settings.resolverConfig.failoverProviderIds,
                                onClick = {
                                    val ids = settings.resolverConfig.failoverProviderIds.toMutableSet().apply {
                                        if (!add(preset.id)) remove(preset.id)
                                    }
                                    onUpdateResolverConfig(settings.resolverConfig.copy(failoverProviderIds = ids))
                                },
                                label = { Text(preset.displayName) },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Prefer fastest measured healthy provider", Modifier.weight(1f))
                            Switch(
                                checked = settings.resolverConfig.fastestHealthyProvider,
                                onCheckedChange = {
                                    onUpdateResolverConfig(settings.resolverConfig.copy(fastestHealthyProvider = it))
                                }
                            )
                        }
                    }
                    OutlinedTextField(
                        value = diagnosticDomain,
                        onValueChange = { diagnosticDomain = it },
                        label = { Text("Diagnostic DNS name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text("Diagnostics sends this name to your configured DNS plan without using AdShield’s cache or local filters. The benchmark sends it to every tested resolver.",
                        style = MaterialTheme.typography.bodySmall)
                    Button(
                        onClick = { onRunDnsDiagnostics(diagnosticDomain) },
                        enabled = !isRunningDnsDiagnostics && !isRunningDnsBenchmark,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(if (isRunningDnsDiagnostics) "Running real DNS query…" else "Run DNS diagnostics") }
                    OutlinedButton(
                        onClick = { onRunDnsBenchmark(diagnosticDomain) },
                        enabled = !isRunningDnsBenchmark && !isRunningDnsDiagnostics,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            if (isRunningDnsBenchmark) {
                                "Benchmarking ${settings.resolverConfig.protocol.name} resolvers…"
                            } else {
                                "Benchmark all ${settings.resolverConfig.protocol.name} resolvers"
                            }
                        )
                    }
                    dnsBenchmarkReport?.let { bench ->
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = "Resolver speed ranking (${bench.protocol.name} · ${bench.reachableCount}/${bench.entries.size} reachable)",
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodyMedium
                                )
                                bench.fastestReachable?.takeIf { !it.isCurrentlySelected }?.let { fastest ->
                                    Button(
                                        onClick = { onApplyBenchmarkedPreset(fastest.preset) },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("Use fastest: ${fastest.providerName} (${fastest.latencyMs} ms)")
                                    }
                                }
                                bench.entries.forEachIndexed { idx, entry ->
                                    val isCurrentlySelected =
                                        settings.resolverConfig.preset == entry.preset &&
                                            settings.resolverConfig.protocol == bench.protocol
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                            Text(
                                                text = "${idx + 1}. ${entry.providerName}",
                                                style = MaterialTheme.typography.bodySmall,
                                                fontWeight = if (isCurrentlySelected) FontWeight.Bold else FontWeight.Normal,
                                                color = if (isCurrentlySelected) EmeraldPrimary else MaterialTheme.colorScheme.onSurface
                                            )
                                            val meta = if (entry.reachable) {
                                                buildString {
                                                    append("${entry.latencyMs} ms")
                                                    entry.dnssecStatus?.let { append(" · ${it.name}") }
                                                    if (entry.forwardsClientSubnet) append(" · ECS")
                                                }
                                            } else {
                                                "Unreachable (${entry.errorMessage ?: "failed"})"
                                            }
                                            Text(
                                                text = meta,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = if (entry.reachable) CyberCyan else WarningAmber
                                            )
                                        }
                                        if (isCurrentlySelected) {
                                            StatusPill("Active", EmeraldPrimary)
                                        } else if (entry.reachable) {
                                            TextButton(onClick = { onApplyBenchmarkedPreset(entry.preset) }) {
                                                Text("Use")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    dnsDiagnosticReport?.let { report ->
                        Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(10.dp)) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(report.outcome, fontWeight = FontWeight.SemiBold)
                                Text("${report.domain} · A query")
                                Text(report.transportAndProvider, style = MaterialTheme.typography.bodySmall)
                                Text("${report.latencyMs} ms total · live probe (no local cache)", style = MaterialTheme.typography.bodySmall)
                                if (report.successful) {
                                    val edns = report.ednsVersion?.let { "EDNS$it" } ?: "No EDNS in reply"
                                    Text("RCODE ${report.responseCode} · ${report.answerCount} answer record(s) · $edns", style = MaterialTheme.typography.bodySmall)
                                }
                                Text(report.dnssecStatus?.label ?: "No DNSSEC evidence available", style = MaterialTheme.typography.bodySmall)
                                report.extendedErrorCodes.forEach { code -> Text(dnsExtendedErrorLabel(code), style = MaterialTheme.typography.bodySmall) }
                                if (report.issues.isNotEmpty()) Text("Resolver issues", style = MaterialTheme.typography.labelLarge)
                                report.issues.forEach { issue ->
                                    val errors = issue.extendedErrorCodes.joinToString("; ", transform = ::dnsExtendedErrorLabel)
                                    Text("${issue.providerName}: ${issue.reason}${if (errors.isEmpty()) "" else " · $errors"}", style = MaterialTheme.typography.bodySmall)
                                }
                                Text("AD is upstream evidence, not local DNSSEC validation. This is not a DNS leak test.", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                    Text("DNSSEC handling", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                    DnssecMode.entries.forEach { mode ->
                        FilterChip(
                            selected = settings.resolverConfig.dnssecMode == mode,
                            onClick = { onUpdateResolverConfig(settings.resolverConfig.copy(dnssecMode = mode)) },
                            label = { Text(mode.label) },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    Text(
                        settings.resolverConfig.dnssecMode.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (settings.resolverConfig.dnssecMode == DnssecMode.REQUIRE_AUTHENTICATED_ANSWERS)
                            WarningAmber else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Network & Emergency DNS Policies", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "These policies govern DNS queries only. Non-DNS traffic bypasses the local tunnel. Passthrough still uses the configured upstream resolver.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    NetworkTransportPolicy.entries.forEach { transport ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Filter on ${transport.label}", Modifier.weight(1f))
                            Switch(
                                checked = transport in settings.dnsFirewallPolicy.protectedTransports,
                                onCheckedChange = { onSetTransportProtected(transport, it) }
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Emergency allowlist-only DNS", style = MaterialTheme.typography.bodyLarge, color = WarningAmber)
                            Text("Blocks every domain not explicitly allowed by you or the built-in safety list", style = MaterialTheme.typography.labelSmall)
                        }
                        Switch(
                            checked = settings.dnsFirewallPolicy.emergencyAllowlistOnly,
                            onCheckedChange = { enabled ->
                                if (enabled) showEmergencyConfirm = true else onSetEmergencyAllowlistOnly(false)
                            }
                        )
                    }
                }
            }
        }

        // Per-App VPN Controls & Streaming Compatibility Card
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Apps, contentDescription = null, tint = EmeraldPrimary)
                        Spacer(modifier = Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            val dnsOverrides = settings.dnsFirewallPolicy.appPolicies.count { it.value != AppDnsPolicy.DEFAULT }
                            Text(
                                text = "Per-App Firewall & Split-Tunnel",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "${settings.excludedAppPackages.size} bypassed · $dnsOverrides per-app DNS rule(s)",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Exclude specific banking, VoIP, or Android Auto applications if they require direct local LAN access. Also displays compatibility notes for streaming apps (YouTube, TikTok, Facebook).",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = {
                            onLoadInstalledApps()
                            onOpenAppFirewall()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Open Per-App Firewall & Split-Tunnel")
                    }
                }
            }
        }

        // Background Lifecycle & Visual Theme Card
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Default.Power, contentDescription = null, tint = EmeraldPrimary)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "Auto-Restore Protection on Reboot",
                                    style = MaterialTheme.typography.titleMedium
                                )
                                Text(
                                    text = "Automatically resumes foreground VPN after device restart",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Switch(
                            checked = settings.autoStartOnBoot,
                            onCheckedChange = onToggleAutoStartBoot
                        )
                    }

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Palette, contentDescription = null, tint = CyberCyan)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Interface Theme:",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        DarkThemePreference.entries.forEach { pref ->
                            FilterChip(
                                selected = settings.darkThemeMode == pref,
                                onClick = { onChangeThemePreference(pref) },
                                label = {
                                    Text(
                                        text = pref.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        maxLines = 1
                                    )
                                },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Backup & Restore + Privacy Policy Disclosures Card
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Configuration Backup & Privacy Disclosures",
                        style = MaterialTheme.typography.titleMedium
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                coroutineScope.launch {
                                    backupJsonBuffer = onExportBackupJson()
                                    showBackupDialog = true
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Backup, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Backup / Restore")
                        }

                        OutlinedButton(
                            onClick = { showPrivacyPolicyDialog = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Policy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Privacy Policy")
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            coroutineScope.launch {
                                val report = runCatching { onBuildDiagnosticReport() }.getOrNull()
                                if (report == null) {
                                    diagnosticStatus = "Could not build the diagnostic report."
                                } else {
                                    pendingDiagnosticReport = report
                                    diagnosticReportLauncher.launch("adshield-diagnostic-report.txt")
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Info, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Export diagnostic report")
                    }

                    Text(
                        text = "The diagnostic report is a text file of counts, settings and timestamps " +
                            "only. It contains no domains, app package names, file paths or identifiers, " +
                            "and it is never uploaded automatically.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    diagnosticStatus?.let { status ->
                        Text(
                            text = status,
                            style = MaterialTheme.typography.labelMedium,
                            color = CyberCyan
                        )
                    }
                }
            }
        }

        item {
            val cycleCount = SystemTileEngine.buildPrivateDnsCycle(settings.privateDnsTileConfig).size
            val usbAutoRevertSummary = if (settings.usbDebuggingTileConfig.autoRevertEnabled) {
                "Auto-revert ${settings.usbDebuggingTileConfig.autoRevertDelayMinutes}m"
            } else {
                "Manual toggle"
            }
            Card(
                modifier = Modifier.fillMaxWidth().clickable(onClick = onOpenQuickTiles),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Default.Tune, contentDescription = null, tint = CyberCyan)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("Quick Settings Tiles & Widget", style = MaterialTheme.typography.titleMedium)
                            StatusPill(
                                text = "Ready",
                                color = EmeraldPrimary
                            )
                        }
                        Text(
                            if (hasQuickTilePermission) {
                                "AdShield VPN tile, Home Widget, Private DNS ($cycleCount steps) & USB Debugging ($usbAutoRevertSummary)"
                            } else {
                                "Tap for quick permission setup (Wireless ADB / PC / Root) & add tiles"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = "Open Quick Settings Tiles", tint = MaterialTheme.colorScheme.primary)
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth().clickable(onClick = onOpenAbout),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Default.Info, contentDescription = null, tint = EmeraldPrimary)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("About Us", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Version, privacy, and project links",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = "Open About Us", tint = MaterialTheme.colorScheme.primary)
                }
            }
        }
    }

    if (showAppExclusionDialog) {
        var appSearch by remember { mutableStateOf("") }
        val filteredApps = remember(installedApps, appSearch) {
            installedApps.filter {
                appSearch.isBlank() ||
                    it.appName.contains(appSearch, ignoreCase = true) ||
                    it.packageName.contains(appSearch, ignoreCase = true)
            }
        }

        AlertDialog(
            onDismissRequest = { showAppExclusionDialog = false },
            title = { Text("Per-App VPN & DNS Policies") },
            text = {
                Column(modifier = Modifier.height(420.dp)) {
                    OutlinedTextField(
                        value = appSearch,
                        onValueChange = { appSearch = it },
                        label = { Text("Search installed apps") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(filteredApps, key = { it.packageName }, contentType = { "installed-app" }) { app ->
                            Card(
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant
                                )
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = app.appName,
                                                style = MaterialTheme.typography.titleMedium
                                            )
                                            Text(
                                                text = app.packageName,
                                                style = MaterialTheme.typography.labelMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Switch(
                                            checked = app.isExcludedFromVpn,
                                            onCheckedChange = { excluded ->
                                                onToggleAppExclusion(app.packageName, excluded)
                                            }
                                        )
                                    }

                                    Text(
                                        "DNS policy (does not control non-DNS traffic)",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        listOf(
                                            AppDnsPolicy.DEFAULT to "Global",
                                            AppDnsPolicy.ALLOW_ALL to "Allow",
                                            AppDnsPolicy.BLOCK_ALL to "Block"
                                        ).forEach { (policy, label) ->
                                            FilterChip(
                                                selected = app.dnsPolicy == policy,
                                                onClick = { onSetAppDnsPolicy(app.packageName, policy) },
                                                label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                                            )
                                        }
                                    }

                                    if (app.compatibilityNote != null) {
                                        Spacer(modifier = Modifier.height(4.dp))
                                        Row(verticalAlignment = Alignment.Top) {
                                            Icon(
                                                imageVector = Icons.Default.Warning,
                                                contentDescription = null,
                                                tint = WarningAmber,
                                                modifier = Modifier.size(14.dp)
                                            )
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Text(
                                                text = app.compatibilityNote,
                                                style = MaterialTheme.typography.labelMedium,
                                                color = WarningAmber
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAppExclusionDialog = false }) {
                    Text("Done")
                }
            }
        )
    }

    if (showEmergencyConfirm) {
        AlertDialog(
            onDismissRequest = { showEmergencyConfirm = false },
            title = { Text("Enable emergency DNS lockdown?") },
            text = { Text("Most apps and websites will stop resolving. Only explicit user allowlist entries and the built-in compatibility safety allowlist will resolve. Non-DNS traffic is not blocked.") },
            confirmButton = {
                TextButton(onClick = {
                    onSetEmergencyAllowlistOnly(true)
                    showEmergencyConfirm = false
                }) { Text("Enable lockdown") }
            },
            dismissButton = { TextButton(onClick = { showEmergencyConfirm = false }) { Text("Cancel") } }
        )
    }

    if (showBackupDialog) {
        AlertDialog(
            onDismissRequest = { showBackupDialog = false },
            title = { Text("Backup & Restore Configuration (JSON)") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Copy the JSON below to save your custom rules, protection mode, and exclusions, or paste a saved JSON backup to restore:",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    OutlinedTextField(
                        value = backupJsonBuffer,
                        onValueChange = { backupJsonBuffer = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(220.dp)
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onRestoreBackupJson(backupJsonBuffer)
                        showBackupDialog = false
                    }
                ) {
                    Icon(Icons.Default.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Restore JSON")
                }
            },
            dismissButton = {
                TextButton(onClick = { showBackupDialog = false }) {
                    Text("Close")
                }
            }
        )
    }

    if (showPrivacyPolicyDialog) {
        AlertDialog(
            onDismissRequest = { showPrivacyPolicyDialog = false },
            title = { Text("Privacy, Security & Google Play Data Safety") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "1. Local-Only VpnService Processing: AdShield Pro uses Android VpnService exclusively to create a local on-device DNS firewall. Non-DNS application traffic bypasses the TUN interface directly.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "2. Zero HTTPS Interception or Root Certificates: AdShield Pro never installs a CA certificate and never decrypts or inspects HTTPS payloads.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "3. Zero Browsing Data Collection or Sale: All DNS query logs and statistics are stored strictly inside your local SQLite database and can be disabled or wiped at any time.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "4. DNS Protocol Disclosure: Allowed DNS queries use your selected DoH, DoT, or unencrypted UDP/TCP resolver. If DoH or DoT fails, DNS returns SERVFAIL rather than silently switching to plaintext.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "5. Encrypted DNS Bypass Limitation: Applications that use hardcoded proprietary DoH/QUIC resolvers may bypass OS DNS routing unless configured to use system DNS.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showPrivacyPolicyDialog = false }) {
                    Text("Close")
                }
            }
        )
    }
}
