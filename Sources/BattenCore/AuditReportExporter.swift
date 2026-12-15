// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public struct AuditReportExporter: Sendable {
    public init() {}

    public func renderMarkdown(
        scan: ScanReport,
        radar: BackgroundRadarReport?,
        traces: PrivacyTracesReport?,
        permissions: PermissionsAuditReport?,
        network: NetworkTelemetryReport?
    ) -> String {
        let pct = Int((scan.hardeningScore * 100).rounded())
        let sip = scan.environment.sipEnabled.map { $0 ? "Enabled" : "Disabled" } ?? "Unknown"
        let timestamp = ISO8601DateFormatter().string(from: scan.environment.scannedAt)

        var md = """
        # Batten Privacy & Security Audit Report

        - **Generated**: \(timestamp)
        - **System**: macOS \(scan.environment.osVersion) (\(scan.environment.osBuild)) · SIP \(sip)
        - **Hardening Score**: **\(pct)%** (\(scan.hardenedCount) hardened · \(scan.exposedCount) exposed · \(scan.unreadableCount) protected · \(scan.notInstalledCount) not installed)

        ---

        ## 1. Hardening Rules Summary

        """

        for category in RuleCategory.allCases {
            let items = scan.evaluations.filter { $0.rule.category == category && $0.isApplicable }
            guard !items.isEmpty else { continue }
            md += "### \(category.displayName)\n\n"
            md += "| Status | Risk | Rule | Current | Target |\n"
            md += "| --- | --- | --- | --- | --- |\n"
            for eval in items {
                let icon = eval.state == .hardened ? "PASS" : (eval.state == .exposed ? "OPEN" : "LOCK")
                md += "| \(icon) | \(eval.rule.risk.displayName) | \(eval.rule.title) | `\(eval.currentValue ?? "unreadable")` | `\(eval.targetValue)` |\n"
            }
            md += "\n"
        }

        if let radar {
            md += """
            ## 2. Background Radar (LaunchAgents & Daemons)

            - **Total**: \(radar.items.count) items (\(radar.runningCount) running, \(radar.telemetryCount) updater/telemetry, \(radar.orphanedCount) orphaned, \(radar.unsignedCount) unsigned/ad-hoc, \(radar.disabledCount) disabled)

            | Status | Vendor | Label | Signature | Scope |
            | --- | --- | --- | --- | --- |

            """
            for item in radar.items {
                let st = item.isOrphaned ? "Orphaned" : (item.isDisabled ? "Disabled" : (item.isRunning ? "Running" : "Idle"))
                let sig = item.signature.authority ?? item.signature.status.displayName
                md += "| \(st) | \(item.vendor) | `\(item.label)` | \(sig) | \(item.scope.displayName) |\n"
            }
            md += "\n"
        }

        if let permissions {
            md += """
            ## 3. Sensitive App Permissions (TCC)

            - **Allowed Grants**: \(permissions.allowedCount) (\(permissions.orphanedCount) orphaned from uninstalled apps)

            | Permission | App | Client ID | Scope | Status |
            | --- | --- | --- | --- | --- |

            """
            for grant in permissions.grants.filter(\.allowed) {
                let st = grant.isInstalled ? "Installed" : "Orphaned"
                md += "| \(grant.service.displayName) | \(grant.displayName) | `\(grant.client)` | \(grant.scope) | \(st) |\n"
            }
            md += "\n"
        }

        if let traces {
            let mb = String(format: "%.1f MB", Double(traces.totalBucketBytes) / 1_048_576.0)
            md += """
            ## 4. Privacy Traces

            - **Hidden Download History (`QuarantineEventsV2`)**: \(traces.quarantine.accessible ? "\(traces.quarantine.totalCount) records" : "Protected")
            - **Diagnostic & Crash Caches**: \(traces.totalBucketFiles) files (\(mb))

            """
        }

        if let network {
            md += """
            ## 5. Active Outbound Connections Snapshot

            - **Established TCP Connections**: \(network.connections.count) across \(network.uniqueProcessCount) processes
            - **Telemetry Endpoints Flagged**: \(network.telemetryConnections.count)

            """
            for conn in network.telemetryConnections {
                md += "- `\(conn.processName)` (PID \(conn.pid)) → `\(conn.displayRemote)` (\(conn.telemetryProvider ?? "Telemetry"))\n"
            }
            md += "\n"
        }

        md += "---\n*Generated locally by Batten (`batten-core`, MPL-2.0). Zero telemetry.*\n"
        return md
    }
}
