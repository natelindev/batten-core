// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import BattenCore
import Foundation

@main
struct BattenCLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let command = args.first else {
            printUsage()
            return
        }

        do {
            let catalog = try RuleCatalog.loadBundled()
            switch command {
            case "validate":
                try catalog.validate()
                print("OK: Validated \(catalog.rules.count) rules across \(RuleCategory.allCases.count) categories.")

            case "scan":
                let jsonMode = args.contains("--json")
                let onlyExposed = args.contains("--only-exposed")
                let scanner = BattenScanner(catalog: catalog)
                let report = await scanner.scan()

                if jsonMode {
                    let encoder = JSONEncoder()
                    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                    encoder.dateEncodingStrategy = .iso8601
                    let data = try encoder.encode(report)
                    print(String(decoding: data, as: UTF8.self))
                } else {
                    printReport(report, onlyExposed: onlyExposed)
                }

            case "inspect":
                guard args.count >= 2 else {
                    fputs("Usage: batten inspect <rule-id>\n", stderr)
                    exit(2)
                }
                let ruleID = args[1]
                guard let rule = catalog.rule(id: ruleID) else {
                    fputs("Rule not found: \(ruleID)\n", stderr)
                    exit(1)
                }
                let engine = RuleProbeEngine()
                let eval = engine.evaluate(rule)
                let generator = CommandGenerator()
                print("Rule:    \(rule.title) (\(rule.id))")
                print("State:   \(eval.state.rawValue.uppercased())")
                print("Risk:    \(rule.risk.displayName)")
                print("Current: \(eval.currentValue ?? "unknown")")
                print("Target:  \(eval.targetValue)")
                print("Detail:  \(eval.detail)")
                print("Summary: \(rule.summary)")
                print("Tradeoff:\(rule.tradeoff)")
                print("\nApply command:\n  \(eval.manualApplyCommand)")
                print("\nRevert command:\n  \(eval.manualRevertCommand)")
                if let mdm = generator.mobileConfigPreview(for: rule) {
                    print("\nMDM Payload Preview:\n\(mdm)")
                }

            case "radar":
                let report = BackgroundRadarScanner().scan()
                print("Batten Background Radar — \(report.items.count) items (\(report.runningCount) running, \(report.orphanedCount) orphaned, \(report.telemetryCount) updater/telemetry, \(report.unsignedCount) unsigned/ad-hoc)\n")
                for item in report.items.prefix(40) {
                    let status = item.isOrphaned ? "ORPHAN" : (item.isDisabled ? "OFF   " : (item.isRunning ? "RUN   " : "IDLE  "))
                    let sig = item.signature.status.displayName.padding(toLength: 8, withPad: " ", startingAt: 0)
                    print("  [\(status)] [\(sig)] \(item.vendor.padding(toLength: 12, withPad: " ", startingAt: 0)) \(item.label)")
                }

            case "traces":
                let report = PrivacyTracesScanner().scan()
                let q = report.quarantine
                print("Batten Privacy Traces")
                print("  QuarantineEventsV2: \(q.accessible ? "\(q.totalCount) hidden download records" : "unreadable")")
                for bucket in report.buckets {
                    let mb = String(format: "%.1f MB", Double(bucket.totalBytes) / 1_048_576.0)
                    print("  \(bucket.title): \(bucket.fileCount) files (\(mb))")
                }

            case "permissions":
                let report = PermissionsAuditor().scan()
                print("Batten Permissions Audit — \(report.allowedCount) granted (\(report.orphanedCount) orphaned)")
                for grant in report.grants.filter(\.allowed).prefix(50) {
                    let state = grant.isInstalled ? "OK    " : "ORPHAN"
                    print("  [\(state)] \(grant.service.displayName.padding(toLength: 16, withPad: " ", startingAt: 0)) \(grant.displayName) (\(grant.client))")
                }

            case "network":
                let report = await NetworkTelemetryScanner().scan()
                print("Batten Live Network — \(report.connections.count) active TCP connections across \(report.uniqueProcessCount) processes (\(report.telemetryConnections.count) telemetry flagged)\n")
                for conn in report.connections.prefix(40) {
                    let tag = conn.telemetryProvider.map { "TELEMETRY: \($0)" } ?? "ACTIVE"
                    print("  [\(tag)] \(conn.processName) (PID \(conn.pid)) -> \(conn.displayRemote)")
                }

            case "report":
                let scanner = BattenScanner(catalog: catalog)
                let scan = await scanner.scan()
                let radar = BackgroundRadarScanner().scan()
                let traces = PrivacyTracesScanner().scan()
                let perms = PermissionsAuditor().scan()
                let net = await NetworkTelemetryScanner().scan()
                let md = AuditReportExporter().renderMarkdown(
                    scan: scan,
                    radar: radar,
                    traces: traces,
                    permissions: perms,
                    network: net
                )
                print(md)

            case "--help", "-h", "help":
                printUsage()

            default:
                fputs("Unknown command: \(command)\n", stderr)
                printUsage()
                exit(2)
            }
        } catch {
            fputs("Error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    private static func printReport(_ report: ScanReport, onlyExposed: Bool) {
        let pct = Int((report.hardeningScore * 100).rounded())
        let sipText = report.environment.sipEnabled.map { $0 ? "Enabled" : "Disabled" } ?? "Unknown"
        print("Batten Privacy Scan — macOS \(report.environment.osVersion) (\(report.environment.osBuild)) · SIP \(sipText)")
        print("Score: \(pct)% (\(report.hardenedCount) hardened, \(report.exposedCount) exposed, \(report.unreadableCount) protected, \(report.notInstalledCount) not installed)\n")

        for category in RuleCategory.allCases {
            let items = report.evaluations.filter { eval in
                guard eval.rule.category == category else { return false }
                if onlyExposed { return eval.state == .exposed }
                return eval.state != .notInstalled
            }
            guard !items.isEmpty else { continue }
            print("[\(category.displayName)]")
            for item in items {
                let badge: String
                switch item.state {
                case .hardened: badge = "PASS"
                case .exposed: badge = "OPEN"
                case .unreadable: badge = "LOCK"
                case .notInstalled: badge = "SKIP"
                }
                let risk = item.rule.risk.displayName.padding(toLength: 8, withPad: " ", startingAt: 0)
                print("  [\(badge)] (\(risk)) \(item.rule.title)  [\(item.rule.id)]")
            }
            print("")
        }
    }

    private static func printUsage() {
        print("""
        batten — Open-source macOS privacy & telemetry auditor (MPL-2.0)

        Commands:
          batten scan [--only-exposed] [--json]   Scan live system and app privacy posture
          batten inspect <rule-id>                Inspect state, tradeoff, and exact command
          batten validate                         Validate rule catalog integrity
        """)
    }
}
