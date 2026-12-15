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
                print("Batten Background Radar — \(report.items.count) items (\(report.runningCount) running, \(report.orphanedCount) orphaned, \(report.telemetryCount) updater/telemetry, \(report.disabledCount) disabled)\n")
                for item in report.items.prefix(40) {
                    let status = item.isOrphaned ? "ORPHAN" : (item.isDisabled ? "OFF   " : (item.isRunning ? "RUN   " : "IDLE  "))
                    print("  [\(status)] \(item.vendor.padding(toLength: 12, withPad: " ", startingAt: 0)) \(item.label) (\(item.scope.displayName))")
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
