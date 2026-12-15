// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import BattenCore
import Foundation
import Testing

@Suite("BattenCore Tests")
struct BattenCoreTests {
    @Test("Bundled rule catalog loads and validates cleanly")
    func testCatalogLoadsAndValidates() throws {
        let catalog = try RuleCatalog.loadBundled()
        #expect(catalog.rules.count >= 35)
        try catalog.validate()

        let categories = Set(catalog.rules.map(\.category))
        #expect(categories == Set(RuleCategory.allCases))
    }

    @Test("JSON config probe handles VS Code JSONC comments and trailing commas")
    func testJSONConfigProbe() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("batten-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let settingsFile = tempDir.appendingPathComponent("settings.json")
        let jsonc = """
        {
          // Editor telemetry setting
          "telemetry.telemetryLevel": "off",
          "editor.fontSize": 14,
        }
        """
        try jsonc.write(to: settingsFile, atomically: true, encoding: .utf8)

        let rule = PrivacyRule(
            id: "test.vscode",
            title: "VS Code Test",
            category: .devtools,
            risk: .safe,
            summary: "Test",
            tradeoff: "None",
            spec: .jsonConfig(.init(
                filePaths: [settingsFile.path],
                keyPath: ["telemetry.telemetryLevel"],
                hardenedValue: .string("off"),
                defaultWhenUnset: .string("all"),
                flatKey: true
            ))
        )

        let engine = RuleProbeEngine(homeDirectory: tempDir.path, shellConfigFiles: [])
        let eval = engine.evaluate(rule)
        #expect(eval.state == .hardened)
        #expect(eval.currentValue == "off")
        #expect(eval.isImplicitDefault == false)
    }

    @Test("Shell env probe distinguishes unset vs hardened export")
    func testShellEnvProbe() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("batten-env-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let zshrc = tempDir.appendingPathComponent(".zshrc")
        try "export HOMEBREW_NO_ANALYTICS=1\n".write(to: zshrc, atomically: true, encoding: .utf8)

        let rule = PrivacyRule(
            id: "test.homebrew",
            title: "Homebrew Test",
            category: .devtools,
            risk: .safe,
            summary: "Test",
            tradeoff: "None",
            spec: .shellEnv(.init(
                variable: "HOMEBREW_NO_ANALYTICS",
                hardenedValue: "1",
                acceptedHardenedValues: ["1", "true"],
                defaultWhenUnset: "0"
            ))
        )

        let engine = RuleProbeEngine(homeDirectory: tempDir.path, shellConfigFiles: [zshrc.path])
        let eval = engine.evaluate(rule)
        #expect(eval.state == .hardened)
        #expect(eval.currentValue == "1")
    }

    @Test("Command generator produces valid defaults command and MDM preview")
    func testCommandGenerator() {
        let rule = PrivacyRule(
            id: "test.chrome",
            title: "Chrome Metrics",
            category: .browsers,
            risk: .safe,
            summary: "Test",
            tradeoff: "None",
            supportsMDM: true,
            spec: .defaults(.init(
                domain: "com.google.Chrome",
                key: "MetricsReportingEnabled",
                valueType: .bool,
                hardenedValue: .bool(false),
                defaultWhenUnset: .bool(true),
                mdmDomain: "com.google.Chrome"
            ))
        )
        let gen = CommandGenerator()
        let cmd = gen.manualApplyCommand(for: rule)
        #expect(cmd == "defaults write com.google.Chrome MetricsReportingEnabled -bool false")
        let mdm = gen.mobileConfigPreview(for: rule)
        #expect(mdm?.contains("<string>com.google.Chrome</string>") == true)
        #expect(mdm?.contains("<false/>") == true)
    }
}
