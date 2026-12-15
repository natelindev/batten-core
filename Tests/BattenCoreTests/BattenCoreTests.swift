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
        #expect(catalog.rules.count >= 80)
        try catalog.validate()

        let categories = Set(catalog.rules.map(\.category))
        #expect(categories == Set(RuleCategory.allCases))
    }

    @Test("BackgroundRadarScanner detects orphaned and telemetry agents in isolated temp dir")
    func testBackgroundRadarScanner() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("batten-radar-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let orphanPlist: [String: Any] = [
            "Label": "com.adobe.GC.Invoker-1.0",
            "ProgramArguments": ["/nonexistent/path/AdobeGCInvoker"],
            "RunAtLoad": true
        ]
        let orphanData = try PropertyListSerialization.data(fromPropertyList: orphanPlist, format: .xml, options: 0)
        try orphanData.write(to: tempDir.appendingPathComponent("com.adobe.GC.Invoker-1.0.plist"))

        let updaterPlist: [String: Any] = [
            "Label": "com.google.keystone.agent",
            "ProgramArguments": ["/bin/ls"],
            "RunAtLoad": true
        ]
        let updaterData = try PropertyListSerialization.data(fromPropertyList: updaterPlist, format: .xml, options: 0)
        try updaterData.write(to: tempDir.appendingPathComponent("com.google.keystone.agent.plist"))

        let scanner = BackgroundRadarScanner(
            homeDirectory: tempDir.path,
            customDirectories: [(.userAgent, tempDir.path)]
        )
        let report = scanner.scan()
        #expect(report.items.count == 2)
        #expect(report.orphanedCount == 1)
        #expect(report.telemetryCount == 1)
        #expect(report.items.first?.isOrphaned == true)
        #expect(report.items.first?.vendor == "Adobe")
    }

    @Test("PrivacyTracesScanner reads QuarantineEventsV2 SQLite records cleanly")
    func testQuarantineDatabaseScan() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("batten-traces-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let dbPath = tempDir.appendingPathComponent("QuarantineEventsV2").path
        let runner = ProcessRunner()
        let setupSQL = """
        CREATE TABLE LSQuarantineEvent (
            LSQuarantineEventIdentifier TEXT,
            LSQuarantineTimeStamp REAL,
            LSQuarantineAgentName TEXT,
            LSQuarantineOriginURLString TEXT,
            LSQuarantineDataURLString TEXT
        );
        INSERT INTO LSQuarantineEvent VALUES ('id-1', 750000000.0, 'Google Chrome', 'https://example.com', 'https://example.com/file.dmg');
        INSERT INTO LSQuarantineEvent VALUES ('id-2', 750000100.0, 'Safari', 'https://apple.com', 'https://apple.com/app.pkg');
        """
        let out = runner.run("/usr/bin/sqlite3", arguments: [dbPath, setupSQL])
        #expect(out.status == 0)

        let scanner = PrivacyTracesScanner(homeDirectory: tempDir.path)
        let audit = scanner.scanQuarantineDatabase(customPath: dbPath)
        #expect(audit.accessible == true)
        #expect(audit.totalCount == 2)
        #expect(audit.recentEvents.count == 2)
        #expect(audit.topAgents.count == 2)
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

    @Test("CodeSignatureInspector identifies Apple system binaries and missing files")
    func testCodeSignatureInspector() {
        let appleSig = CodeSignatureInspector.inspect(path: "/bin/ls")
        #expect(appleSig.status == .apple)

        let missingSig = CodeSignatureInspector.inspect(path: "/nonexistent/batten/bin")
        #expect(missingSig.status == .missing)
    }

    @Test("PermissionsAuditor parses isolated TCC SQLite database")
    func testPermissionsAuditor() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("batten-tcc-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let dbPath = tempDir.appendingPathComponent("TCC.db").path
        let runner = ProcessRunner()
        let setup = """
        CREATE TABLE access (
            service TEXT,
            client TEXT,
            auth_value INTEGER,
            last_modified INTEGER
        );
        INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.example.ghostapp', 2, 1730000000);
        INSERT INTO access VALUES ('kTCCServiceCamera', 'com.apple.Safari', 2, 1730000000);
        INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'com.example.denied', 0, 1730000000);
        """
        #expect(runner.run("/usr/bin/sqlite3", arguments: [dbPath, setup]).status == 0)

        let report = PermissionsAuditor(homeDirectory: tempDir.path).scan(
            customUserDB: dbPath,
            customSystemDB: tempDir.appendingPathComponent("missing.db").path
        )
        #expect(report.userDatabaseAccessible == true)
        #expect(report.allowedCount == 2)
        #expect(report.orphanedCount == 1)
    }

    @Test("NetworkTelemetryScanner matches known telemetry host signatures")
    func testTelemetryEndpointMatching() {
        #expect(NetworkTelemetryScanner.matchTelemetryProvider(host: "vortex.data.microsoft.com") == "Microsoft Telemetry")
        #expect(NetworkTelemetryScanner.matchTelemetryProvider(host: "o123.ingest.sentry.io") == "Sentry Error Tracking")
        #expect(NetworkTelemetryScanner.matchTelemetryProvider(host: "github.com") == nil)
    }

    @Test("Simplified Chinese localization pack covers 100% of bundled rules")
    func testChineseLocalizationCompleteness() throws {
        let catalog = try RuleCatalog.loadBundled()
        let zhPack = RuleLocalizationPack.loadBundled(localeCode: "zh-Hans")
        let missing = catalog.rules.map(\.id).filter { zhPack.entries[$0] == nil }
        #expect(missing.isEmpty, "Missing zh-Hans translations for: \(missing.joined(separator: ", "))")
    }
}
