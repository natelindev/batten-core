// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import CoreFoundation
import Foundation

public struct RuleProbeEngine: Sendable {
    private let inspector: SystemInspector
    private let commands: CommandGenerator
    private let runner: ProcessRunner
    private let shellConfigFiles: [String]

    public init(
        homeDirectory: String = NSHomeDirectory(),
        shellConfigFiles: [String]? = nil,
        runner: ProcessRunner = ProcessRunner()
    ) {
        self.inspector = SystemInspector(homeDirectory: homeDirectory, runner: runner)
        self.commands = CommandGenerator()
        self.runner = runner
        self.shellConfigFiles = shellConfigFiles ?? [
            "\(homeDirectory)/.zshenv",
            "\(homeDirectory)/.zprofile",
            "\(homeDirectory)/.zshrc",
            "\(homeDirectory)/.bash_profile",
            "\(homeDirectory)/.bashrc"
        ]
    }

    public func evaluate(_ rule: PrivacyRule) -> RuleEvaluation {
        let applyCmd = commands.manualApplyCommand(for: rule, homeDirectory: inspector.homeDirectory)
        let revertCmd = commands.manualRevertCommand(for: rule, homeDirectory: inspector.homeDirectory)

        if !inspector.isAppInstalled(rule.detectApp) {
            return RuleEvaluation(
                rule: rule,
                state: .notInstalled,
                currentValue: nil,
                targetValue: targetString(for: rule.spec),
                isImplicitDefault: false,
                enforcedByMDM: false,
                detail: "Target application or tool is not installed on this Mac.",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        switch rule.spec {
        case .defaults(let spec):
            return evaluateDefaults(rule: rule, spec: spec, applyCmd: applyCmd, revertCmd: revertCmd)
        case .jsonConfig(let spec):
            return evaluateJSONConfig(rule: rule, spec: spec, applyCmd: applyCmd, revertCmd: revertCmd)
        case .shellEnv(let spec):
            return evaluateShellEnv(rule: rule, spec: spec, applyCmd: applyCmd, revertCmd: revertCmd)
        case .launchAgent(let spec):
            return evaluateLaunchAgent(rule: rule, spec: spec, applyCmd: applyCmd, revertCmd: revertCmd)
        }
    }

    private func evaluateDefaults(
        rule: PrivacyRule,
        spec: RuleSpec.DefaultsSpec,
        applyCmd: String,
        revertCmd: String
    ) -> RuleEvaluation {
        let targetStr = spec.hardenedValue.description
        let mdmForced = CFPreferencesAppValueIsForced(spec.key as CFString, spec.domain as CFString)

        var rawValue: Any?
        var readError: String?

        if let rawPlistPath = spec.plistPath {
            let expanded = inspector.expandTilde(rawPlistPath)
            if FileManager.default.fileExists(atPath: expanded) {
                do {
                    let data = try Data(contentsOf: URL(fileURLWithPath: expanded))
                    let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
                    if let dict = plist as? [String: Any] {
                        rawValue = dict[spec.key]
                    }
                } catch {
                    readError = error.localizedDescription
                }
            }
        }

        if rawValue == nil {
            if let cfVal = CFPreferencesCopyAppValue(spec.key as CFString, spec.domain as CFString) {
                rawValue = cfVal
            } else if spec.plistPath == nil {
                let userPlist = "\(inspector.homeDirectory)/Library/Preferences/\(spec.domain).plist"
                if FileManager.default.fileExists(atPath: userPlist),
                   let data = try? Data(contentsOf: URL(fileURLWithPath: userPlist)),
                   let dict = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] {
                    rawValue = dict[spec.key]
                }
            }
        }

        if let readError, rawValue == nil {
            return RuleEvaluation(
                rule: rule,
                state: .unreadable,
                currentValue: nil,
                targetValue: targetStr,
                isImplicitDefault: false,
                enforcedByMDM: mdmForced,
                detail: "Protected container or file cannot be read without Full Disk Access (\(readError)).",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        if let parsed = coerce(rawValue, as: spec.valueType) {
            let isHardened = parsed == spec.hardenedValue
            return RuleEvaluation(
                rule: rule,
                state: isHardened ? .hardened : .exposed,
                currentValue: parsed.description,
                targetValue: targetStr,
                isImplicitDefault: false,
                enforcedByMDM: mdmForced,
                detail: mdmForced
                    ? "Enforced via MDM profile (\(spec.domain) -> \(spec.key) = \(parsed.description))."
                    : "Current value in \(spec.domain) is \(parsed.description).",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        // Key is unset: rely on documented macOS/app implicit default
        let implicit = spec.defaultWhenUnset
        let isHardenedByDefault = (implicit == spec.hardenedValue)
        let currentDesc = implicit.map { "\($0.description) (default)" } ?? "unset"
        return RuleEvaluation(
            rule: rule,
            state: isHardenedByDefault ? .hardened : .exposed,
            currentValue: currentDesc,
            targetValue: targetStr,
            isImplicitDefault: true,
            enforcedByMDM: mdmForced,
            detail: "Key '\(spec.key)' is unset in \(spec.domain); system uses default (\(implicit?.description ?? "enabled")).",
            manualApplyCommand: applyCmd,
            manualRevertCommand: revertCmd
        )
    }

    private func evaluateJSONConfig(
        rule: PrivacyRule,
        spec: RuleSpec.JSONConfigSpec,
        applyCmd: String,
        revertCmd: String
    ) -> RuleEvaluation {
        let targetStr = spec.hardenedValue.description
        let expandedPaths = spec.filePaths.map { inspector.expandTilde($0) }
        guard let existingPath = expandedPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            let implicit = spec.defaultWhenUnset
            let isHardened = (implicit == spec.hardenedValue)
            return RuleEvaluation(
                rule: rule,
                state: isHardened ? .hardened : .exposed,
                currentValue: implicit.map { "\($0.description) (default)" } ?? "unset",
                targetValue: targetStr,
                isImplicitDefault: true,
                enforcedByMDM: false,
                detail: "Config file not yet created; app uses default telemetry setting.",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        guard let data = try? Data(contentsOf: URL(fileURLWithPath: existingPath)),
              let rawString = String(data: data, encoding: .utf8) else {
            return RuleEvaluation(
                rule: rule,
                state: .unreadable,
                currentValue: nil,
                targetValue: targetStr,
                detail: "Unable to read JSON file at \(existingPath).",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        let cleaned = stripJSONComments(rawString)
        guard let cleanedData = cleaned.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: cleanedData) as? [String: Any] else {
            return RuleEvaluation(
                rule: rule,
                state: .unreadable,
                currentValue: nil,
                targetValue: targetStr,
                detail: "JSON config at \(existingPath) contains syntax that could not be parsed.",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        let extracted: Any?
        if spec.flatKey {
            let key = spec.keyPath.joined(separator: ".")
            extracted = root[key]
        } else {
            var cursor: Any? = root
            for segment in spec.keyPath {
                if let dict = cursor as? [String: Any] {
                    cursor = dict[segment]
                } else {
                    cursor = nil
                    break
                }
            }
            extracted = cursor
        }

        if let parsed = coerceDynamic(extracted) {
            let isHardened = parsed == spec.hardenedValue
            return RuleEvaluation(
                rule: rule,
                state: isHardened ? .hardened : .exposed,
                currentValue: parsed.description,
                targetValue: targetStr,
                isImplicitDefault: false,
                enforcedByMDM: false,
                detail: "Found '\(spec.keyPath.joined(separator: "."))' = \(parsed.description) in \(existingPath).",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        let implicit = spec.defaultWhenUnset
        let isHardened = (implicit == spec.hardenedValue)
        return RuleEvaluation(
            rule: rule,
            state: isHardened ? .hardened : .exposed,
            currentValue: implicit.map { "\($0.description) (default)" } ?? "unset",
            targetValue: targetStr,
            isImplicitDefault: true,
            enforcedByMDM: false,
            detail: "Key '\(spec.keyPath.joined(separator: "."))' is not set in \(existingPath); app uses default.",
            manualApplyCommand: applyCmd,
            manualRevertCommand: revertCmd
        )
    }

    private func evaluateShellEnv(
        rule: PrivacyRule,
        spec: RuleSpec.ShellEnvSpec,
        applyCmd: String,
        revertCmd: String
    ) -> RuleEvaluation {
        let accepted = Set(spec.acceptedHardenedValues ?? [spec.hardenedValue])

        var foundValue: String?
        var foundSource: String?

        // Check shell startup files first (reflects persistent config)
        let escapedVar = NSRegularExpression.escapedPattern(for: spec.variable)
        let pattern = ##"^\s*(?:export\s+)?"## + escapedVar + ##"\s*=\s*['"]?([^'"#\s]+)['"]?"##
        if let regex = try? NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines]) {
            for path in shellConfigFiles {
                guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
                let range = NSRange(content.startIndex..<content.endIndex, in: content)
                let matches = regex.matches(in: content, options: [], range: range)
                if let lastMatch = matches.last,
                   let valRange = Range(lastMatch.range(at: 1), in: content) {
                    foundValue = String(content[valRange])
                    foundSource = (path as NSString).lastPathComponent
                }
            }
        }

        // Also check live process environment as fallback
        if foundValue == nil, let envVal = ProcessInfo.processInfo.environment[spec.variable], !envVal.isEmpty {
            foundValue = envVal
            foundSource = "current environment"
        }

        if let foundValue {
            let isHardened = accepted.contains(foundValue)
            return RuleEvaluation(
                rule: rule,
                state: isHardened ? .hardened : .exposed,
                currentValue: foundValue,
                targetValue: spec.hardenedValue,
                isImplicitDefault: false,
                enforcedByMDM: false,
                detail: "Found \(spec.variable)=\(foundValue) in \(foundSource ?? "shell").",
                manualApplyCommand: applyCmd,
                manualRevertCommand: revertCmd
            )
        }

        return RuleEvaluation(
            rule: rule,
            state: .exposed,
            currentValue: "\(spec.defaultWhenUnset ?? "unset") (default)",
            targetValue: spec.hardenedValue,
            isImplicitDefault: true,
            enforcedByMDM: false,
            detail: "\(spec.variable) is not exported in your shell startup files.",
            manualApplyCommand: applyCmd,
            manualRevertCommand: revertCmd
        )
    }

    private func evaluateLaunchAgent(
        rule: PrivacyRule,
        spec: RuleSpec.LaunchAgentSpec,
        applyCmd: String,
        revertCmd: String
    ) -> RuleEvaluation {
        let uid = getuid()
        let domain = spec.scope == "system" ? "system" : "gui/\(uid)"
        let out = runner.run("/bin/launchctl", arguments: ["print-disabled", domain]).stdout

        var disabledStates: [String: Bool] = [:]
        for label in spec.labels {
            if out.contains("\"\(label)\" => disabled") || out.contains("\"\(label)\" => true") {
                disabledStates[label] = true
            } else {
                disabledStates[label] = false
            }
        }

        let allDisabled = !spec.labels.isEmpty && spec.labels.allSatisfy { disabledStates[$0] == true }
        let disabledCount = disabledStates.values.filter { $0 }.count
        return RuleEvaluation(
            rule: rule,
            state: allDisabled ? .hardened : .exposed,
            currentValue: allDisabled ? "disabled" : "active (\(spec.labels.count - disabledCount)/\(spec.labels.count) enabled)",
            targetValue: "disabled",
            isImplicitDefault: false,
            enforcedByMDM: false,
            detail: allDisabled
                ? "All target LaunchAgents are disabled in \(domain)."
                : "One or more target LaunchAgents are active in \(domain).",
            manualApplyCommand: applyCmd,
            manualRevertCommand: revertCmd
        )
    }

    private func targetString(for spec: RuleSpec) -> String {
        switch spec {
        case .defaults(let s): return s.hardenedValue.description
        case .jsonConfig(let s): return s.hardenedValue.description
        case .shellEnv(let s): return s.hardenedValue
        case .launchAgent: return "disabled"
        }
    }

    private func coerce(_ value: Any?, as type: DefaultsValueType) -> RuleValue? {
        guard let value else { return nil }
        switch type {
        case .bool:
            if let num = value as? NSNumber {
                return .bool(num.boolValue)
            }
            if let str = value as? String {
                if str.lowercased() == "true" || str == "1" { return .bool(true) }
                if str.lowercased() == "false" || str == "0" { return .bool(false) }
            }
            return nil
        case .int:
            if let num = value as? NSNumber {
                return .int(num.intValue)
            }
            if let str = value as? String, let intVal = Int(str) {
                return .int(intVal)
            }
            return nil
        case .string:
            if let str = value as? String {
                return .string(str)
            }
            return nil
        }
    }

    private func coerceDynamic(_ value: Any?) -> RuleValue? {
        guard let value else { return nil }
        if let str = value as? String { return .string(str) }
        if let num = value as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return .bool(num.boolValue)
            }
            return .int(num.intValue)
        }
        return nil
    }

    private func stripJSONComments(_ input: String) -> String {
        var result = ""
        var inString = false
        var escaped = false
        let chars = Array(input)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if inString {
                result.append(c)
                if escaped {
                    escaped = false
                } else if c == "\\" {
                    escaped = true
                } else if c == "\"" {
                    inString = false
                }
                i += 1
            } else {
                if c == "\"" {
                    inString = true
                    result.append(c)
                    i += 1
                } else if c == "/", i + 1 < chars.count, chars[i + 1] == "/" {
                    i += 2
                    while i < chars.count && chars[i] != "\n" {
                        i += 1
                    }
                } else if c == "/", i + 1 < chars.count, chars[i + 1] == "*" {
                    i += 2
                    while i + 1 < chars.count && !(chars[i] == "*" && chars[i + 1] == "/") {
                        i += 1
                    }
                    i += 2
                } else {
                    result.append(c)
                    i += 1
                }
            }
        }
        // Strip trailing commas before } or ] (common in VS Code settings.json)
        let trailingComma = try? NSRegularExpression(pattern: #",(\s*[}\]])"#, options: [])
        let range = NSRange(result.startIndex..<result.endIndex, in: result)
        return trailingComma?.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "$1") ?? result
    }
}

public struct BattenScanner: Sendable {
    public let catalog: RuleCatalog
    private let inspector: SystemInspector
    private let probeEngine: RuleProbeEngine

    public init(
        catalog: RuleCatalog,
        homeDirectory: String = NSHomeDirectory(),
        shellConfigFiles: [String]? = nil
    ) {
        self.catalog = catalog
        self.inspector = SystemInspector(homeDirectory: homeDirectory)
        self.probeEngine = RuleProbeEngine(homeDirectory: homeDirectory, shellConfigFiles: shellConfigFiles)
    }

    public func scan() async -> ScanReport {
        let environment = inspector.collectEnvironment()
        let rules = catalog.rules
        let engine = probeEngine

        let evaluations: [RuleEvaluation] = await withTaskGroup(of: (Int, RuleEvaluation).self) { group in
            for (index, rule) in rules.enumerated() {
                group.addTask {
                    (index, engine.evaluate(rule))
                }
            }
            var indexed: [(Int, RuleEvaluation)] = []
            indexed.reserveCapacity(rules.count)
            for await item in group {
                indexed.append(item)
            }
            return indexed.sorted { $0.0 < $1.0 }.map(\.1)
        }

        return ScanReport(environment: environment, evaluations: evaluations)
    }
}
