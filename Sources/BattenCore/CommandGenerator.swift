// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public struct CommandGenerator: Sendable {
    public init() {}

    public func manualApplyCommand(for rule: PrivacyRule, homeDirectory: String = NSHomeDirectory()) -> String {
        switch rule.spec {
        case .defaults(let spec):
            let prefix = rule.requiresAdmin ? "sudo " : ""
            let targetDomain = spec.plistPath.map { expandTilde($0, home: homeDirectory) } ?? spec.domain
            let hostFlag = (spec.currentHost == true) ? "-currentHost " : ""
            let typeFlag: String
            let valStr: String
            switch spec.valueType {
            case .bool:
                typeFlag = "-bool"
                valStr = spec.hardenedValue.description
            case .int:
                typeFlag = "-int"
                valStr = spec.hardenedValue.description
            case .string:
                typeFlag = "-string"
                valStr = shellQuote(spec.hardenedValue.description)
            }
            return "\(prefix)defaults \(hostFlag)write \(shellQuote(targetDomain)) \(shellQuote(spec.key)) \(typeFlag) \(valStr)"

        case .jsonConfig(let spec):
            let path = spec.filePaths.first.map { expandTilde($0, home: homeDirectory) } ?? "<config.json>"
            let key = spec.keyPath.joined(separator: ".")
            return "# Set \(key) = \"\(spec.hardenedValue.description)\" in \(shellQuote(path))"

        case .shellEnv(let spec):
            return "echo 'export \(spec.variable)=\(spec.hardenedValue)' >> ~/.zshrc"

        case .launchAgent(let spec):
            let uid = getuid()
            let domain = spec.scope == "system" ? "system" : "gui/\(uid)"
            return spec.labels
                .map { "launchctl disable \(domain)/\($0)" }
                .joined(separator: " && ")
        }
    }

    public func manualRevertCommand(for rule: PrivacyRule, homeDirectory: String = NSHomeDirectory()) -> String {
        switch rule.spec {
        case .defaults(let spec):
            let prefix = rule.requiresAdmin ? "sudo " : ""
            let targetDomain = spec.plistPath.map { expandTilde($0, home: homeDirectory) } ?? spec.domain
            let hostFlag = (spec.currentHost == true) ? "-currentHost " : ""
            return "\(prefix)defaults \(hostFlag)delete \(shellQuote(targetDomain)) \(shellQuote(spec.key))"

        case .jsonConfig(let spec):
            let path = spec.filePaths.first.map { expandTilde($0, home: homeDirectory) } ?? "<config.json>"
            let key = spec.keyPath.joined(separator: ".")
            return "# Remove or reset \(key) in \(shellQuote(path))"

        case .shellEnv(let spec):
            return "# Remove 'export \(spec.variable)=...' from ~/.zshrc"

        case .launchAgent(let spec):
            let uid = getuid()
            let domain = spec.scope == "system" ? "system" : "gui/\(uid)"
            return spec.labels
                .map { "launchctl enable \(domain)/\($0)" }
                .joined(separator: " && ")
        }
    }

    public func mobileConfigPreview(for rule: PrivacyRule) -> String? {
        guard rule.supportsMDM, case .defaults(let spec) = rule.spec, let mdmDomain = spec.mdmDomain else {
            return nil
        }
        let xmlValue: String
        switch spec.hardenedValue {
        case .bool(let v):
            xmlValue = v ? "<true/>" : "<false/>"
        case .int(let v):
            xmlValue = "<integer>\(v)</integer>"
        case .string(let v):
            xmlValue = "<string>\(xmlEscape(v))</string>"
        }
        return """
        <!-- Managed Preference Payload (\(mdmDomain)) -->
        <dict>
            <key>PayloadType</key>
            <string>\(xmlEscape(mdmDomain))</string>
            <key>\(xmlEscape(spec.key))</key>
            \(xmlValue)
        </dict>
        """
    }

    public func expandTilde(_ path: String, home: String) -> String {
        if path == "~" { return home }
        if path.hasPrefix("~/") {
            return home + String(path.dropFirst(1))
        }
        return path
    }

    private func shellQuote(_ value: String) -> String {
        if value.range(of: #"^[A-Za-z0-9._/\-~]+$"#, options: .regularExpression) != nil {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func xmlEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }
}
