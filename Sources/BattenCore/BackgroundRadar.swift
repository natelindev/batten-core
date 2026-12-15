// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public enum BackgroundItemScope: String, Codable, CaseIterable, Sendable {
    case userAgent
    case systemAgent
    case systemDaemon

    public var displayName: String {
        switch self {
        case .userAgent: return "User Agent"
        case .systemAgent: return "System Agent"
        case .systemDaemon: return "System Daemon"
        }
    }

    public var requiresAdmin: Bool {
        self != .userAgent
    }
}

public enum BackgroundItemClassification: String, Codable, Sendable {
    case telemetryOrUpdater
    case orphan
    case standard

    public var displayName: String {
        switch self {
        case .telemetryOrUpdater: return "Updater / Telemetry"
        case .orphan: return "Orphaned"
        case .standard: return "Background Service"
        }
    }
}

public struct BackgroundItem: Codable, Identifiable, Equatable, Sendable {
    public var id: String { plistPath }
    public let label: String
    public let vendor: String
    public let scope: BackgroundItemScope
    public let plistPath: String
    public let executablePath: String?
    public let programArguments: [String]
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let isRunning: Bool
    public let pid: Int?
    public let isDisabled: Bool
    public let isOrphaned: Bool
    public let classification: BackgroundItemClassification
    public let signature: CodeSignatureInfo

    public init(
        label: String,
        vendor: String,
        scope: BackgroundItemScope,
        plistPath: String,
        executablePath: String?,
        programArguments: [String],
        runAtLoad: Bool,
        keepAlive: Bool,
        isRunning: Bool,
        pid: Int?,
        isDisabled: Bool,
        isOrphaned: Bool,
        classification: BackgroundItemClassification,
        signature: CodeSignatureInfo = CodeSignatureInfo(status: .unknown)
    ) {
        self.label = label
        self.vendor = vendor
        self.scope = scope
        self.plistPath = plistPath
        self.executablePath = executablePath
        self.programArguments = programArguments
        self.runAtLoad = runAtLoad
        self.keepAlive = keepAlive
        self.isRunning = isRunning
        self.pid = pid
        self.isDisabled = isDisabled
        self.isOrphaned = isOrphaned
        self.classification = classification
        self.signature = signature
    }
}

public struct BackgroundRadarReport: Codable, Equatable, Sendable {
    public let scannedAt: Date
    public let items: [BackgroundItem]

    public init(scannedAt: Date = Date(), items: [BackgroundItem]) {
        self.scannedAt = scannedAt
        self.items = items
    }

    public var runningCount: Int { items.filter(\.isRunning).count }
    public var orphanedCount: Int { items.filter(\.isOrphaned).count }
    public var telemetryCount: Int { items.filter { $0.classification == .telemetryOrUpdater }.count }
    public var disabledCount: Int { items.filter(\.isDisabled).count }
    public var unsignedCount: Int { items.filter { $0.signature.status == .unsigned || $0.signature.status == .adhoc }.count }
}

public struct BackgroundRadarScanner: Sendable {
    private let homeDirectory: String
    private let runner: ProcessRunner
    private let customDirectories: [(BackgroundItemScope, String)]?

    public init(
        homeDirectory: String = NSHomeDirectory(),
        customDirectories: [(BackgroundItemScope, String)]? = nil,
        runner: ProcessRunner = ProcessRunner()
    ) {
        self.homeDirectory = homeDirectory
        self.customDirectories = customDirectories
        self.runner = runner
    }

    public func scan() -> BackgroundRadarReport {
        let directories = customDirectories ?? [
            (.userAgent, "\(homeDirectory)/Library/LaunchAgents"),
            (.systemAgent, "/Library/LaunchAgents"),
            (.systemDaemon, "/Library/LaunchDaemons")
        ]

        let runningPIDs = fetchRunningPIDs()
        let disabledUser = fetchDisabledLabels(domain: "gui/\(getuid())")
        let disabledSystem = fetchDisabledLabels(domain: "system")

        let fm = FileManager.default
        var results: [BackgroundItem] = []

        for (scope, dirPath) in directories {
            guard let files = try? fm.contentsOfDirectory(atPath: dirPath) else { continue }
            for file in files where file.hasSuffix(".plist") {
                let fullPath = (dirPath as NSString).appendingPathComponent(file)
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: fullPath)),
                      let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else {
                    continue
                }

                let label = (plist["Label"] as? String) ?? (file as NSString).deletingPathExtension
                let progArgs = (plist["ProgramArguments"] as? [String]) ?? []
                let execPath = (plist["Program"] as? String) ?? progArgs.first
                let runAtLoad = (plist["RunAtLoad"] as? Bool) ?? false
                let keepAlive: Bool = {
                    if let b = plist["KeepAlive"] as? Bool { return b }
                    if plist["KeepAlive"] is [String: Any] { return true }
                    return false
                }()
                let plistDisabled = (plist["Disabled"] as? Bool) ?? false
                let launchctlDisabled = (scope == .systemDaemon ? disabledSystem : disabledUser).contains(label)
                let isDisabled = plistDisabled || launchctlDisabled

                let pid = runningPIDs[label]
                let isRunning = pid != nil

                let isOrphaned: Bool = {
                    guard let execPath, !execPath.isEmpty else { return false }
                    // Ignore shell interpreters with scripts unless the script path itself is missing
                    if ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/osascript", "/usr/bin/open"].contains(execPath) {
                        return false
                    }
                    let expanded = execPath.hasPrefix("~/") ? homeDirectory + String(execPath.dropFirst(1)) : execPath
                    return !fm.fileExists(atPath: expanded)
                }()

                let expandedExec = execPath.map {
                    $0.hasPrefix("~/") ? homeDirectory + String($0.dropFirst(1)) : $0
                }
                let sig = isOrphaned
                    ? CodeSignatureInfo(status: .missing)
                    : CodeSignatureInspector.inspect(path: expandedExec)

                let vendor = inferVendor(label: label, execPath: execPath)
                let classification = classify(label: label, execPath: execPath, isOrphaned: isOrphaned)

                results.append(BackgroundItem(
                    label: label,
                    vendor: vendor,
                    scope: scope,
                    plistPath: fullPath,
                    executablePath: execPath,
                    programArguments: progArgs,
                    runAtLoad: runAtLoad,
                    keepAlive: keepAlive,
                    isRunning: isRunning,
                    pid: pid,
                    isDisabled: isDisabled,
                    isOrphaned: isOrphaned,
                    classification: classification,
                    signature: sig
                ))
            }
        }

        // Sort: Orphaned first, then Telemetry/Updater, then Running, then alphabetical
        results.sort { a, b in
            if a.isOrphaned != b.isOrphaned { return a.isOrphaned }
            let aTel = a.classification == .telemetryOrUpdater
            let bTel = b.classification == .telemetryOrUpdater
            if aTel != bTel { return aTel }
            if a.isRunning != b.isRunning { return a.isRunning }
            return a.label.localizedCaseInsensitiveCompare(b.label) == .orderedAscending
        }

        return BackgroundRadarReport(scannedAt: Date(), items: results)
    }

    private func fetchRunningPIDs() -> [String: Int] {
        let out = runner.run("/bin/launchctl", arguments: ["list"]).stdout
        var map: [String: Int] = [:]
        for line in out.components(separatedBy: .newlines).dropFirst() {
            let parts = line.split(whereSeparator: { $0 == "\t" || $0 == " " })
            guard parts.count >= 3 else { continue }
            if let pid = Int(parts[0]), pid > 0 {
                let label = String(parts[2])
                map[label] = pid
            }
        }
        return map
    }

    private func fetchDisabledLabels(domain: String) -> Set<String> {
        let out = runner.run("/bin/launchctl", arguments: ["print-disabled", domain]).stdout
        var set = Set<String>()
        for line in out.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.contains("=> disabled") || trimmed.contains("=> true") else { continue }
            if let firstQuote = trimmed.firstIndex(of: "\""),
               let secondQuote = trimmed[trimmed.index(after: firstQuote)...].firstIndex(of: "\"") {
                let label = String(trimmed[trimmed.index(after: firstQuote)..<secondQuote])
                set.insert(label)
            }
        }
        return set
    }

    private func inferVendor(label: String, execPath: String?) -> String {
        let low = (label + " " + (execPath ?? "")).lowercased()
        let known: [(String, String)] = [
            ("adobe", "Adobe"),
            ("microsoft", "Microsoft"),
            ("google", "Google"),
            ("apple", "Apple"),
            ("jetbrains", "JetBrains"),
            ("docker", "Docker"),
            ("zoom", "Zoom"),
            ("parallels", "Parallels"),
            ("homebrew", "Homebrew"),
            ("oracle", "Oracle"),
            ("vmware", "VMware"),
            ("logitech", "Logitech"),
            ("logi.", "Logitech"),
            ("dropbox", "Dropbox"),
            ("spotify", "Spotify"),
            ("valvesoftware", "Valve"),
            ("steam", "Valve"),
            ("cloudflare", "Cloudflare"),
            ("tailscale", "Tailscale"),
            ("ollama", "Ollama"),
            ("1password", "1Password"),
            ("agilebits", "1Password"),
            ("raycast", "Raycast"),
            ("sentry", "Sentry"),
            ("bjango", "Bjango"),
            ("objective-see", "Objective-See"),
            ("obdev", "Objective Dev"),
            ("rogueamoeba", "Rogue Amoeba"),
            ("tencent", "Tencent"),
            ("alibaba", "Alibaba"),
            ("aliyun", "Alibaba"),
            ("bytedance", "ByteDance"),
            ("lark", "ByteDance"),
            ("feishu", "ByteDance")
        ]
        for (needle, name) in known where low.contains(needle) {
            return name
        }
        let segments = label.split(separator: ".")
        if segments.count >= 2 {
            let candidate = String(segments[1])
            if !candidate.isEmpty {
                return candidate.prefix(1).uppercased() + candidate.dropFirst()
            }
        }
        return "Third-Party"
    }

    private func classify(label: String, execPath: String?, isOrphaned: Bool) -> BackgroundItemClassification {
        if isOrphaned { return .orphan }
        let low = (label + " " + (execPath ?? "")).lowercased()
        let keywords = [
            "update", "updater", "keystone", "telemetry", "metrics", "analytics",
            "crash", "report", "diagnostic", "gc.invoker", "gc.scheduler",
            "ccxprocess", "autoupdate", "feedback", "helper.wake", "stats"
        ]
        if keywords.contains(where: { low.contains($0) }) {
            return .telemetryOrUpdater
        }
        return .standard
    }
}
