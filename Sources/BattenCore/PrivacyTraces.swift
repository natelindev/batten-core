// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public struct QuarantineEventRecord: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let agentName: String
    public let originURL: String?
    public let dataURL: String?
    public let timestamp: Date

    public init(id: String, agentName: String, originURL: String?, dataURL: String?, timestamp: Date) {
        self.id = id
        self.agentName = agentName
        self.originURL = originURL
        self.dataURL = dataURL
        self.timestamp = timestamp
    }

    public var displayURL: String {
        if let originURL, !originURL.isEmpty { return originURL }
        if let dataURL, !dataURL.isEmpty { return dataURL }
        return "Local / Unknown origin"
    }
}

public struct QuarantineAudit: Codable, Equatable, Sendable {
    public let databasePath: String
    public let accessible: Bool
    public let totalCount: Int
    public let oldestDate: Date?
    public let newestDate: Date?
    public let topAgents: [AgentCount]
    public let recentEvents: [QuarantineEventRecord]

    public struct AgentCount: Codable, Identifiable, Equatable, Sendable {
        public var id: String { name }
        public let name: String
        public let count: Int

        public init(name: String, count: Int) {
            self.name = name
            self.count = count
        }
    }

    public init(
        databasePath: String,
        accessible: Bool,
        totalCount: Int,
        oldestDate: Date?,
        newestDate: Date?,
        topAgents: [AgentCount],
        recentEvents: [QuarantineEventRecord]
    ) {
        self.databasePath = databasePath
        self.accessible = accessible
        self.totalCount = totalCount
        self.oldestDate = oldestDate
        self.newestDate = newestDate
        self.topAgents = topAgents
        self.recentEvents = recentEvents
    }
}

public struct TraceBucket: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let paths: [String]
    public let fileCount: Int
    public let totalBytes: Int64

    public init(
        id: String,
        title: String,
        subtitle: String,
        paths: [String],
        fileCount: Int,
        totalBytes: Int64
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.paths = paths
        self.fileCount = fileCount
        self.totalBytes = totalBytes
    }
}

public struct PrivacyTracesReport: Codable, Equatable, Sendable {
    public let scannedAt: Date
    public let quarantine: QuarantineAudit
    public let buckets: [TraceBucket]

    public init(scannedAt: Date = Date(), quarantine: QuarantineAudit, buckets: [TraceBucket]) {
        self.scannedAt = scannedAt
        self.quarantine = quarantine
        self.buckets = buckets
    }

    public var totalBucketBytes: Int64 {
        buckets.reduce(0) { $0 + $1.totalBytes }
    }

    public var totalBucketFiles: Int {
        buckets.reduce(0) { $0 + $1.fileCount }
    }
}

public struct PrivacyTracesScanner: Sendable {
    private let homeDirectory: String
    private let runner: ProcessRunner

    public init(homeDirectory: String = NSHomeDirectory(), runner: ProcessRunner = ProcessRunner()) {
        self.homeDirectory = homeDirectory
        self.runner = runner
    }

    public func scan() -> PrivacyTracesReport {
        let quarantine = scanQuarantineDatabase()
        let buckets = scanTraceBuckets()
        return PrivacyTracesReport(scannedAt: Date(), quarantine: quarantine, buckets: buckets)
    }

    public func scanQuarantineDatabase(customPath: String? = nil) -> QuarantineAudit {
        let dbPath = customPath ?? "\(homeDirectory)/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
        guard FileManager.default.isReadableFile(atPath: dbPath) else {
            return QuarantineAudit(
                databasePath: dbPath,
                accessible: false,
                totalCount: 0,
                oldestDate: nil,
                newestDate: nil,
                topAgents: [],
                recentEvents: []
            )
        }

        // Read-only SQLite queries via system /usr/bin/sqlite3 (zero third-party dependencies)
        let summarySQL = "SELECT COUNT(*), MIN(LSQuarantineTimeStamp), MAX(LSQuarantineTimeStamp) FROM LSQuarantineEvent;"
        let summaryOut = runner.run("/usr/bin/sqlite3", arguments: ["-readonly", "-separator", "|", dbPath, summarySQL])
        guard summaryOut.status == 0 else {
            return QuarantineAudit(
                databasePath: dbPath,
                accessible: false,
                totalCount: 0,
                oldestDate: nil,
                newestDate: nil,
                topAgents: [],
                recentEvents: []
            )
        }

        let summaryParts = summaryOut.stdout.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        let totalCount = Int(summaryParts.first ?? "0") ?? 0
        let oldest = summaryParts.count > 1 ? Double(summaryParts[1]).map { Date(timeIntervalSinceReferenceDate: $0) } : nil
        let newest = summaryParts.count > 2 ? Double(summaryParts[2]).map { Date(timeIntervalSinceReferenceDate: $0) } : nil

        let agentsSQL = """
        SELECT COALESCE(NULLIF(LSQuarantineAgentName, ''), 'Unknown'), COUNT(*) AS c
        FROM LSQuarantineEvent
        GROUP BY COALESCE(NULLIF(LSQuarantineAgentName, ''), 'Unknown')
        ORDER BY c DESC
        LIMIT 8;
        """
        let agentsOut = runner.run("/usr/bin/sqlite3", arguments: ["-readonly", "-separator", "|", dbPath, agentsSQL]).stdout
        var topAgents: [QuarantineAudit.AgentCount] = []
        for line in agentsOut.components(separatedBy: .newlines) where !line.isEmpty {
            let cols = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            if cols.count >= 2, let c = Int(cols[1]) {
                topAgents.append(.init(name: cols[0], count: c))
            }
        }

        let recentSQL = """
        SELECT LSQuarantineEventIdentifier,
               COALESCE(NULLIF(LSQuarantineAgentName, ''), 'Unknown'),
               COALESCE(LSQuarantineOriginURLString, ''),
               COALESCE(LSQuarantineDataURLString, ''),
               COALESCE(LSQuarantineTimeStamp, 0)
        FROM LSQuarantineEvent
        WHERE COALESCE(LSQuarantineOriginURLString, LSQuarantineDataURLString, '') != ''
        ORDER BY LSQuarantineTimeStamp DESC
        LIMIT 60;
        """
        let recentOut = runner.run("/usr/bin/sqlite3", arguments: ["-readonly", "-separator", "\t", dbPath, recentSQL]).stdout
        var events: [QuarantineEventRecord] = []
        for line in recentOut.components(separatedBy: .newlines) where !line.isEmpty {
            let cols = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard cols.count >= 5 else { continue }
            let ts = Double(cols[4]).map { Date(timeIntervalSinceReferenceDate: $0) } ?? Date.distantPast
            events.append(QuarantineEventRecord(
                id: cols[0].isEmpty ? UUID().uuidString : cols[0],
                agentName: cols[1],
                originURL: cols[2].isEmpty ? nil : cols[2],
                dataURL: cols[3].isEmpty ? nil : cols[3],
                timestamp: ts
            ))
        }

        return QuarantineAudit(
            databasePath: dbPath,
            accessible: true,
            totalCount: totalCount,
            oldestDate: oldest,
            newestDate: newest,
            topAgents: topAgents,
            recentEvents: events
        )
    }

    private func scanTraceBuckets() -> [TraceBucket] {
        let specs: [(String, String, String, [String])] = [
            (
                "traces.diagnostic-reports",
                "macOS Diagnostic & Crash Reports",
                "Local crash dumps and spindumps collected for Apple submission.",
                ["\(homeDirectory)/Library/Logs/DiagnosticReports"]
            ),
            (
                "traces.chrome-crashpad",
                "Google Chrome Crashpad & Telemetry Queue",
                "Pending and completed Chrome crash dumps and metrics cache.",
                [
                    "\(homeDirectory)/Library/Application Support/Google/Chrome/Crashpad/completed",
                    "\(homeDirectory)/Library/Application Support/Google/Chrome/Crashpad/pending"
                ]
            ),
            (
                "traces.vscode-crashpad",
                "VS Code & Cursor Crash / Telemetry Logs",
                "Accumulated editor crash dumps and telemetry upload queues.",
                [
                    "\(homeDirectory)/Library/Application Support/Code/Crashpad/completed",
                    "\(homeDirectory)/Library/Application Support/Cursor/Crashpad/completed",
                    "\(homeDirectory)/Library/Application Support/Code/logs",
                    "\(homeDirectory)/Library/Application Support/Cursor/logs"
                ]
            ),
            (
                "traces.electron-crashpad",
                "Slack, Discord & Zoom Crash Reports",
                "Desktop chat and meeting app crash dumps and diagnostic logs.",
                [
                    "\(homeDirectory)/Library/Application Support/Slack/Crashpad/completed",
                    "\(homeDirectory)/Library/Application Support/discord/Crashpad/completed",
                    "\(homeDirectory)/Library/Logs/zoom.us"
                ]
            ),
            (
                "traces.microsoft-telemetry",
                "Microsoft Office & AutoUpdate Logs",
                "Accumulated Office diagnostic and AutoUpdate telemetry logs.",
                [
                    "\(homeDirectory)/Library/Logs/Microsoft",
                    "\(homeDirectory)/Library/Group Containers/UBF8T346G9.Office/TemporaryItems"
                ]
            )
        ]

        return specs.map { id, title, subtitle, paths in
            let (count, bytes) = measurePaths(paths)
            return TraceBucket(
                id: id,
                title: title,
                subtitle: subtitle,
                paths: paths,
                fileCount: count,
                totalBytes: bytes
            )
        }
    }

    private func measurePaths(_ paths: [String]) -> (Int, Int64) {
        let fm = FileManager.default
        var fileCount = 0
        var totalBytes: Int64 = 0

        for path in paths {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: path, isDirectory: &isDir) else { continue }
            if !isDir.boolValue {
                if let attrs = try? fm.attributesOfItem(atPath: path),
                   let size = attrs[.size] as? NSNumber {
                    fileCount += 1
                    totalBytes += size.int64Value
                }
                continue
            }

            if let enumerator = fm.enumerator(
                at: URL(fileURLWithPath: path),
                includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
                options: [.skipsPackageDescendants]
            ) {
                for case let fileURL as URL in enumerator {
                    guard let values = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                          values.isRegularFile == true else { continue }
                    fileCount += 1
                    totalBytes += Int64(values.fileSize ?? 0)
                }
            }
        }

        return (fileCount, totalBytes)
    }
}
