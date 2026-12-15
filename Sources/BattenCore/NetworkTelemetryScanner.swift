// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Darwin
import Foundation

public struct ActiveConnection: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(pid):\(remoteAddress):\(remotePort)" }
    public let processName: String
    public let pid: Int
    public let remoteAddress: String
    public let remoteHost: String?
    public let remotePort: String
    public let telemetryProvider: String?

    public init(
        processName: String,
        pid: Int,
        remoteAddress: String,
        remoteHost: String?,
        remotePort: String,
        telemetryProvider: String?
    ) {
        self.processName = processName
        self.pid = pid
        self.remoteAddress = remoteAddress
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.telemetryProvider = telemetryProvider
    }

    public var isTelemetry: Bool { telemetryProvider != nil }
    public var displayRemote: String {
        if let remoteHost, !remoteHost.isEmpty {
            return "\(remoteHost):\(remotePort)"
        }
        return "\(remoteAddress):\(remotePort)"
    }
}

public struct NetworkTelemetryReport: Codable, Equatable, Sendable {
    public let scannedAt: Date
    public let connections: [ActiveConnection]

    public init(scannedAt: Date = Date(), connections: [ActiveConnection]) {
        self.scannedAt = scannedAt
        self.connections = connections
    }

    public var telemetryConnections: [ActiveConnection] {
        connections.filter(\.isTelemetry)
    }

    public var uniqueProcessCount: Int {
        Set(connections.map(\.processName)).count
    }
}

public struct NetworkTelemetryScanner: Sendable {
    private let runner: ProcessRunner

    private static let telemetrySignatures: [(needle: String, provider: String)] = [
        ("vortex.data.microsoft", "Microsoft Telemetry"),
        ("events.data.microsoft", "Microsoft Telemetry"),
        ("telemetry.", "Telemetry Endpoint"),
        ("metrics.icloud", "Apple Metrics"),
        ("metrics.mzstatic", "Apple Metrics"),
        ("xp.apple.com", "Apple Analytics"),
        ("statsig", "Statsig Analytics"),
        ("sentry.io", "Sentry Error Tracking"),
        ("ingest.sentry", "Sentry Error Tracking"),
        ("posthog", "PostHog Analytics"),
        ("segment.io", "Segment Analytics"),
        ("segment.com", "Segment Analytics"),
        ("mixpanel", "Mixpanel Analytics"),
        ("amplitude.com", "Amplitude Analytics"),
        ("google-analytics", "Google Analytics"),
        ("app-measurement", "Google Firebase Analytics"),
        ("crashlytics", "Firebase Crashlytics"),
        ("doubleclick.net", "Google Ad Tracking"),
        ("datadoghq", "Datadog Telemetry"),
        ("bugsnag", "Bugsnag Crash Tracking"),
        ("omtrdc.net", "Adobe Analytics"),
        ("adobedtm", "Adobe Telemetry"),
        ("cc-api-data.adobe", "Adobe Telemetry"),
        ("analytics.", "Analytics Endpoint"),
        ("log-ingestion", "Telemetry Ingestion"),
        ("browser-intake", "Telemetry Intake")
    ]

    public init(runner: ProcessRunner = ProcessRunner()) {
        self.runner = runner
    }

    public func scan() async -> NetworkTelemetryReport {
        let out = runner.run("/usr/sbin/lsof", arguments: ["-iTCP", "-sTCP:ESTABLISHED", "-n", "-P", "-F", "pcn"])
        guard out.status == 0 else {
            return NetworkTelemetryReport(scannedAt: Date(), connections: [])
        }

        struct RawConn: Hashable {
            let pid: Int
            let processName: String
            let remoteIP: String
            let remotePort: String
        }

        var currentPID = 0
        var currentCmd = ""
        var rawSet = Set<RawConn>()

        for line in out.stdout.components(separatedBy: .newlines) where !line.isEmpty {
            let prefix = line.first!
            let rest = String(line.dropFirst())
            switch prefix {
            case "p":
                currentPID = Int(rest) ?? 0
            case "c":
                currentCmd = rest
            case "n":
                // Format: local->remote, e.g., 192.168.1.10:54321->140.82.114.4:443
                guard let arrow = rest.range(of: "->") else { continue }
                let remotePart = String(rest[arrow.upperBound...])
                guard let (ip, port) = splitHostPort(remotePart) else { continue }
                if ip == "127.0.0.1" || ip == "::1" || ip.hasPrefix("169.254.") { continue }
                if currentPID > 0 && !currentCmd.isEmpty {
                    rawSet.insert(RawConn(pid: currentPID, processName: currentCmd, remoteIP: ip, remotePort: port))
                }
            default:
                break
            }
        }

        let uniqueIPs = Array(Set(rawSet.map(\.remoteIP))).prefix(60)
        var resolvedHosts: [String: String] = [:]

        await withTaskGroup(of: (String, String?).self) { group in
            for ip in uniqueIPs {
                group.addTask {
                    (ip, Self.reverseDNS(ip: ip))
                }
            }
            for await (ip, host) in group {
                if let host { resolvedHosts[ip] = host }
            }
        }

        var connections = rawSet.map { raw -> ActiveConnection in
            let host = resolvedHosts[raw.remoteIP]
            let provider = Self.matchTelemetryProvider(host: host, processName: raw.processName)
            return ActiveConnection(
                processName: raw.processName,
                pid: raw.pid,
                remoteAddress: raw.remoteIP,
                remoteHost: host,
                remotePort: raw.remotePort,
                telemetryProvider: provider
            )
        }

        connections.sort { a, b in
            if a.isTelemetry != b.isTelemetry { return a.isTelemetry }
            if a.processName != b.processName {
                return a.processName.localizedCaseInsensitiveCompare(b.processName) == .orderedAscending
            }
            return a.displayRemote < b.displayRemote
        }

        return NetworkTelemetryReport(scannedAt: Date(), connections: connections)
    }

    public static func matchTelemetryProvider(host: String?, processName: String = "") -> String? {
        guard let host, !host.isEmpty else { return nil }
        let low = host.lowercased()
        for sig in telemetrySignatures where low.contains(sig.needle) {
            return sig.provider
        }
        return nil
    }

    private func splitHostPort(_ endpoint: String) -> (String, String)? {
        if endpoint.hasPrefix("[") {
            guard let close = endpoint.firstIndex(of: "]") else { return nil }
            let ip = String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
            let after = endpoint[endpoint.index(after: close)...]
            guard after.hasPrefix(":") else { return nil }
            return (ip, String(after.dropFirst()))
        }
        guard let colon = endpoint.lastIndex(of: ":") else { return nil }
        return (String(endpoint[..<colon]), String(endpoint[endpoint.index(after: colon)...]))
    }

    private static func reverseDNS(ip: String) -> String? {
        var addr4 = sockaddr_in()
        if inet_pton(AF_INET, ip, &addr4.sin_addr) == 1 {
            addr4.sin_family = sa_family_t(AF_INET)
            addr4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = withUnsafePointer(to: &addr4) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
                }
            }
            if result == 0 {
                let bytes = hostBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
        }
        return nil
    }
}
