// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import AppKit
import Foundation

public enum TCCPermissionCategory: String, Codable, CaseIterable, Sendable, Identifiable {
    case fullDiskAccess = "kTCCServiceSystemPolicyAllFiles"
    case screenRecording = "kTCCServiceScreenCapture"
    case accessibility = "kTCCServiceAccessibility"
    case inputMonitoring = "kTCCServiceListenEvent"
    case camera = "kTCCServiceCamera"
    case microphone = "kTCCServiceMicrophone"
    case contacts = "kTCCServiceAddressBook"
    case automation = "kTCCServiceAppleEvents"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .fullDiskAccess: return "Full Disk Access"
        case .screenRecording: return "Screen Recording"
        case .accessibility: return "Accessibility"
        case .inputMonitoring: return "Input Monitoring"
        case .camera: return "Camera"
        case .microphone: return "Microphone"
        case .contacts: return "Contacts"
        case .automation: return "Automation"
        }
    }

    public var symbolName: String {
        switch self {
        case .fullDiskAccess: return "externaldrive.badge.checkmark"
        case .screenRecording: return "rectangle.dashed.badge.record"
        case .accessibility: return "figure.stand"
        case .inputMonitoring: return "keyboard"
        case .camera: return "camera"
        case .microphone: return "mic"
        case .contacts: return "person.crop.rectangle.stack"
        case .automation: return "gearshape.arrow.triangle.2.circlepath"
        }
    }

    public var settingsDeepLink: String {
        switch self {
        case .fullDiskAccess: return "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
        case .screenRecording: return "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
        case .accessibility: return "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
        case .inputMonitoring: return "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
        case .camera: return "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
        case .microphone: return "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"
        case .contacts: return "x-apple.systempreferences:com.apple.preference.security?Privacy_Contacts"
        case .automation: return "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation"
        }
    }

    public var tccutilServiceName: String {
        switch self {
        case .fullDiskAccess: return "SystemPolicyAllFiles"
        case .screenRecording: return "ScreenCapture"
        case .accessibility: return "Accessibility"
        case .inputMonitoring: return "ListenEvent"
        case .camera: return "Camera"
        case .microphone: return "Microphone"
        case .contacts: return "AddressBook"
        case .automation: return "AppleEvents"
        }
    }
}

public struct PermissionGrant: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(scope):\(service.rawValue):\(client)" }
    public let service: TCCPermissionCategory
    public let client: String
    public let displayName: String
    public let scope: String // "User" or "System"
    public let allowed: Bool
    public let isInstalled: Bool
    public let appPath: String?
    public let lastModified: Date?

    public init(
        service: TCCPermissionCategory,
        client: String,
        displayName: String,
        scope: String,
        allowed: Bool,
        isInstalled: Bool,
        appPath: String?,
        lastModified: Date?
    ) {
        self.service = service
        self.client = client
        self.displayName = displayName
        self.scope = scope
        self.allowed = allowed
        self.isInstalled = isInstalled
        self.appPath = appPath
        self.lastModified = lastModified
    }

    public var resetCommand: String {
        "tccutil reset \(service.tccutilServiceName) \(client)"
    }
}

public struct PermissionsAuditReport: Codable, Equatable, Sendable {
    public let scannedAt: Date
    public let userDatabaseAccessible: Bool
    public let systemDatabaseAccessible: Bool
    public let grants: [PermissionGrant]

    public init(
        scannedAt: Date = Date(),
        userDatabaseAccessible: Bool,
        systemDatabaseAccessible: Bool,
        grants: [PermissionGrant]
    ) {
        self.scannedAt = scannedAt
        self.userDatabaseAccessible = userDatabaseAccessible
        self.systemDatabaseAccessible = systemDatabaseAccessible
        self.grants = grants
    }

    public var allowedCount: Int { grants.filter(\.allowed).count }
    public var orphanedCount: Int { grants.filter { $0.allowed && !$0.isInstalled }.count }
}

public struct PermissionsAuditor: Sendable {
    private let homeDirectory: String
    private let runner: ProcessRunner

    public init(homeDirectory: String = NSHomeDirectory(), runner: ProcessRunner = ProcessRunner()) {
        self.homeDirectory = homeDirectory
        self.runner = runner
    }

    public func scan(
        customUserDB: String? = nil,
        customSystemDB: String? = nil
    ) -> PermissionsAuditReport {
        let userDB = customUserDB ?? "\(homeDirectory)/Library/Application Support/com.apple.TCC/TCC.db"
        let systemDB = customSystemDB ?? "/Library/Application Support/com.apple.TCC/TCC.db"

        let (userOK, userGrants) = readDatabase(at: userDB, scope: "User")
        let (sysOK, sysGrants) = readDatabase(at: systemDB, scope: "System")

        var combined = userGrants + sysGrants
        combined.sort { a, b in
            if a.allowed != b.allowed { return a.allowed }
            if a.isInstalled != b.isInstalled { return !a.isInstalled }
            if a.service.displayName != b.service.displayName {
                return a.service.displayName < b.service.displayName
            }
            return a.displayName.localizedCaseInsensitiveCompare(b.displayName) == .orderedAscending
        }

        return PermissionsAuditReport(
            scannedAt: Date(),
            userDatabaseAccessible: userOK,
            systemDatabaseAccessible: sysOK,
            grants: combined
        )
    }

    private func readDatabase(at path: String, scope: String) -> (Bool, [PermissionGrant]) {
        guard FileManager.default.isReadableFile(atPath: path) else {
            return (false, [])
        }
        let serviceList = TCCPermissionCategory.allCases.map { "'\($0.rawValue)'" }.joined(separator: ",")
        let sql = """
        SELECT service, client, auth_value, COALESCE(last_modified, 0)
        FROM access
        WHERE service IN (\(serviceList))
        ORDER BY service, client;
        """
        let out = runner.run("/usr/bin/sqlite3", arguments: ["-readonly", "-separator", "\t", path, sql])
        guard out.status == 0 else {
            return (false, [])
        }

        var grants: [PermissionGrant] = []
        var seen = Set<String>()
        for line in out.stdout.components(separatedBy: .newlines) where !line.isEmpty {
            let cols = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard cols.count >= 4,
                  let category = TCCPermissionCategory(rawValue: cols[0]) else { continue }
            let client = cols[1]
            let key = "\(scope):\(category.rawValue):\(client)"
            guard seen.insert(key).inserted else { continue }

            let authVal = Int(cols[2]) ?? 0
            let allowed = authVal >= 2 // 2 = Allowed, 3 = Limited
            let modified = Double(cols[3]).flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0) : nil }

            let (name, appPath, installed) = resolveClient(client)
            grants.append(PermissionGrant(
                service: category,
                client: client,
                displayName: name,
                scope: scope,
                allowed: allowed,
                isInstalled: installed,
                appPath: appPath,
                lastModified: modified
            ))
        }
        return (true, grants)
    }

    private func resolveClient(_ client: String) -> (String, String?, Bool) {
        let fm = FileManager.default
        if client.hasPrefix("/") {
            let exists = fm.fileExists(atPath: client)
            let name = (client as NSString).lastPathComponent
            return (name, exists ? client : nil, exists)
        }
        if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: client) {
            let name = appURL.deletingPathExtension().lastPathComponent
            return (name, appURL.path, true)
        }
        if client.hasPrefix("com.apple.") {
            let clean = client.replacingOccurrences(of: "com.apple.", with: "")
            return (clean, nil, true)
        }
        let segments = client.split(separator: ".")
        let guess = segments.last.map(String.init) ?? client
        return (guess, nil, false)
    }
}
