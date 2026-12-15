// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public enum RuleCategory: String, Codable, CaseIterable, Sendable, Identifiable {
    case macos
    case browsers
    case apps
    case devtools
    case background

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .macos: return "macOS & Security"
        case .browsers: return "Browsers"
        case .apps: return "Apps & Suites"
        case .devtools: return "AI & Dev Tools"
        case .background: return "Background Items"
        }
    }

    public var symbolName: String {
        switch self {
        case .macos: return "apple.logo"
        case .browsers: return "globe"
        case .apps: return "square.grid.2x2"
        case .devtools: return "terminal"
        case .background: return "gearshape.2"
        }
    }
}

public enum RiskLevel: String, Codable, CaseIterable, Sendable, Comparable {
    case safe
    case moderate
    case strict

    public var displayName: String {
        switch self {
        case .safe: return "Safe"
        case .moderate: return "Moderate"
        case .strict: return "Strict"
        }
    }

    public var rank: Int {
        switch self {
        case .safe: return 0
        case .moderate: return 1
        case .strict: return 2
        }
    }

    public static func < (lhs: RiskLevel, rhs: RiskLevel) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum RuleValue: Codable, Equatable, Hashable, Sendable, CustomStringConvertible {
    case bool(Bool)
    case int(Int)
    case string(String)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let boolVal = try? container.decode(Bool.self) {
            self = .bool(boolVal)
        } else if let intVal = try? container.decode(Int.self) {
            self = .int(intVal)
        } else if let strVal = try? container.decode(String.self) {
            self = .string(strVal)
        } else {
            throw DecodingError.typeMismatch(
                RuleValue.self,
                DecodingError.Context(codingPath: decoder.codingPath, debugDescription: "Expected bool, int, or string")
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .bool(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .string(let v): try container.encode(v)
        }
    }

    public var description: String {
        switch self {
        case .bool(let v): return v ? "true" : "false"
        case .int(let v): return "\(v)"
        case .string(let v): return v
        }
    }
}

public enum DefaultsValueType: String, Codable, Sendable {
    case bool
    case int
    case string
}

public struct AppDetection: Codable, Equatable, Sendable {
    public let appPaths: [String]?
    public let bundleIds: [String]?
    public let binaries: [String]?
    public let configPaths: [String]?

    public init(
        appPaths: [String]? = nil,
        bundleIds: [String]? = nil,
        binaries: [String]? = nil,
        configPaths: [String]? = nil
    ) {
        self.appPaths = appPaths
        self.bundleIds = bundleIds
        self.binaries = binaries
        self.configPaths = configPaths
    }
}

public enum RuleSpec: Codable, Equatable, Sendable {
    case defaults(DefaultsSpec)
    case jsonConfig(JSONConfigSpec)
    case shellEnv(ShellEnvSpec)
    case launchAgent(LaunchAgentSpec)

    public struct DefaultsSpec: Codable, Equatable, Sendable {
        public let domain: String
        public let key: String
        public let valueType: DefaultsValueType
        public let hardenedValue: RuleValue
        public let defaultWhenUnset: RuleValue?
        public let currentHost: Bool?
        public let plistPath: String?
        public let mdmDomain: String?

        public init(
            domain: String,
            key: String,
            valueType: DefaultsValueType,
            hardenedValue: RuleValue,
            defaultWhenUnset: RuleValue? = nil,
            currentHost: Bool? = nil,
            plistPath: String? = nil,
            mdmDomain: String? = nil
        ) {
            self.domain = domain
            self.key = key
            self.valueType = valueType
            self.hardenedValue = hardenedValue
            self.defaultWhenUnset = defaultWhenUnset
            self.currentHost = currentHost
            self.plistPath = plistPath
            self.mdmDomain = mdmDomain
        }
    }

    public struct JSONConfigSpec: Codable, Equatable, Sendable {
        public let filePaths: [String]
        public let keyPath: [String]
        public let hardenedValue: RuleValue
        public let defaultWhenUnset: RuleValue?
        public let flatKey: Bool

        public init(
            filePaths: [String],
            keyPath: [String],
            hardenedValue: RuleValue,
            defaultWhenUnset: RuleValue? = nil,
            flatKey: Bool = false
        ) {
            self.filePaths = filePaths
            self.keyPath = keyPath
            self.hardenedValue = hardenedValue
            self.defaultWhenUnset = defaultWhenUnset
            self.flatKey = flatKey
        }
    }

    public struct ShellEnvSpec: Codable, Equatable, Sendable {
        public let variable: String
        public let hardenedValue: String
        public let acceptedHardenedValues: [String]?
        public let defaultWhenUnset: String?

        public init(
            variable: String,
            hardenedValue: String,
            acceptedHardenedValues: [String]? = nil,
            defaultWhenUnset: String? = nil
        ) {
            self.variable = variable
            self.hardenedValue = hardenedValue
            self.acceptedHardenedValues = acceptedHardenedValues
            self.defaultWhenUnset = defaultWhenUnset
        }
    }

    public struct LaunchAgentSpec: Codable, Equatable, Sendable {
        public let labels: [String]
        public let plistPaths: [String]
        public let scope: String

        public init(labels: [String], plistPaths: [String], scope: String = "user") {
            self.labels = labels
            self.plistPaths = plistPaths
            self.scope = scope
        }
    }

    private enum CodingKeys: String, CodingKey {
        case type
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "defaults":
            self = .defaults(try DefaultsSpec(from: decoder))
        case "jsonConfig":
            self = .jsonConfig(try JSONConfigSpec(from: decoder))
        case "shellEnv":
            self = .shellEnv(try ShellEnvSpec(from: decoder))
        case "launchAgent":
            self = .launchAgent(try LaunchAgentSpec(from: decoder))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: container,
                debugDescription: "Unknown rule spec type: \(type)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var typeContainer = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .defaults(let spec):
            try typeContainer.encode("defaults", forKey: .type)
            try spec.encode(to: encoder)
        case .jsonConfig(let spec):
            try typeContainer.encode("jsonConfig", forKey: .type)
            try spec.encode(to: encoder)
        case .shellEnv(let spec):
            try typeContainer.encode("shellEnv", forKey: .type)
            try spec.encode(to: encoder)
        case .launchAgent(let spec):
            try typeContainer.encode("launchAgent", forKey: .type)
            try spec.encode(to: encoder)
        }
    }

    public var mechanismLabel: String {
        switch self {
        case .defaults(let spec):
            return spec.mdmDomain != nil ? "System / MDM" : "System Pref"
        case .jsonConfig:
            return "App Config"
        case .shellEnv:
            return "Shell Env"
        case .launchAgent:
            return "LaunchAgent"
        }
    }
}

public struct PrivacyRule: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let category: RuleCategory
    public let risk: RiskLevel
    public let summary: String
    public let tradeoff: String
    public let requiresAdmin: Bool
    public let supportsMDM: Bool
    public let detectApp: AppDetection?
    public let spec: RuleSpec

    public init(
        id: String,
        title: String,
        category: RuleCategory,
        risk: RiskLevel,
        summary: String,
        tradeoff: String,
        requiresAdmin: Bool = false,
        supportsMDM: Bool = false,
        detectApp: AppDetection? = nil,
        spec: RuleSpec
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.risk = risk
        self.summary = summary
        self.tradeoff = tradeoff
        self.requiresAdmin = requiresAdmin
        self.supportsMDM = supportsMDM
        self.detectApp = detectApp
        self.spec = spec
    }
}

public enum RuleState: String, Codable, Sendable {
    case hardened
    case exposed
    case notInstalled
    case unreadable
}

public struct RuleEvaluation: Codable, Identifiable, Equatable, Sendable {
    public var id: String { rule.id }
    public let rule: PrivacyRule
    public let state: RuleState
    public let currentValue: String?
    public let targetValue: String
    public let isImplicitDefault: Bool
    public let enforcedByMDM: Bool
    public let detail: String
    public let manualApplyCommand: String
    public let manualRevertCommand: String

    public init(
        rule: PrivacyRule,
        state: RuleState,
        currentValue: String?,
        targetValue: String,
        isImplicitDefault: Bool = false,
        enforcedByMDM: Bool = false,
        detail: String,
        manualApplyCommand: String,
        manualRevertCommand: String
    ) {
        self.rule = rule
        self.state = state
        self.currentValue = currentValue
        self.targetValue = targetValue
        self.isImplicitDefault = isImplicitDefault
        self.enforcedByMDM = enforcedByMDM
        self.detail = detail
        self.manualApplyCommand = manualApplyCommand
        self.manualRevertCommand = manualRevertCommand
    }

    public var isApplicable: Bool {
        state != .notInstalled
    }
}

public struct SystemEnvironment: Codable, Equatable, Sendable {
    public let osVersion: String
    public let osBuild: String
    public let sipEnabled: Bool?
    public let homeDirectory: String
    public let shellPath: String
    public let scannedAt: Date

    public init(
        osVersion: String,
        osBuild: String,
        sipEnabled: Bool?,
        homeDirectory: String,
        shellPath: String,
        scannedAt: Date = Date()
    ) {
        self.osVersion = osVersion
        self.osBuild = osBuild
        self.sipEnabled = sipEnabled
        self.homeDirectory = homeDirectory
        self.shellPath = shellPath
        self.scannedAt = scannedAt
    }
}

public struct ScanReport: Codable, Equatable, Sendable {
    public let environment: SystemEnvironment
    public let evaluations: [RuleEvaluation]

    public init(environment: SystemEnvironment, evaluations: [RuleEvaluation]) {
        self.environment = environment
        self.evaluations = evaluations
    }

    public var applicableEvaluations: [RuleEvaluation] {
        evaluations.filter(\.isApplicable)
    }

    public var hardenedCount: Int {
        applicableEvaluations.filter { $0.state == .hardened }.count
    }

    public var exposedCount: Int {
        applicableEvaluations.filter { $0.state == .exposed }.count
    }

    public var unreadableCount: Int {
        applicableEvaluations.filter { $0.state == .unreadable }.count
    }

    public var notInstalledCount: Int {
        evaluations.filter { $0.state == .notInstalled }.count
    }

    public var hardeningScore: Double {
        let total = applicableEvaluations.count
        guard total > 0 else { return 1.0 }
        return Double(hardenedCount) / Double(total)
    }
}
