// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public enum RuleCatalogError: Error, LocalizedError {
    case missingBundledRules
    case duplicateRuleID(String)
    case emptyField(ruleID: String, field: String)

    public var errorDescription: String? {
        switch self {
        case .missingBundledRules:
            return "Bundled Rules directory not found in BattenCore resources."
        case .duplicateRuleID(let id):
            return "Duplicate rule id detected: \(id)"
        case .emptyField(let ruleID, let field):
            return "Rule \(ruleID) has empty required field: \(field)"
        }
    }
}

public struct RuleCatalog: Sendable {
    public let rules: [PrivacyRule]

    public init(rules: [PrivacyRule]) {
        self.rules = rules
    }

    public static func loadBundled() throws -> RuleCatalog {
        guard let rulesURL = Bundle.module.url(forResource: "Rules", withExtension: nil) else {
            throw RuleCatalogError.missingBundledRules
        }
        return try load(fromDirectory: rulesURL)
    }

    public static func load(fromDirectory url: URL) throws -> RuleCatalog {
        let fm = FileManager.default
        let files = try fm.contentsOfDirectory(
            at: url,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        .filter { $0.pathExtension == "json" }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }

        let decoder = JSONDecoder()
        var allRules: [PrivacyRule] = []
        for file in files {
            let data = try Data(contentsOf: file)
            let decoded = try decoder.decode([PrivacyRule].self, from: data)
            allRules.append(contentsOf: decoded)
        }
        let catalog = RuleCatalog(rules: allRules)
        try catalog.validate()
        return catalog
    }

    public func validate() throws {
        var seen = Set<String>()
        for rule in rules {
            if rule.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw RuleCatalogError.emptyField(ruleID: "<empty>", field: "id")
            }
            if !seen.insert(rule.id).inserted {
                throw RuleCatalogError.duplicateRuleID(rule.id)
            }
            if rule.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw RuleCatalogError.emptyField(ruleID: rule.id, field: "title")
            }
            if rule.summary.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw RuleCatalogError.emptyField(ruleID: rule.id, field: "summary")
            }
        }
    }

    public func rule(id: String) -> PrivacyRule? {
        rules.first { $0.id == id }
    }
}
