// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public struct RuleCopy: Codable, Equatable, Sendable {
    public let title: String
    public let summary: String
    public let tradeoff: String

    public init(title: String, summary: String, tradeoff: String) {
        self.title = title
        self.summary = summary
        self.tradeoff = tradeoff
    }
}

public struct RuleLocalizationPack: Sendable {
    public let localeCode: String
    public let entries: [String: RuleCopy]

    public init(localeCode: String, entries: [String: RuleCopy]) {
        self.localeCode = localeCode
        self.entries = entries
    }

    public static func loadBundled(localeCode: String) -> RuleLocalizationPack {
        guard let rulesURL = Bundle.module.url(forResource: "Rules", withExtension: nil) else {
            return RuleLocalizationPack(localeCode: localeCode, entries: [:])
        }
        let fileURL = rulesURL
            .appendingPathComponent("Localizations", isDirectory: true)
            .appendingPathComponent("\(localeCode).json")
        guard let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode([String: RuleCopy].self, from: data) else {
            return RuleLocalizationPack(localeCode: localeCode, entries: [:])
        }
        return RuleLocalizationPack(localeCode: localeCode, entries: decoded)
    }

    public func copy(for rule: PrivacyRule) -> RuleCopy {
        entries[rule.id] ?? RuleCopy(title: rule.title, summary: rule.summary, tradeoff: rule.tradeoff)
    }
}
