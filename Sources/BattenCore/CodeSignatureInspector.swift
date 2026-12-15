// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation
import Security

public enum CodeSignatureStatus: String, Codable, Equatable, Sendable {
    case apple
    case developerID
    case adhoc
    case unsigned
    case missing
    case unknown

    public var displayName: String {
        switch self {
        case .apple: return "Apple"
        case .developerID: return "Signed"
        case .adhoc: return "Ad-Hoc"
        case .unsigned: return "Unsigned"
        case .missing: return "Missing"
        case .unknown: return "Unknown"
        }
    }
}

public struct CodeSignatureInfo: Codable, Equatable, Sendable {
    public let status: CodeSignatureStatus
    public let authority: String?
    public let teamID: String?

    public init(status: CodeSignatureStatus, authority: String? = nil, teamID: String? = nil) {
        self.status = status
        self.authority = authority
        self.teamID = teamID
    }
}

public enum CodeSignatureInspector {
    public static func inspect(path: String?) -> CodeSignatureInfo {
        guard let path, !path.isEmpty else {
            return CodeSignatureInfo(status: .unknown)
        }
        guard FileManager.default.fileExists(atPath: path) else {
            return CodeSignatureInfo(status: .missing)
        }

        let url = URL(fileURLWithPath: path) as CFURL
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return CodeSignatureInfo(status: .unsigned)
        }

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        let copyStatus = SecCodeCopySigningInformation(code, flags, &infoCF)
        guard copyStatus == errSecSuccess, let info = infoCF as? [String: Any] else {
            return CodeSignatureInfo(status: .unsigned)
        }

        let teamID = (info[kSecCodeInfoTeamIdentifier as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        var authority: String?
        if let leaf = certs.first {
            var commonName: CFString?
            if SecCertificateCopyCommonName(leaf, &commonName) == errSecSuccess {
                authority = commonName as String?
            }
        }

        // Official Apple cryptographic anchor check for Apple-signed binaries
        var appleReq: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &appleReq) == errSecSuccess,
           let appleReq,
           SecStaticCodeCheckValidity(code, [], appleReq) == errSecSuccess {
            return CodeSignatureInfo(status: .apple, authority: authority ?? "Apple", teamID: teamID)
        }

        if let auth = authority {
            return CodeSignatureInfo(status: .developerID, authority: auth, teamID: teamID)
        }

        // Check flags for ad-hoc signature
        if let codeFlags = info[kSecCodeInfoFlags as String] as? UInt32,
           (codeFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0 {
            return CodeSignatureInfo(status: .adhoc, authority: "Ad-Hoc Signed", teamID: teamID)
        }

        if info[kSecCodeInfoIdentifier as String] != nil {
            return CodeSignatureInfo(status: .adhoc, authority: "Local Signature", teamID: teamID)
        }

        return CodeSignatureInfo(status: .unsigned)
    }
}
