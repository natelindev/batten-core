// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation

public struct ProcessRunner: Sendable {
    public struct Output: Sendable {
        public let status: Int32
        public let stdout: String
        public let stderr: String
    }

    public init() {}

    public func run(_ executable: String, arguments: [String]) -> Output {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        do {
            try process.run()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return Output(
                status: process.terminationStatus,
                stdout: String(decoding: outData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines),
                stderr: String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            )
        } catch {
            return Output(status: -1, stdout: "", stderr: error.localizedDescription)
        }
    }
}

public struct SystemInspector: Sendable {
    private let runner: ProcessRunner
    public let homeDirectory: String

    public init(homeDirectory: String = NSHomeDirectory(), runner: ProcessRunner = ProcessRunner()) {
        self.homeDirectory = homeDirectory
        self.runner = runner
    }

    public func collectEnvironment() -> SystemEnvironment {
        let version = runner.run("/usr/bin/sw_vers", arguments: ["-productVersion"]).stdout
        let build = runner.run("/usr/bin/sw_vers", arguments: ["-buildVersion"]).stdout
        let sipOut = runner.run("/usr/bin/csrutil", arguments: ["status"]).stdout.lowercased()
        let sipEnabled: Bool?
        if sipOut.contains("enabled") {
            sipEnabled = true
        } else if sipOut.contains("disabled") {
            sipEnabled = false
        } else {
            sipEnabled = nil
        }
        let shell = ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
        return SystemEnvironment(
            osVersion: version.isEmpty ? ProcessInfo.processInfo.operatingSystemVersionString : version,
            osBuild: build.isEmpty ? "unknown" : build,
            sipEnabled: sipEnabled,
            homeDirectory: homeDirectory,
            shellPath: shell,
            scannedAt: Date()
        )
    }

    public func isAppInstalled(_ detection: AppDetection?) -> Bool {
        guard let detection else { return true }
        let fm = FileManager.default

        if let appPaths = detection.appPaths {
            for rawPath in appPaths {
                let path = expandTilde(rawPath)
                if fm.fileExists(atPath: path) {
                    return true
                }
            }
        }

        if let configPaths = detection.configPaths {
            for rawPath in configPaths {
                let path = expandTilde(rawPath)
                if fm.fileExists(atPath: path) {
                    return true
                }
            }
        }

        if let binaries = detection.binaries {
            let searchDirs = [
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "\(homeDirectory)/.local/bin",
                "\(homeDirectory)/.bun/bin",
                "\(homeDirectory)/.cargo/bin",
                "\(homeDirectory)/.volta/bin",
                "\(homeDirectory)/.nvm/current/bin"
            ]
            let envPaths = (ProcessInfo.processInfo.environment["PATH"] ?? "")
                .split(separator: ":")
                .map(String.init)
            let allDirs = Array(Set(searchDirs + envPaths))
            for bin in binaries {
                for dir in allDirs {
                    let candidate = (dir as NSString).appendingPathComponent(bin)
                    if fm.isExecutableFile(atPath: candidate) {
                        return true
                    }
                }
            }
        }

        return false
    }

    public func expandTilde(_ path: String) -> String {
        if path == "~" { return homeDirectory }
        if path.hasPrefix("~/") {
            return homeDirectory + String(path.dropFirst(1))
        }
        return path
    }
}
