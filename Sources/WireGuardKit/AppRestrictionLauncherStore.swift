// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Darwin
import Foundation

public enum AppRestrictionLauncherStore {
    private static let identifierPrefix = "org.amnezia.awg.multi.launcher."

    public static func directory(for uid: uid_t) -> URL {
        let home = getpwuid(uid).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        return URL(fileURLWithPath: home).appendingPathComponent("Applications/AmneziaWG", isDirectory: true)
    }

    public static func sync(_ restrictions: [AppRestriction], uid: uid_t, daemonPath: String) throws {
        guard let user = getpwuid(uid) else { throw LocalDaemonConnectionError.invalidResponse }
        let gid = user.pointee.pw_gid
        let fileManager = FileManager.default
        let directory = directory(for: uid)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        for url in (try? fileManager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
            where url.pathExtension == "app" {
            let identifier = Bundle(url: url)?.bundleIdentifier ?? ""
            if identifier.hasPrefix(identifierPrefix) {
                try? fileManager.removeItem(at: url)
            }
        }
        for restriction in restrictions {
            try create(restriction, directory: directory, daemonPath: daemonPath, fileManager: fileManager)
        }
        chown(directory.path, uid, gid)
        if let enumerator = fileManager.enumerator(at: directory, includingPropertiesForKeys: nil) {
            for case let url as URL in enumerator {
                chown(url.path, uid, gid)
            }
        }
    }

    private static func create(_ restriction: AppRestriction, directory: URL, daemonPath: String,
                               fileManager: FileManager) throws {
        let name = "\(restriction.displayName) (\(restriction.tunnelName))".replacingOccurrences(of: "/", with: "-")
        let bundle = directory.appendingPathComponent(name + ".app", isDirectory: true)
        let contents = bundle.appendingPathComponent("Contents", isDirectory: true)
        let macOS = contents.appendingPathComponent("MacOS", isDirectory: true)
        let resources = contents.appendingPathComponent("Resources", isDirectory: true)
        try fileManager.createDirectory(at: macOS, withIntermediateDirectories: true)
        try fileManager.createDirectory(at: resources, withIntermediateDirectories: true)

        var info: [String: Any] = [
            "CFBundleExecutable": "launch",
            "CFBundleIdentifier": identifierPrefix + restriction.id,
            "CFBundleName": name,
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "1.0",
            "LSUIElement": true
        ]
        if let icon = iconFile(of: restriction.appPath) {
            try? fileManager.copyItem(at: icon, to: resources.appendingPathComponent("AppIcon.icns"))
            info["CFBundleIconFile"] = "AppIcon"
        }
        let plist = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try plist.write(to: contents.appendingPathComponent("Info.plist"))

        let daemon = daemonPath.replacingOccurrences(of: "'", with: "'\\''")
        let script = "#!/bin/sh\nexec '\(daemon)' --launch '\(restriction.id)'\n"
        let executable = macOS.appendingPathComponent("launch")
        try script.write(to: executable, atomically: true, encoding: .utf8)
        try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
    }

    private static func iconFile(of appPath: String) -> URL? {
        guard let bundle = Bundle(path: appPath),
              let name = bundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String else { return nil }
        let file = name.hasSuffix(".icns") ? name : name + ".icns"
        let url = bundle.resourceURL?.appendingPathComponent(file)
        return url.flatMap { FileManager.default.fileExists(atPath: $0.path) ? $0 : nil }
    }
}
