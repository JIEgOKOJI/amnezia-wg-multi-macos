// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Darwin
import Foundation

public enum LocalDaemonCommand: String, Codable {
    case save
    case start
    case stop
    case status
    /// Emergency: drop the kill switch, routes and DNS overrides and restart the daemon cleanly.
    case recover
    case listAppRestrictions
    case setAppRestrictions
    case launchApp
}

/// An application that may only use the network while `tunnelName` is connected, and then only through the tunnel.
/// It is enforced for processes started by the daemon with the restriction group (and all their subprocesses).
public struct AppRestriction: Codable, Equatable {
    public var id: String
    public var displayName: String
    public var appPath: String
    public var executablePath: String
    public var tunnelName: String
    /// Assigned by the daemon; one group per required tunnel.
    public var groupID: UInt32?

    public init(id: String = UUID().uuidString, displayName: String, appPath: String, executablePath: String,
                tunnelName: String, groupID: UInt32? = nil) {
        self.id = id
        self.displayName = displayName
        self.appPath = appPath
        self.executablePath = executablePath
        self.tunnelName = tunnelName
        self.groupID = groupID
    }
}

public struct LocalDaemonRequest: Codable {
    public let command: LocalDaemonCommand
    public let profile: MultiTunnelProfileDocument?
    public let appRestrictions: [AppRestriction]?
    public let restrictionID: String?

    public init(command: LocalDaemonCommand, profile: MultiTunnelProfileDocument? = nil,
                appRestrictions: [AppRestriction]? = nil, restrictionID: String? = nil) {
        self.command = command
        self.profile = profile
        self.appRestrictions = appRestrictions
        self.restrictionID = restrictionID
    }
}

public struct LocalDaemonResponse: Codable {
    public let status: String
    public let message: String?
    public let appRestrictions: [AppRestriction]?
    public let connectedTunnels: [String]?

    public init(status: String, message: String? = nil, appRestrictions: [AppRestriction]? = nil,
                connectedTunnels: [String]? = nil) {
        self.status = status
        self.message = message
        self.appRestrictions = appRestrictions
        self.connectedTunnels = connectedTunnels
    }
}

public enum LocalDaemonPaths {
    public static let socket = "/var/run/amneziawg-multi.sock"
    public static let profile = "/Library/Application Support/AmneziaWG/multi-profile.json"
    public static let appRestrictions = "/Library/Application Support/AmneziaWG/app-restrictions.json"
    public static let launchdLabel = "org.amnezia.awg.multi-daemon"
    public static let launchdPlist = "/Library/LaunchDaemons/org.amnezia.awg.multi-daemon.plist"
    /// Present while the user wants the tunnel up. Survives crashes and reboots, so the daemon restores the
    /// tunnel (or keeps traffic blocked) until the user explicitly stops it.
    public static let activeMarker = "/Library/Application Support/AmneziaWG/active"
}

public enum LocalDaemonConnectionError: Error, LocalizedError {
    case unavailable(Int32)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .unavailable(let code):
            return "Multi-tunnel daemon is unavailable (\(String(cString: strerror(code))))"
        case .invalidResponse:
            return "Invalid response from multi-tunnel daemon"
        }
    }
}

/// Blocking request/response over the daemon socket. Shared by the app and the launcher/CLI modes of the daemon.
public enum LocalDaemonConnection {
    public static func send(_ request: LocalDaemonRequest, timeout: Int = 30) throws -> LocalDaemonResponse {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw LocalDaemonConnectionError.unavailable(errno) }
        defer { close(descriptor) }
        var time = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &time, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &time, socklen_t(MemoryLayout<timeval>.size))
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let path = Array(LocalDaemonPaths.socket.utf8)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: path.count) { destination in
                for (index, byte) in path.enumerated() {
                    destination[index] = CChar(bitPattern: byte)
                }
            }
        }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                connect(descriptor, socketAddress, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else { throw LocalDaemonConnectionError.unavailable(errno) }
        let data = try JSONEncoder().encode(request)
        var offset = 0
        while offset < data.count {
            let written = data.withUnsafeBytes { bytes in
                write(descriptor, bytes.baseAddress!.advanced(by: offset), data.count - offset)
            }
            guard written > 0 else { throw LocalDaemonConnectionError.unavailable(errno) }
            offset += written
        }
        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0 {
                throw LocalDaemonConnectionError.unavailable(errno)
            }
            if count == 0 {
                break
            }
            response.append(contentsOf: buffer[0..<count])
        }
        guard let decoded = try? JSONDecoder().decode(LocalDaemonResponse.self, from: response) else {
            throw LocalDaemonConnectionError.invalidResponse
        }
        return decoded
    }
}
