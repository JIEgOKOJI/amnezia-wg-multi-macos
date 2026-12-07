// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

public struct MultiTunnelProfileDocument: Codable {
    public let primaryTunnelID: String
    public let tunnels: [String: String]
    public let routing: MultiTunnelRoutingConfiguration

    public init(configuration: MultiTunnelConfiguration, primaryTunnelID: String) {
        self.primaryTunnelID = primaryTunnelID
        tunnels = configuration.tunnels.mapValues { $0.asWgQuickConfig() }
        routing = configuration.routing
    }

    public init(primaryTunnelID: String, tunnels: [String: String], routing: MultiTunnelRoutingConfiguration) {
        self.primaryTunnelID = primaryTunnelID
        self.tunnels = tunnels
        self.routing = routing
    }

    public func makeConfiguration() throws -> MultiTunnelConfiguration {
        var parsed = [String: TunnelConfiguration]()
        for (id, text) in tunnels {
            parsed[id] = try TunnelConfiguration(fromWgQuickConfig: text, called: id)
        }
        return try MultiTunnelConfiguration(tunnels: parsed, routing: routing)
    }

    public func write(to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let data = try JSONEncoder.profileEncoder.encode(self)
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    public static func read(from url: URL) throws -> MultiTunnelProfileDocument {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(MultiTunnelProfileDocument.self, from: data)
    }
}

private extension JSONEncoder {
    static var profileEncoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }
}
