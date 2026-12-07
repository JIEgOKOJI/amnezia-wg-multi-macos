// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

public struct MultiTunnelConfiguration {
    public let tunnels: [String: TunnelConfiguration]
    public let routing: MultiTunnelRoutingConfiguration

    public init(tunnels: [String: TunnelConfiguration], routing: MultiTunnelRoutingConfiguration) throws {
        guard !tunnels.isEmpty else {
            throw MultiTunnelConfigurationError.noTunnels
        }
        try routing.validate(tunnelIDs: Set(tunnels.keys))
        self.tunnels = tunnels
        self.routing = routing
    }

    func addingRoutingAllowedIPs() throws -> MultiTunnelConfiguration {
        var updated = tunnels
        for (tunnelID, tunnel) in tunnels {
            let updatedTunnel = TunnelConfiguration(name: tunnel.name, interface: tunnel.interface, peers: tunnel.peers)
            var networks = routing.networkRules.filter {
                $0.destination == .tunnel(tunnelID)
            }.map { $0.network }
            networks.append(contentsOf: routing.dnsRules.filter {
                $0.destination == .tunnel(tunnelID)
            }.flatMap { rule in
                rule.servers.map { IPAddressRange(address: $0.address, networkPrefixLength: $0.address is IPv4Address ? 32 : 128) }
            })
            if routing.defaultDNSDestination == .tunnel(tunnelID) {
                networks.append(contentsOf: routing.defaultDNSServers.compactMap { DNSServer(from: $0) }.map {
                    IPAddressRange(address: $0.address, networkPrefixLength: $0.address is IPv4Address ? 32 : 128)
                })
            }
            for network in networks {
                let isCovered = updatedTunnel.peers.contains { peer in
                    peer.allowedIPs.contains { $0.contains(network) }
                }
                if !isCovered {
                    guard updatedTunnel.peers.count == 1 else {
                        throw MultiTunnelConfigurationError.ambiguousPeer(tunnelID: tunnelID, network: network.stringRepresentation)
                    }
                    updatedTunnel.peers[0].allowedIPs.append(network)
                }
            }
            updated[tunnelID] = updatedTunnel
        }
        return try MultiTunnelConfiguration(tunnels: updated, routing: routing)
    }
}

public enum MultiTunnelConfigurationError: Error, Equatable {
    case noTunnels
    case ambiguousPeer(tunnelID: String, network: String)
    case networkSettingsTimeout
}

private extension IPAddressRange {
    func contains(_ other: IPAddressRange) -> Bool {
        return networkPrefixLength <= other.networkPrefixLength && contains(other.address)
    }
}
