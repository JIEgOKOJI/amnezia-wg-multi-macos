// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network
import NetworkExtension

final class MultiTunnelSettingsGenerator {
    private let configuration: MultiTunnelConfiguration
    private let generators: [String: PacketTunnelSettingsGenerator]
    private let directDNSServers: [DNSServer]

    init(configuration: MultiTunnelConfiguration,
         generators: [String: PacketTunnelSettingsGenerator],
         directDNSServers: [DNSServer] = []) {
        self.configuration = configuration
        self.generators = generators
        self.directDNSServers = directDNSServers
    }

    func uapiConfiguration(for tunnelID: String) -> String? {
        return generators[tunnelID]?.uapiConfiguration().0
    }

    func generateNetworkSettings(dynamicRoutes: [MultiTunnelPacketRouter.DynamicRoute] = []) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let addresses = Set(configuration.tunnels.values.flatMap { $0.interface.addresses })
        var ipv4Addresses = addresses.filter { $0.address is IPv4Address }.sorted { $0.stringRepresentation < $1.stringRepresentation }
        let ipv6Addresses = addresses.filter { $0.address is IPv6Address }.sorted { $0.stringRepresentation < $1.stringRepresentation }
        if needsDNSProxy && ipv4Addresses.isEmpty {
            ipv4Addresses = [IPAddressRange(address: IPv4Address("198.18.0.1")!, networkPrefixLength: 32)]
        }

        var includedIPv4 = [String: NEIPv4Route]()
        var includedIPv6 = [String: NEIPv6Route]()
        var excludedIPv4 = [String: NEIPv4Route]()
        var excludedIPv6 = [String: NEIPv6Route]()
        let explicitNetworks = Set(configuration.routing.networkRules.map { $0.network })

        for tunnel in configuration.tunnels.values {
            for address in tunnel.interface.addresses {
                if address.address is IPv4Address {
                    let route = NEIPv4Route(destinationAddress: "\(address.maskedAddress())", subnetMask: "\(address.subnetMask())")
                    route.gatewayAddress = "\(address.address)"
                    includedIPv4[address.stringRepresentation] = route
                } else if address.address is IPv6Address {
                    let route = NEIPv6Route(destinationAddress: "\(address.maskedAddress())", networkPrefixLength: NSNumber(value: address.networkPrefixLength))
                    route.gatewayAddress = "\(address.address)"
                    includedIPv6[address.stringRepresentation] = route
                }
            }
            for peer in tunnel.peers {
                for network in peer.allowedIPs where !explicitNetworks.contains(network) {
                    addIncluded(network, ipv4: &includedIPv4, ipv6: &includedIPv6)
                }
                for network in peer.excludeIPs {
                    addExcluded(network, ipv4: &excludedIPv4, ipv6: &excludedIPv6)
                }
            }
        }

        for generator in generators.values {
            for endpoint in generator.resolvedEndpoints.compactMap({ $0 }) {
                switch endpoint.host {
                case .ipv4(let address):
                    let route = NEIPv4Route(destinationAddress: "\(address)", subnetMask: "255.255.255.255")
                    excludedIPv4["\(address)/32"] = route
                case .ipv6(let address):
                    let route = NEIPv6Route(destinationAddress: "\(address)", networkPrefixLength: NSNumber(value: 128))
                    excludedIPv6["\(address)/128"] = route
                default:
                    break
                }
            }
        }

        // DNS servers the proxy queries directly must stay reachable outside the tunnel (and outside the kill switch).
        for server in directlyQueriedDNSServers {
            let network = IPAddressRange(address: server.address, networkPrefixLength: server.address is IPv4Address ? 32 : 128)
            addExcluded(network, ipv4: &excludedIPv4, ipv6: &excludedIPv6)
        }

        for rule in configuration.routing.networkRules {
            switch rule.destination {
            case .direct:
                includedIPv4.removeValue(forKey: rule.network.stringRepresentation)
                includedIPv6.removeValue(forKey: rule.network.stringRepresentation)
                addExcluded(rule.network, ipv4: &excludedIPv4, ipv6: &excludedIPv6)
            case .tunnel:
                addIncluded(rule.network, ipv4: &includedIPv4, ipv6: &includedIPv6)
            }
        }

        if case .tunnel = configuration.routing.defaultDestination {
            includedIPv4["0.0.0.0/0"] = NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")
            includedIPv6["::/0"] = NEIPv6Route(destinationAddress: "::", networkPrefixLength: NSNumber(value: 0))
        }

        if needsDNSProxy {
            includedIPv4["\(DNSProxy.address)/32"] = NEIPv4Route(destinationAddress: DNSProxy.address, subnetMask: "255.255.255.255")
        }

        for dynamicRoute in dynamicRoutes {
            let network = IPAddressRange(address: dynamicRoute.address,
                                         networkPrefixLength: dynamicRoute.address is IPv4Address ? 32 : 128)
            switch dynamicRoute.destination {
            case .direct:
                includedIPv4.removeValue(forKey: network.stringRepresentation)
                includedIPv6.removeValue(forKey: network.stringRepresentation)
                addExcluded(network, ipv4: &excludedIPv4, ipv6: &excludedIPv6)
            case .tunnel:
                excludedIPv4.removeValue(forKey: network.stringRepresentation)
                excludedIPv6.removeValue(forKey: network.stringRepresentation)
                addIncluded(network, ipv4: &includedIPv4, ipv6: &includedIPv6)
            }
        }

        let ipv4 = NEIPv4Settings(addresses: ipv4Addresses.map { "\($0.address)" },
                                  subnetMasks: ipv4Addresses.map { "\($0.subnetMask())" })
        ipv4.includedRoutes = Array(includedIPv4.values)
        ipv4.excludedRoutes = Array(excludedIPv4.values)
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ipv6Addresses.map { "\($0.address)" },
                                  networkPrefixLengths: ipv6Addresses.map { NSNumber(value: min(120, $0.networkPrefixLength)) })
        ipv6.includedRoutes = Array(includedIPv6.values)
        ipv6.excludedRoutes = Array(excludedIPv6.values)
        settings.ipv6Settings = ipv6

        if let defaultDNS = defaultDNSSettings() {
            settings.dnsSettings = defaultDNS
        }

        let configuredMTUs = configuration.tunnels.values.compactMap { $0.interface.mtu }
        if let mtu = configuredMTUs.min() {
            settings.mtu = NSNumber(value: mtu)
        } else {
            #if os(iOS)
            settings.mtu = NSNumber(value: 1280)
            #elseif os(macOS)
            settings.tunnelOverheadBytes = 80
            #endif
        }
        return settings
    }

    private var needsDNSProxy: Bool {
        return !configuration.routing.domainRules.isEmpty || !configuration.routing.dnsRules.isEmpty ||
            !configuration.routing.defaultDNSServers.isEmpty
    }

    private func defaultDNSSettings() -> NEDNSSettings? {
        if needsDNSProxy {
            let dns = NEDNSSettings(servers: [DNSProxy.address])
            let domains = Set((configuration.routing.dnsRules.map { $0.pattern } +
                configuration.routing.domainRules.map { $0.pattern }).map { $0.domain })
            if configuration.routing.defaultDNSServers.isEmpty, case .direct = configuration.routing.defaultDestination {
                dns.matchDomains = domains.isEmpty ? [""] : domains.sorted()
            } else {
                // Default traffic or default DNS goes through a tunnel: every query must reach the proxy, otherwise
                // names outside the rules would be resolved by the ISP resolver on the physical interface.
                dns.matchDomains = domains.sorted() + [""]
            }
            return dns
        }
        guard case .tunnel(let tunnelID) = configuration.routing.defaultDestination,
              let tunnel = configuration.tunnels[tunnelID],
              !tunnel.interface.dns.isEmpty else { return nil }
        let dns = NEDNSSettings(servers: tunnel.interface.dns.map { $0.stringRepresentation })
        dns.searchDomains = tunnel.interface.dnsSearch
        dns.matchDomains = [""]
        return dns
    }

    private var directlyQueriedDNSServers: [DNSServer] {
        guard needsDNSProxy else { return [] }
        let routing = configuration.routing
        var servers = routing.dnsRules.filter { $0.destination == .direct }.flatMap { $0.servers }
        if !routing.defaultDNSServers.isEmpty, routing.defaultDNSDestination == .direct {
            servers += routing.defaultDNSServers.compactMap { DNSServer(from: $0) }
        }
        let usesSystemResolver = routing.domainRules.contains { $0.destination == .direct } ||
            (routing.defaultDNSServers.isEmpty && routing.defaultDestination == .direct)
        if usesSystemResolver {
            servers += directDNSServers
        }
        return servers
    }

    private func addIncluded(_ network: IPAddressRange,
                             ipv4: inout [String: NEIPv4Route],
                             ipv6: inout [String: NEIPv6Route]) {
        if network.address is IPv4Address {
            ipv4[network.stringRepresentation] = NEIPv4Route(destinationAddress: "\(network.address)", subnetMask: "\(network.subnetMask())")
        } else if network.address is IPv6Address {
            ipv6[network.stringRepresentation] = NEIPv6Route(destinationAddress: "\(network.address)", networkPrefixLength: NSNumber(value: network.networkPrefixLength))
        }
    }

    private func addExcluded(_ network: IPAddressRange,
                             ipv4: inout [String: NEIPv4Route],
                             ipv6: inout [String: NEIPv6Route]) {
        if network.address is IPv4Address {
            ipv4[network.stringRepresentation] = NEIPv4Route(destinationAddress: "\(network.address)", subnetMask: "\(network.subnetMask())")
        } else if network.address is IPv6Address {
            ipv6[network.stringRepresentation] = NEIPv6Route(destinationAddress: "\(network.address)", networkPrefixLength: NSNumber(value: network.networkPrefixLength))
        }
    }
}
