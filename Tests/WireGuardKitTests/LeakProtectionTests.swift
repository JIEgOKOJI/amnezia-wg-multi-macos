// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import XCTest
import NetworkExtension
@testable import WireGuardKit

final class LeakProtectionTests: XCTestCase {
    func testTunnelDefaultSendsEveryDNSQueryToTheProxy() throws {
        let routing = MultiTunnelRoutingConfiguration(
            defaultDestination: .tunnel("a"),
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("*.corp.example"), destination: .tunnel("b"))])
        let settings = try makeSettings(routing: routing)

        XCTAssertEqual(settings.dnsSettings?.servers, [DNSProxy.address])
        XCTAssertTrue(settings.dnsSettings?.matchDomains?.contains("") == true)
    }

    func testDirectDefaultKeepsSplitDNS() throws {
        let routing = MultiTunnelRoutingConfiguration(
            defaultDestination: .direct,
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("*.corp.example"), destination: .tunnel("b"))])
        let settings = try makeSettings(routing: routing)

        XCTAssertEqual(settings.dnsSettings?.matchDomains, ["corp.example"])
    }

    func testDirectDNSServersAreExcludedOnlyWhenTheProxyUsesThem() throws {
        let system = DNSServer(from: "192.168.1.1")!
        let direct = MultiTunnelRoutingConfiguration(
            defaultDestination: .tunnel("a"),
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("bank.example"), destination: .direct)])
        let tunnelOnly = MultiTunnelRoutingConfiguration(
            defaultDestination: .tunnel("a"),
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("*.corp.example"), destination: .tunnel("b"))])

        let directSettings = try makeSettings(routing: direct, directDNSServers: [system])
        let tunnelSettings = try makeSettings(routing: tunnelOnly, directDNSServers: [system])

        XCTAssertTrue(directSettings.ipv4Settings?.excludedRoutes?.contains { $0.destinationAddress == "192.168.1.1" } == true)
        XCTAssertFalse(tunnelSettings.ipv4Settings?.excludedRoutes?.contains { $0.destinationAddress == "192.168.1.1" } == true)
    }

    func testFilterBlocksEverythingButTunnelAndDirectWhenDefaultIsTunnel() throws {
        let settings = try makeSettings(routing: MultiTunnelRoutingConfiguration(defaultDestination: .tunnel("a")))
        let rules = try XCTUnwrap(PacketFilter.compose(tunnel: PacketFilter.tunnelSection(for: settings, interfaceName: "utun9"),
                                                        lockdown: false, appRules: []))

        XCTAssertTrue(rules.contains("pass quick on utun9 all no state"))
        XCTAssertTrue(rules.contains("203.0.113.10/32"), "WireGuard endpoint must stay reachable")
        XCTAssertTrue(rules.contains("block return out quick all"))
        XCTAssertTrue(rules.contains("block drop in quick all"))
        XCTAssertLessThan(rules.range(of: "pass out quick to <awg_direct> flags any keep state")!.lowerBound,
                          rules.range(of: "block return out quick all")!.lowerBound)
    }

    func testFilterKeepsTunnelNetworksOffPhysicalInterfacesWhenDefaultIsDirect() throws {
        let routing = MultiTunnelRoutingConfiguration(
            defaultDestination: .direct,
            networkRules: [NetworkRoutingRule(network: IPAddressRange(from: "10.20.0.0/16")!, destination: .tunnel("a"))])
        let section = PacketFilter.tunnelSection(for: try makeSettings(routing: routing), interfaceName: "utun9")
        let rules = try XCTUnwrap(PacketFilter.compose(tunnel: section, lockdown: false, appRules: []))

        XCTAssertTrue(rules.contains("table <awg_tunnel> persist {"))
        XCTAssertTrue(rules.contains("10.20.0.0/16"))
        XCTAssertTrue(rules.contains("block return out quick to <awg_tunnel>"))
        XCTAssertFalse(rules.contains("block return out quick all"))
    }

    func testNothingToEnforceDisablesTheFilter() {
        XCTAssertNil(PacketFilter.compose(tunnel: nil, lockdown: false, appRules: []))
    }

    func testRestrictedAppIsBlockedUntilItsTunnelIsConnected() throws {
        let restrictions = [(gid: UInt32(7300), tunnelName: "a"), (gid: UInt32(7301), tunnelName: "b")]
        let configuration = try makeConfiguration(routing: MultiTunnelRoutingConfiguration())
        let noTunnel = PacketFilter.appRules(restrictions: restrictions, interfaceName: nil, connectedTunnels: [],
                                             configuration: configuration, dynamicRoutes: [:])
        let onlyA = PacketFilter.appRules(restrictions: restrictions, interfaceName: "utun9", connectedTunnels: ["a"],
                                          configuration: configuration, dynamicRoutes: [:])

        XCTAssertEqual(noTunnel, ["block return out quick proto { tcp udp } group 7300",
                                  "block return out quick proto { tcp udp } group 7301"])
        XCTAssertTrue(onlyA.contains("block return out quick on ! utun9 proto { tcp udp } group 7300"))
        XCTAssertTrue(onlyA.contains("pass out quick on utun9 proto { tcp udp } to 10.1.0.0/24 group 7300 no state"))
        XCTAssertTrue(onlyA.contains("block return out quick on utun9 proto { tcp udp } group 7300"))
        XCTAssertTrue(onlyA.contains("block return out quick proto { tcp udp } group 7301"))
    }

    func testRestrictedAppCannotUseAnotherTunnelOnTheSharedInterface() throws {
        let routing = MultiTunnelRoutingConfiguration(
            defaultDestination: .tunnel("a"),
            networkRules: [
                NetworkRoutingRule(network: IPAddressRange(from: "10.0.0.0/8")!, destination: .tunnel("b")),
                NetworkRoutingRule(network: IPAddressRange(from: "10.20.0.0/16")!, destination: .tunnel("a"))
            ])
        let rules = PacketFilter.appRules(
            restrictions: [(gid: 7301, tunnelName: "b")], interfaceName: "utun9", connectedTunnels: ["a", "b"],
            configuration: try makeConfiguration(routing: routing), dynamicRoutes: [:])

        let moreSpecificOtherTunnel = "block return out quick on utun9 proto { tcp udp } to 10.20.0.0/16 group 7301"
        let selectedTunnel = "pass out quick on utun9 proto { tcp udp } to 10.0.0.0/8 group 7301 no state"
        let defaultOtherTunnel = "block return out quick on utun9 proto { tcp udp } group 7301"
        XCTAssertLessThan(rules.firstIndex(of: moreSpecificOtherTunnel)!, rules.firstIndex(of: selectedTunnel)!)
        XCTAssertLessThan(rules.firstIndex(of: selectedTunnel)!, rules.firstIndex(of: defaultOtherTunnel)!)
    }

    func testRestrictedAppRulesFollowDynamicDNSRoutes() throws {
        let configuration = try makeConfiguration(routing: MultiTunnelRoutingConfiguration())
        let rules = PacketFilter.appRules(
            restrictions: [(gid: 7301, tunnelName: "b")], interfaceName: "utun9", connectedTunnels: ["a", "b"],
            configuration: configuration,
            dynamicRoutes: ["203.0.113.40/32": .tunnel("a"), "203.0.113.50/32": .tunnel("b")])

        XCTAssertTrue(rules.contains("block return out quick on utun9 proto { tcp udp } to 203.0.113.40/32 group 7301"))
        XCTAssertTrue(rules.contains("pass out quick on utun9 proto { tcp udp } to 203.0.113.50/32 group 7301 no state"))
    }

    func testAppRulesPrecedeDirectPassesAndSurviveWithoutTunnel() throws {
        let appRules = ["block return out quick proto { tcp udp } group 7300"]
        let section = PacketFilter.tunnelSection(interfaceName: "utun9", direct: ["192.168.1.0/24"], tunnel: [], tunnelsEverything: true)
        let withTunnel = try XCTUnwrap(PacketFilter.compose(tunnel: section, lockdown: false, appRules: appRules))
        let withoutTunnel = try XCTUnwrap(PacketFilter.compose(tunnel: nil, lockdown: false, appRules: appRules))

        XCTAssertLessThan(withTunnel.range(of: appRules[0])!.lowerBound, withTunnel.range(of: "pass out quick to <awg_direct>")!.lowerBound)
        XCTAssertLessThan(withTunnel.range(of: "pass quick on lo0")!.lowerBound, withTunnel.range(of: appRules[0])!.lowerBound)
        XCTAssertTrue(withoutTunnel.contains(appRules[0]))
        XCTAssertFalse(withoutTunnel.contains("block return out quick all"))
    }

    func testLockdownBlocksEverythingExceptLoopbackAndLinkSetup() throws {
        let rules = try XCTUnwrap(PacketFilter.compose(tunnel: nil, lockdown: true, appRules: []))
        XCTAssertTrue(rules.contains("pass quick on lo0 all no state"))
        XCTAssertTrue(rules.hasSuffix("block return out quick all\nblock drop in quick all\n"))
        XCTAssertFalse(rules.contains("utun"))
    }

    func testDefaultGatewayIgnoresTunnelsAndScopedRoutes() {
        let output = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            link#22            UCSg                utun4
        default            10.0.0.1           UGScIg                en1
        default            192.168.1.1        UGScg                 en0
        0/1                utun4              USc                 utun4
        """
        let gateway = LocalNetworkSettingsApplier.parseDefaultGateway(netstatOutput: output)
        XCTAssertEqual(gateway?.gateway, "192.168.1.1")
        XCTAssertEqual(gateway?.interface, "en0")
    }

    func testMaskConversionRoundTrips() {
        for prefix in [0, 1, 8, 24, 31, 32] {
            XCTAssertEqual(LocalNetworkSettingsApplier.prefixLength(ofMask: LocalNetworkSettingsApplier.mask(ofPrefix: prefix)), prefix)
        }
    }

    private func makeConfiguration(routing: MultiTunnelRoutingConfiguration) throws -> MultiTunnelConfiguration {
        var tunnels = [String: TunnelConfiguration]()
        for (index, id) in ["a", "b"].enumerated() {
            var interface = InterfaceConfiguration(privateKey: PrivateKey())
            interface.addresses = [IPAddressRange(from: "10.\(index + 1).0.2/32")!]
            interface.dns = [DNSServer(from: "10.\(index + 1).0.1")!]
            var peer = PeerConfiguration(publicKey: PrivateKey().publicKey)
            peer.allowedIPs = [IPAddressRange(from: "10.\(index + 1).0.0/24")!]
            peer.endpoint = Endpoint(from: "203.0.113.\(10 + index):51820")
            tunnels[id] = TunnelConfiguration(name: id, interface: interface, peers: [peer])
        }
        return try MultiTunnelConfiguration(tunnels: tunnels, routing: routing).addingRoutingAllowedIPs()
    }

    private func makeSettings(routing: MultiTunnelRoutingConfiguration,
                              directDNSServers: [DNSServer] = []) throws -> NEPacketTunnelNetworkSettings {
        let configuration = try makeConfiguration(routing: routing)
        var generators = [String: PacketTunnelSettingsGenerator]()
        for (id, tunnel) in configuration.tunnels {
            generators[id] = PacketTunnelSettingsGenerator(tunnelConfiguration: tunnel,
                                                           resolvedEndpoints: tunnel.peers.map { $0.endpoint })
        }
        return MultiTunnelSettingsGenerator(configuration: configuration, generators: generators,
                                            directDNSServers: directDNSServers).generateNetworkSettings()
    }
}
