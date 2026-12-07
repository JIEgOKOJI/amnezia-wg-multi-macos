// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Network
import XCTest
@testable import WireGuardKit

final class MultiTunnelRoutingConfigurationTests: XCTestCase {
    func testExactDomainDoesNotMatchSubdomain() throws {
        let pattern = try DomainPattern("Example.COM.")

        XCTAssertTrue(pattern.matches("example.com"))
        XCTAssertTrue(pattern.matches("EXAMPLE.COM."))
        XCTAssertFalse(pattern.matches("www.example.com"))
    }

    func testWildcardMatchesDomainAndSubdomains() throws {
        let pattern = try DomainPattern("*.example.com")

        XCTAssertTrue(pattern.matches("example.com"))
        XCTAssertTrue(pattern.matches("www.example.com"))
        XCTAssertTrue(pattern.matches("a.b.example.com"))
        XCTAssertFalse(pattern.matches("notexample.com"))
    }

    func testInvalidDomainIsRejected() {
        for domain in ["", "https://example.com", "example..com", "-bad.example.com", "*."] {
            XCTAssertThrowsError(try DomainPattern(domain), domain)
        }
    }

    func testLongestNetworkPrefixWins() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            defaultDestination: .direct,
            networkRules: [
                NetworkRoutingRule(network: try network("10.0.0.0/8"), destination: .tunnel("a")),
                NetworkRoutingRule(network: try network("10.20.0.0/16"), destination: .tunnel("b"))
            ])

        XCTAssertEqual(configuration.destination(for: try address("10.20.30.40")), .tunnel("b"))
        XCTAssertEqual(configuration.destination(for: try address("10.30.0.1")), .tunnel("a"))
        XCTAssertEqual(configuration.destination(for: try address("192.168.1.1")), .direct)
    }

    func testPriorityBreaksNetworkTie() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            networkRules: [
                NetworkRoutingRule(network: try network("10.0.0.0/8"), destination: .tunnel("a"), priority: 1),
                NetworkRoutingRule(network: try network("10.0.0.0/8"), destination: .tunnel("b"), priority: 2)
            ])

        XCTAssertEqual(configuration.destination(for: try address("10.1.2.3")), .tunnel("b"))
    }

    func testIPv6LongestPrefixWins() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            defaultDestination: .direct,
            networkRules: [
                NetworkRoutingRule(network: try network("2001:db8::/32"), destination: .tunnel("a")),
                NetworkRoutingRule(network: try network("2001:db8:1::/48"), destination: .tunnel("b"))
            ])

        XCTAssertEqual(configuration.destination(for: try address("2001:db8:1::1")), .tunnel("b"))
        XCTAssertEqual(configuration.destination(for: try address("2001:db8:2::1")), .tunnel("a"))
        XCTAssertEqual(configuration.destination(for: try address("2001:db9::1")), .direct)
    }

    func testAllowedIPsProvideImplicitTunnelRoutes() throws {
        let configuration = MultiTunnelRoutingConfiguration()
        let tunnels = ["a": try makeTunnel(network: "10.0.0.0/8"), "b": try makeTunnel(network: "10.20.0.0/16")]

        XCTAssertEqual(configuration.destination(for: try address("10.20.0.1"), tunnelConfigurations: tunnels), .tunnel("b"))
        XCTAssertEqual(configuration.destination(for: try address("10.30.0.1"), tunnelConfigurations: tunnels), .tunnel("a"))
        XCTAssertEqual(configuration.destination(for: try address("192.168.0.1"), tunnelConfigurations: tunnels), .direct)
    }

    func testExplicitRouteOverridesImplicitRouteAtSamePrefix() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            networkRules: [NetworkRoutingRule(network: try network("10.0.0.0/8"), destination: .direct)])
        let tunnels = ["a": try makeTunnel(network: "10.0.0.0/8")]

        XCTAssertEqual(configuration.destination(for: try address("10.1.2.3"), tunnelConfigurations: tunnels), .direct)
    }

    func testMoreSpecificDomainRuleWins() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            domainRules: [
                DomainRoutingRule(pattern: try DomainPattern("*.example.com"), destination: .tunnel("a")),
                DomainRoutingRule(pattern: try DomainPattern("www.example.com"), destination: .direct)
            ])

        XCTAssertEqual(configuration.destination(forDomain: "www.example.com"), .direct)
        XCTAssertEqual(configuration.destination(forDomain: "api.example.com"), .tunnel("a"))
    }

    func testPriorityBreaksDomainTie() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            domainRules: [
                DomainRoutingRule(pattern: try DomainPattern("*.example.com"), destination: .tunnel("a"), priority: 1),
                DomainRoutingRule(pattern: try DomainPattern("*.example.com"), destination: .tunnel("b"), priority: 2)
            ])

        XCTAssertEqual(configuration.destination(forDomain: "www.example.com"), .tunnel("b"))
    }

    func testDNSRuleUsesDomainSpecificityAndPriority() throws {
        let general = try DNSRoutingRule(pattern: DomainPattern("*.example.com"),
                                         servers: [try dns("1.1.1.1")],
                                         destination: .tunnel("a"))
        let specific = try DNSRoutingRule(pattern: DomainPattern("www.example.com"),
                                          servers: [try dns("8.8.8.8")],
                                          destination: .direct)
        let configuration = MultiTunnelRoutingConfiguration(dnsRules: [general, specific])

        XCTAssertEqual(configuration.dnsRule(forDomain: "www.example.com"), specific)
        XCTAssertEqual(configuration.dnsRule(forDomain: "api.example.com"), general)
        XCTAssertNil(configuration.dnsRule(forDomain: "example.org"))
    }

    func testUnknownTunnelIsRejected() throws {
        let configuration = MultiTunnelRoutingConfiguration(
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("example.com"), destination: .tunnel("missing"))])

        XCTAssertThrowsError(try configuration.validate(tunnelIDs: ["present"])) { error in
            XCTAssertEqual(error as? RoutingConfigurationError, .unknownTunnel("missing"))
        }
    }

    func testEmptyDNSRuleIsRejected() throws {
        XCTAssertThrowsError(try DNSRoutingRule(pattern: DomainPattern("example.com"), servers: [], destination: .direct)) { error in
            XCTAssertEqual(error as? RoutingConfigurationError, .emptyDNSServers)
        }
    }

    func testCodableRoundTripPreservesRules() throws {
        let original = MultiTunnelRoutingConfiguration(
            defaultDestination: .tunnel("a"),
            networkRules: [NetworkRoutingRule(network: try network("10.0.0.0/8"), destination: .direct, priority: 3)],
            domainRules: [DomainRoutingRule(pattern: try DomainPattern("*.example.com"), destination: .tunnel("b"), priority: 2)],
            dnsRules: [try DNSRoutingRule(pattern: DomainPattern("example.com"),
                                          servers: [try dns("1.1.1.1"), try dns("2606:4700:4700::1111")],
                                          destination: .tunnel("a"))])

        let data = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(MultiTunnelRoutingConfiguration.self, from: data)

        XCTAssertEqual(decoded.defaultDestination, original.defaultDestination)
        XCTAssertEqual(decoded.networkRules, original.networkRules)
        XCTAssertEqual(decoded.domainRules, original.domainRules)
        XCTAssertEqual(decoded.dnsRules, original.dnsRules)
        XCTAssertEqual(decoded.destination(forDomain: "www.example.com"), .tunnel("b"))
    }

    private func network(_ value: String) throws -> IPAddressRange {
        return try XCTUnwrap(IPAddressRange(from: value))
    }

    private func address(_ value: String) throws -> IPAddress {
        if let address = IPv4Address(value) {
            return address
        }
        return try XCTUnwrap(IPv6Address(value))
    }

    private func dns(_ value: String) throws -> DNSServer {
        return try XCTUnwrap(DNSServer(from: value))
    }

    private func makeTunnel(network: String) throws -> TunnelConfiguration {
        let privateKey = PrivateKey()
        var peer = PeerConfiguration(publicKey: privateKey.publicKey)
        peer.allowedIPs = [try self.network(network)]
        return TunnelConfiguration(name: nil,
                                   interface: InterfaceConfiguration(privateKey: privateKey),
                                   peers: [peer])
    }
}
