// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import XCTest
@testable import WireGuardKit

final class MultiTunnelConfigurationTests: XCTestCase {
    func testExplicitNetworksAndDNSAreAddedWithoutMutatingOriginal() throws {
        let tunnel = makeTunnel(peerCount: 1)
        let network = IPAddressRange(from: "10.20.0.0/16")!
        let routing = MultiTunnelRoutingConfiguration(
            networkRules: [NetworkRoutingRule(network: network, destination: .tunnel("a"))],
            dnsRules: [try DNSRoutingRule(pattern: DomainPattern("*.example.com"),
                                          servers: [DNSServer(from: "1.1.1.1")!], destination: .tunnel("a"))])
        let original = try MultiTunnelConfiguration(tunnels: ["a": tunnel], routing: routing)

        let updated = try original.addingRoutingAllowedIPs()

        XCTAssertTrue(original.tunnels["a"]!.peers[0].allowedIPs.isEmpty)
        XCTAssertTrue(updated.tunnels["a"]!.peers[0].allowedIPs.contains(network))
        XCTAssertTrue(updated.tunnels["a"]!.peers[0].allowedIPs.contains(IPAddressRange(from: "1.1.1.1/32")!))
    }

    func testExistingCoveringAllowedIPIsNotDuplicated() throws {
        let tunnel = makeTunnel(peerCount: 1)
        tunnel.peers[0].allowedIPs = [IPAddressRange(from: "10.0.0.0/8")!]
        let network = IPAddressRange(from: "10.20.0.0/16")!
        let routing = MultiTunnelRoutingConfiguration(
            networkRules: [NetworkRoutingRule(network: network, destination: .tunnel("a"))])
        let original = try MultiTunnelConfiguration(tunnels: ["a": tunnel], routing: routing)

        let updated = try original.addingRoutingAllowedIPs()

        XCTAssertEqual(updated.tunnels["a"]!.peers[0].allowedIPs, [IPAddressRange(from: "10.0.0.0/8")!])
    }

    func testAmbiguousPeerIsRejected() throws {
        let tunnel = makeTunnel(peerCount: 2)
        let routing = MultiTunnelRoutingConfiguration(
            networkRules: [NetworkRoutingRule(network: IPAddressRange(from: "10.20.0.0/16")!, destination: .tunnel("a"))])
        let configuration = try MultiTunnelConfiguration(tunnels: ["a": tunnel], routing: routing)

        XCTAssertThrowsError(try configuration.addingRoutingAllowedIPs()) { error in
            XCTAssertEqual(error as? MultiTunnelConfigurationError,
                           .ambiguousPeer(tunnelID: "a", network: "10.20.0.0/16"))
        }
    }

    private func makeTunnel(peerCount: Int) -> TunnelConfiguration {
        let key = PrivateKey()
        let peers = (0..<peerCount).map { _ in PeerConfiguration(publicKey: PrivateKey().publicKey) }
        return TunnelConfiguration(name: "a", interface: InterfaceConfiguration(privateKey: key), peers: peers)
    }
}
