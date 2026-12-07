// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network
import XCTest
@testable import WireGuardKit

final class MultiTunnelPacketRouterTests: XCTestCase {
    func testIPPacketReadsIPv4UDPFields() {
        let packet = makeIPv4UDPPacket(source: "10.0.0.2", destination: DNSProxy.address,
                                       sourcePort: 12345, destinationPort: 53,
                                       payload: Data([1, 2, 3]))
        let parsed = IPPacket(data: packet)

        XCTAssertEqual(parsed.sourceAddress?.rawValue, IPv4Address("10.0.0.2")?.rawValue)
        XCTAssertEqual(parsed.destinationAddress?.rawValue, IPv4Address(DNSProxy.address)?.rawValue)
        XCTAssertEqual(parsed.transportProtocol, 17)
        XCTAssertEqual(parsed.sourcePort, 12345)
        XCTAssertEqual(parsed.destinationPort, 53)
        XCTAssertEqual(parsed.transportPayload, Data([1, 2, 3]))
    }

    func testDNSMessageReadsCompressedAnswerNameAndTTL() {
        let message = DNSMessage(data: makeDNSResponse(domain: "www.example.com", address: "93.184.216.34", ttl: 60))

        XCTAssertTrue(message?.isResponse == true)
        XCTAssertEqual(message?.identifier, 0x1234)
        XCTAssertEqual(message?.questions.first?.name, "www.example.com")
        XCTAssertEqual(message?.addressAnswers.first?.name, "www.example.com")
        XCTAssertEqual(message?.addressAnswers.first?.address.rawValue, IPv4Address("93.184.216.34")?.rawValue)
        XCTAssertEqual(message?.addressAnswers.first?.ttl, 60)
    }

    func testDNSResponseCreatesRouteThatExpires() throws {
        let date = Date()
        let router = try makeRouter()
        let response = makeIPv4UDPPacket(source: "1.1.1.1", destination: "10.0.0.2",
                                         sourcePort: 53, destinationPort: 12345,
                                         payload: makeDNSResponse(domain: "api.example.com", address: "93.184.216.34", ttl: 60))

        XCTAssertTrue(router.observeDNSResponse(in: response, at: date))
        XCTAssertEqual(router.destination(for: IPv4Address("93.184.216.34")!, at: date), .tunnel("a"))
        XCTAssertEqual(router.destination(for: IPv4Address("93.184.216.34")!, at: date.addingTimeInterval(61)), .tunnel("a"))
    }

    func testTunnelOwnsSharedIPAddressOverMoreSpecificDirectDomain() throws {
        let date = Date()
        let router = try makeRouter()
        let generalResponse = makeIPv4UDPPacket(source: "1.1.1.1", destination: "10.0.0.2",
                                                sourcePort: 53, destinationPort: 12345,
                                                payload: makeDNSResponse(domain: "api.example.com", address: "93.184.216.34", ttl: 60))
        let exactResponse = makeIPv4UDPPacket(source: "1.1.1.1", destination: "10.0.0.2",
                                              sourcePort: 53, destinationPort: 12346,
                                              payload: makeDNSResponse(domain: "www.example.com", address: "93.184.216.34", ttl: 60))

        router.observeDNSResponse(in: generalResponse, at: date)
        router.observeDNSResponse(in: exactResponse, at: date)

        XCTAssertEqual(router.destination(for: IPv4Address("93.184.216.34")!, at: date), .tunnel("a"))
        XCTAssertEqual(router.activeRoutes(at: date).count, 1)
    }

    func testDNSProxyForwardsQueryThroughTunnelAndReturnsResponse() throws {
        let configuration = try makeConfiguration()
        let queue = DispatchQueue(label: "DNSProxyTests")
        var systemPackets = [Data]()
        var tunnelPackets = [Data]()
        let proxy = DNSProxy(configuration: configuration, directServers: [], queue: queue,
                             sendPacket: { systemPackets.append($0) },
                             sendTunnelPacket: { _, packet in tunnelPackets.append(packet) })
        defer { proxy.cancel() }
        let query = makeDNSQuery(domain: "api.example.com")
        let queryPacket = makeIPv4UDPPacket(source: "10.0.0.2", destination: DNSProxy.address,
                                            sourcePort: 12345, destinationPort: 53, payload: query)

        XCTAssertTrue(proxy.handleQuery(queryPacket))
        XCTAssertEqual(tunnelPackets.count, 1)
        XCTAssertEqual(IPPacket(data: tunnelPackets[0]).destinationAddress?.rawValue, IPv4Address("1.1.1.1")?.rawValue)

        let response = makeIPv4UDPPacket(source: "1.1.1.1", destination: "10.0.0.2",
                                         sourcePort: 53, destinationPort: 12345,
                                         payload: makeDNSResponse(domain: "api.example.com", address: "93.184.216.34", ttl: 60))
        XCTAssertTrue(proxy.handleUpstreamResponse(response))
        XCTAssertEqual(systemPackets.count, 1)
        XCTAssertEqual(IPPacket(data: systemPackets[0]).sourceAddress?.rawValue, IPv4Address(DNSProxy.address)?.rawValue)
        XCTAssertEqual(IPPacket(data: systemPackets[0]).destinationAddress?.rawValue, IPv4Address("10.0.0.2")?.rawValue)
        XCTAssertEqual(IPPacket(data: systemPackets[0]).destinationPort, 12345)
        XCTAssertEqual(DNSMessage(data: IPPacket(data: systemPackets[0]).transportPayload ?? Data())?.addressAnswers.first?.address.rawValue,
                       IPv4Address("93.184.216.34")?.rawValue)
    }

    func testDefaultDNSUsesConfiguredTunnelForOtherDomains() throws {
        var routing = MultiTunnelRoutingConfiguration()
        routing.defaultDNSDestination = .tunnel("a")
        routing.defaultDNSServers = ["1.1.1.1"]
        let configuration = try MultiTunnelConfiguration(tunnels: ["a": makeTunnel()], routing: routing)
        var tunnelPackets = [Data]()
        let proxy = DNSProxy(configuration: configuration, directServers: [], queue: DispatchQueue(label: "DefaultDNS"),
                             sendPacket: { _ in }, sendTunnelPacket: { _, packet in tunnelPackets.append(packet) })
        defer { proxy.cancel() }
        let query = makeDNSQuery(domain: "example.org")
        let packet = makeIPv4UDPPacket(source: "10.0.0.2", destination: DNSProxy.address,
                                       sourcePort: 12345, destinationPort: 53, payload: query)

        XCTAssertTrue(proxy.handleQuery(packet))
        XCTAssertEqual(tunnelPackets.count, 1)
        XCTAssertEqual(IPPacket(data: tunnelPackets[0]).destinationAddress?.rawValue, IPv4Address("1.1.1.1")?.rawValue)
    }

    func testProfileWithoutDefaultDNSFieldsUsesSystemDNS() throws {
        let json = #"{"defaultDestination":{"direct":{}},"networkRules":[],"domainRules":[],"dnsRules":[]}"#
        let configuration = try JSONDecoder().decode(MultiTunnelRoutingConfiguration.self, from: Data(json.utf8))

        XCTAssertEqual(configuration.defaultDNSDestination, .direct)
        XCTAssertTrue(configuration.defaultDNSServers.isEmpty)
    }

    private func makeRouter() throws -> MultiTunnelPacketRouter {
        return MultiTunnelPacketRouter(configuration: try makeConfiguration())
    }

    private func makeConfiguration() throws -> MultiTunnelConfiguration {
        let general = DomainRoutingRule(pattern: try DomainPattern("*.example.com"), destination: .tunnel("a"))
        let exact = DomainRoutingRule(pattern: try DomainPattern("www.example.com"), destination: .direct)
        let dns = try DNSRoutingRule(pattern: DomainPattern("*.example.com"),
                                     servers: [DNSServer(from: "1.1.1.1")!], destination: .tunnel("a"))
        let routing = MultiTunnelRoutingConfiguration(defaultDestination: .direct,
                                                      domainRules: [general, exact], dnsRules: [dns])
        return try MultiTunnelConfiguration(tunnels: ["a": makeTunnel()], routing: routing)
    }

    private func makeTunnel() -> TunnelConfiguration {
        let key = PrivateKey()
        var interface = InterfaceConfiguration(privateKey: key)
        interface.addresses = [IPAddressRange(from: "10.0.0.2/24")!]
        interface.dns = [DNSServer(from: "1.1.1.1")!]
        var peer = PeerConfiguration(publicKey: key.publicKey)
        peer.allowedIPs = [IPAddressRange(from: "0.0.0.0/0")!]
        return TunnelConfiguration(name: "a", interface: interface, peers: [peer])
    }
}

private func makeDNSQuery(domain: String) -> Data {
    var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    bytes.append(contentsOf: encodeDNSName(domain))
    bytes.append(contentsOf: [0, 1, 0, 1])
    return Data(bytes)
}

private func makeDNSResponse(domain: String, address: String, ttl: UInt32) -> Data {
    var bytes = [UInt8](makeDNSQuery(domain: domain))
    bytes[2] = 0x81
    bytes[3] = 0x80
    bytes[7] = 1
    bytes.append(contentsOf: [0xc0, 0x0c, 0, 1, 0, 1])
    bytes.append(contentsOf: [UInt8(ttl >> 24), UInt8(ttl >> 16), UInt8(ttl >> 8), UInt8(ttl & 0xff)])
    bytes.append(contentsOf: [0, 4])
    bytes.append(contentsOf: [UInt8](IPv4Address(address)!.rawValue))
    return Data(bytes)
}

private func encodeDNSName(_ domain: String) -> [UInt8] {
    var bytes = [UInt8]()
    for label in domain.split(separator: ".") {
        bytes.append(UInt8(label.count))
        bytes.append(contentsOf: Array(label.utf8))
    }
    bytes.append(0)
    return bytes
}

private func makeIPv4UDPPacket(source: String, destination: String,
                               sourcePort: UInt16, destinationPort: UInt16, payload: Data) -> Data {
    let sourceBytes = [UInt8](IPv4Address(source)!.rawValue)
    let destinationBytes = [UInt8](IPv4Address(destination)!.rawValue)
    let totalLength = 28 + payload.count
    let udpLength = 8 + payload.count
    var bytes = [UInt8](repeating: 0, count: totalLength)
    bytes[0] = 0x45
    bytes[2] = UInt8(totalLength >> 8)
    bytes[3] = UInt8(totalLength & 0xff)
    bytes[8] = 64
    bytes[9] = 17
    bytes.replaceSubrange(12..<16, with: sourceBytes)
    bytes.replaceSubrange(16..<20, with: destinationBytes)
    var sum = UInt32(0)
    for index in stride(from: 0, to: 20, by: 2) {
        sum += UInt32(UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]))
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16)
    }
    let checksum = ~UInt16(sum)
    bytes[10] = UInt8(checksum >> 8)
    bytes[11] = UInt8(checksum & 0xff)
    bytes[20] = UInt8(sourcePort >> 8)
    bytes[21] = UInt8(sourcePort & 0xff)
    bytes[22] = UInt8(destinationPort >> 8)
    bytes[23] = UInt8(destinationPort & 0xff)
    bytes[24] = UInt8(udpLength >> 8)
    bytes[25] = UInt8(udpLength & 0xff)
    bytes.replaceSubrange(28..<totalLength, with: [UInt8](payload))
    return Data(bytes)
}
