// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

final class DNSProxy {
    static let address = "198.18.0.53"

    private struct PendingKey: Hashable {
        let identifier: UInt16
        let server: String
        let clientPort: UInt16
    }

    private struct PendingRequest {
        let queryPacket: Data
        let timeout: DispatchWorkItem
    }

    private let configuration: MultiTunnelConfiguration
    private let directServers: [DNSServer]
    private let queue: DispatchQueue
    private let sendPacket: (Data) -> Void
    private let sendTunnelPacket: (String, Data) -> Void
    private var pending = [PendingKey: PendingRequest]()
    private var directInterface: NWInterface?

    init(configuration: MultiTunnelConfiguration,
         directServers: [DNSServer],
         queue: DispatchQueue,
         sendPacket: @escaping (Data) -> Void,
         sendTunnelPacket: @escaping (String, Data) -> Void) {
        self.configuration = configuration
        self.directServers = directServers
        self.queue = queue
        self.sendPacket = sendPacket
        self.sendTunnelPacket = sendTunnelPacket
    }

    func updateDirectInterface(_ interface: NWInterface?) {
        directInterface = interface
    }

    func handleQuery(_ packet: Data) -> Bool {
        let ipPacket = IPPacket(data: packet)
        guard ipPacket.destinationAddress.map({ "\($0)" }) == Self.address,
              ipPacket.transportProtocol == 17,
              ipPacket.destinationPort == 53,
              let query = ipPacket.transportPayload,
              let message = DNSMessage(data: query), !message.isResponse,
              let sourceAddress = ipPacket.sourceAddress,
              let sourcePort = ipPacket.sourcePort else { return false }

        guard let question = message.questions.first else {
            sendPacket(Self.errorResponse(query: query, queryPacket: packet))
            return true
        }
        let selection = dnsSelection(for: question.name)
        guard !selection.servers.isEmpty else {
            sendPacket(Self.errorResponse(query: query, queryPacket: packet))
            return true
        }
        let server = selection.servers[0]
        switch selection.destination {
        case .direct:
            sendDirect(query: query, queryPacket: packet, server: server,
                       remainingServers: Array(selection.servers.dropFirst()), useTCP: false)
        case .tunnel(let tunnelID):
            sendThroughTunnel(query: query, queryPacket: packet, server: server, tunnelID: tunnelID,
                              sourceAddress: sourceAddress, sourcePort: sourcePort, identifier: message.identifier,
                              remainingServers: Array(selection.servers.dropFirst()))
        }
        return true
    }

    func handleUpstreamResponse(_ packet: Data) -> Bool {
        let ipPacket = IPPacket(data: packet)
        guard ipPacket.transportProtocol == 17, ipPacket.sourcePort == 53,
              let server = ipPacket.sourceAddress,
              let clientPort = ipPacket.destinationPort,
              let payload = ipPacket.transportPayload,
              let message = DNSMessage(data: payload), message.isResponse else { return false }
        let key = PendingKey(identifier: message.identifier, server: "\(server)", clientPort: clientPort)
        guard let request = pending.removeValue(forKey: key) else { return false }
        request.timeout.cancel()
        sendPacket(Self.responsePacket(queryPacket: request.queryPacket, dnsPayload: payload))
        return true
    }

    func cancel() {
        for request in pending.values {
            request.timeout.cancel()
        }
        pending.removeAll()
    }

    private func dnsSelection(for domain: String) -> (servers: [DNSServer], destination: RoutingDestination) {
        if let rule = configuration.routing.dnsRule(forDomain: domain) {
            return (rule.servers, rule.destination)
        }
        if !configuration.routing.defaultDNSServers.isEmpty {
            return (configuration.routing.defaultDNSServers.compactMap { DNSServer(from: $0) },
                    configuration.routing.defaultDNSDestination)
        }
        let destination = configuration.routing.destination(forDomain: domain)
        switch destination {
        case .direct:
            return (directServers, .direct)
        case .tunnel(let tunnelID):
            return (configuration.tunnels[tunnelID]?.interface.dns ?? [], destination)
        }
    }

    private func sendDirect(query: Data, queryPacket: Data, server: DNSServer,
                            remainingServers: [DNSServer], useTCP: Bool) {
        let parameters = useTCP ? NWParameters.tcp : NWParameters.udp
        parameters.prohibitedInterfaceTypes = [.other]
        if let directInterface = directInterface, directInterface.type != .other {
            parameters.requiredInterface = directInterface
        }
        let connection = NWConnection(host: NWEndpoint.Host(server.stringRepresentation), port: 53, using: parameters)
        var didComplete = false
        var timeout: DispatchWorkItem?
        let finish: (Data?) -> Void = { [weak self] response in
            guard let self = self, !didComplete else { return }
            didComplete = true
            timeout?.cancel()
            connection.cancel()
            if let response = response {
                if !useTCP, response.count > 2, response[2] & 0x02 != 0 {
                    self.sendDirect(query: query, queryPacket: queryPacket, server: server,
                                    remainingServers: remainingServers, useTCP: true)
                } else {
                    self.sendPacket(Self.responsePacket(queryPacket: queryPacket, dnsPayload: response))
                }
            } else if let next = remainingServers.first {
                self.sendDirect(query: query, queryPacket: queryPacket, server: next,
                                remainingServers: Array(remainingServers.dropFirst()), useTCP: false)
            } else {
                self.sendPacket(Self.errorResponse(query: query, queryPacket: queryPacket))
            }
        }
        timeout = DispatchWorkItem {
            finish(nil)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if useTCP {
                    var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xff)])
                    framed.append(query)
                    connection.send(content: framed, completion: .contentProcessed { error in
                        if error != nil {
                            finish(nil)
                        } else {
                            self.receiveDirectTCP(connection: connection, completion: finish)
                        }
                    })
                } else {
                    connection.send(content: query, completion: .contentProcessed { error in
                        if error != nil {
                            finish(nil)
                        } else {
                            connection.receiveMessage { content, _, _, error in
                                finish(error == nil ? content : nil)
                            }
                        }
                    })
                }
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        connection.start(queue: queue)
        if let timeout = timeout {
            queue.asyncAfter(deadline: .now() + 5, execute: timeout)
        }
    }

    private func receiveDirectTCP(connection: NWConnection, completion: @escaping (Data?) -> Void) {
        connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { content, _, _, error in
            guard error == nil, let lengthData = content, lengthData.count == 2 else {
                completion(nil)
                return
            }
            let length = Int(UInt16(lengthData[0]) << 8 | UInt16(lengthData[1]))
            guard length > 0 else {
                completion(nil)
                return
            }
            connection.receive(minimumIncompleteLength: length, maximumLength: length) { content, _, _, error in
                completion(error == nil ? content : nil)
            }
        }
    }

    private func sendThroughTunnel(query: Data, queryPacket: Data, server: DNSServer, tunnelID: String,
                                   sourceAddress: IPAddress, sourcePort: UInt16, identifier: UInt16,
                                   remainingServers: [DNSServer]) {
        guard let upstream = makeUpstreamQuery(query: query, queryPacket: queryPacket, server: server,
                                               tunnelID: tunnelID, sourceAddress: sourceAddress, sourcePort: sourcePort) else {
            sendPacket(Self.errorResponse(query: query, queryPacket: queryPacket))
            return
        }
        let key = PendingKey(identifier: identifier, server: server.stringRepresentation, clientPort: sourcePort)
        pending.removeValue(forKey: key)?.timeout.cancel()
        let timeout = DispatchWorkItem { [weak self] in
            guard let self = self, let request = self.pending.removeValue(forKey: key) else { return }
            if let next = remainingServers.first {
                self.sendThroughTunnel(query: query, queryPacket: request.queryPacket, server: next, tunnelID: tunnelID,
                                       sourceAddress: sourceAddress, sourcePort: sourcePort, identifier: identifier,
                                       remainingServers: Array(remainingServers.dropFirst()))
            } else {
                self.sendPacket(Self.errorResponse(query: query, queryPacket: request.queryPacket))
            }
        }
        pending[key] = PendingRequest(queryPacket: queryPacket, timeout: timeout)
        queue.asyncAfter(deadline: .now() + 5, execute: timeout)
        sendTunnelPacket(tunnelID, upstream)
    }

    private func makeUpstreamQuery(query: Data, queryPacket: Data, server: DNSServer, tunnelID: String,
                                   sourceAddress: IPAddress, sourcePort: UInt16) -> Data? {
        if server.address is IPv4Address, sourceAddress is IPv4Address {
            guard let source = configuration.tunnels[tunnelID]?.interface.addresses.first(where: {
                $0.address is IPv4Address
            })?.address else { return nil }
            var bytes = [UInt8](queryPacket)
            guard bytes.count >= 20 else { return nil }
            bytes.replaceSubrange(12..<16, with: [UInt8](source.rawValue))
            let serverBytes = [UInt8](server.address.rawValue)
            bytes.replaceSubrange(16..<20, with: serverBytes)
            let headerLength = Int(bytes[0] & 0x0f) * 4
            guard bytes.count >= headerLength + 8 else { return nil }
            bytes[headerLength + 6] = 0
            bytes[headerLength + 7] = 0
            Self.updateIPv4Checksum(bytes: &bytes)
            return Data(bytes)
        }
        guard let source = configuration.tunnels[tunnelID]?.interface.addresses.first(where: {
            sourceAddress is IPv4Address ? $0.address is IPv6Address : $0.address is IPv4Address
        })?.address, source is IPv6Address, server.address is IPv6Address else { return nil }
        return Self.makeIPv6UDPPacket(source: source, destination: server.address,
                                      sourcePort: sourcePort, destinationPort: 53, payload: query)
    }

    private static func responsePacket(queryPacket: Data, dnsPayload: Data) -> Data {
        guard let source = IPPacket(data: queryPacket).destinationAddress,
              let destination = IPPacket(data: queryPacket).sourceAddress,
              let sourcePort = IPPacket(data: queryPacket).destinationPort,
              let destinationPort = IPPacket(data: queryPacket).sourcePort else { return Data() }
        return makeIPv4UDPPacket(source: source, destination: destination,
                                 sourcePort: sourcePort, destinationPort: destinationPort, payload: dnsPayload)
    }

    private static func errorResponse(query: Data, queryPacket: Data) -> Data {
        guard query.count >= 12 else { return Data() }
        var response = query
        response[2] = 0x81
        response[3] = (response[3] & 0x80) | 0x02
        response[6] = 0
        response[7] = 0
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0
        return responsePacket(queryPacket: queryPacket, dnsPayload: response)
    }

    private static func makeIPv4UDPPacket(source: IPAddress, destination: IPAddress,
                                          sourcePort: UInt16, destinationPort: UInt16, payload: Data) -> Data {
        let sourceBytes = source.rawValue
        let destinationBytes = destination.rawValue
        guard sourceBytes.count == 4, destinationBytes.count == 4 else { return Data() }
        let totalLength = 28 + payload.count
        var bytes = [UInt8](repeating: 0, count: totalLength)
        bytes[0] = 0x45
        bytes[2] = UInt8(totalLength >> 8)
        bytes[3] = UInt8(totalLength & 0xff)
        bytes[8] = 64
        bytes[9] = 17
        bytes.replaceSubrange(12..<16, with: [UInt8](sourceBytes))
        bytes.replaceSubrange(16..<20, with: [UInt8](destinationBytes))
        updateIPv4Checksum(bytes: &bytes)
        bytes[20] = UInt8(sourcePort >> 8)
        bytes[21] = UInt8(sourcePort & 0xff)
        bytes[22] = UInt8(destinationPort >> 8)
        bytes[23] = UInt8(destinationPort & 0xff)
        let udpLength = 8 + payload.count
        bytes[24] = UInt8(udpLength >> 8)
        bytes[25] = UInt8(udpLength & 0xff)
        bytes.replaceSubrange(28..<totalLength, with: [UInt8](payload))
        return Data(bytes)
    }

    private static func makeIPv6UDPPacket(source: IPAddress, destination: IPAddress,
                                          sourcePort: UInt16, destinationPort: UInt16, payload: Data) -> Data {
        guard source.rawValue.count == 16, destination.rawValue.count == 16 else { return Data() }
        let udpLength = 8 + payload.count
        var bytes = [UInt8](repeating: 0, count: 40 + udpLength)
        bytes[0] = 0x60
        bytes[4] = UInt8(udpLength >> 8)
        bytes[5] = UInt8(udpLength & 0xff)
        bytes[6] = 17
        bytes[7] = 64
        bytes.replaceSubrange(8..<24, with: [UInt8](source.rawValue))
        bytes.replaceSubrange(24..<40, with: [UInt8](destination.rawValue))
        bytes[40] = UInt8(sourcePort >> 8)
        bytes[41] = UInt8(sourcePort & 0xff)
        bytes[42] = UInt8(destinationPort >> 8)
        bytes[43] = UInt8(destinationPort & 0xff)
        bytes[44] = UInt8(udpLength >> 8)
        bytes[45] = UInt8(udpLength & 0xff)
        bytes.replaceSubrange(48..<bytes.count, with: [UInt8](payload))
        var checksumInput = [UInt8](source.rawValue) + [UInt8](destination.rawValue)
        checksumInput.append(contentsOf: [0, UInt8(udpLength >> 16), UInt8(udpLength >> 8), UInt8(udpLength & 0xff)])
        checksumInput.append(contentsOf: [0, 0, 0, 17])
        checksumInput.append(contentsOf: bytes[40..<bytes.count])
        let checksum = internetChecksum(checksumInput)
        bytes[46] = UInt8(checksum >> 8)
        bytes[47] = UInt8(checksum & 0xff)
        return Data(bytes)
    }

    private static func updateIPv4Checksum(bytes: inout [UInt8]) {
        let headerLength = Int(bytes[0] & 0x0f) * 4
        guard headerLength >= 20, bytes.count >= headerLength else { return }
        bytes[10] = 0
        bytes[11] = 0
        let checksum = internetChecksum(Array(bytes[0..<headerLength]))
        bytes[10] = UInt8(checksum >> 8)
        bytes[11] = UInt8(checksum & 0xff)
    }

    private static func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
        var sum = UInt32(0)
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]))
            index += 2
        }
        if index < bytes.count {
            sum += UInt32(bytes[index]) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16)
        }
        let result = ~UInt16(sum)
        return result == 0 ? 0xffff : result
    }
}
