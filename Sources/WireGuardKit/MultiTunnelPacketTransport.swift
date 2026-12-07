// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import NetworkExtension

public protocol MultiTunnelPacketTransport: AnyObject {
    func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void)
    func writePackets(_ packets: [Data], withProtocols protocolFamilyNumbers: [NSNumber])
    func setTunnelNetworkSettings(_ settings: NETunnelNetworkSettings?, completionHandler: (@Sendable (Error?) -> Void)?)
    /// Called when the physical network changes, so transports that manage routes themselves can re-point them.
    func networkPathDidChange()
}

public extension MultiTunnelPacketTransport {
    func networkPathDidChange() {}
}

extension NEPacketTunnelProvider: MultiTunnelPacketTransport {
    public func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void) {
        packetFlow.readPackets(completionHandler: completionHandler)
    }

    public func writePackets(_ packets: [Data], withProtocols protocolFamilyNumbers: [NSNumber]) {
        packetFlow.writePackets(packets, withProtocols: protocolFamilyNumbers)
    }
}
