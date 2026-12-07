// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Darwin
import NetworkExtension

#if SWIFT_PACKAGE
import WireGuardKitC
#endif

public enum UtunTransportError: Error {
    case cannotOpen(Int32)
    case invalidPacket
}

public final class UtunPacketTransport: MultiTunnelPacketTransport {
    public let interfaceName: String
    private let fileDescriptor: Int32
    private let queue = DispatchQueue(label: "UtunPacketTransportQueue")
    private let readSource: DispatchSourceRead
    private var readHandler: (([Data], [NSNumber]) -> Void)?
    private var settingsApplier: LocalNetworkSettingsApplier?
    private var isClosed = false

    public init() throws {
        var buffer = [CChar](repeating: 0, count: 64)
        let descriptor = wg_utun_open(&buffer, buffer.count)
        guard descriptor >= 0 else {
            throw UtunTransportError.cannotOpen(-descriptor)
        }
        fileDescriptor = descriptor
        interfaceName = String(cString: buffer)
        readSource = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        settingsApplier = LocalNetworkSettingsApplier(interfaceName: interfaceName)
        readSource.setEventHandler { [weak self] in
            self?.readAvailablePackets()
        }
        readSource.setCancelHandler {}
        readSource.resume()
    }

    public func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void) {
        queue.async {
            self.readHandler = completionHandler
        }
    }

    public func writePackets(_ packets: [Data], withProtocols protocolFamilyNumbers: [NSNumber]) {
        queue.async {
            guard !self.isClosed else { return }
            for (packet, family) in zip(packets, protocolFamilyNumbers) {
                var framed = Data()
                let rawFamily = family.uint32Value.bigEndian
                withUnsafeBytes(of: rawFamily) { framed.append(contentsOf: $0) }
                framed.append(packet)
                _ = framed.withUnsafeBytes { bytes in
                    write(self.fileDescriptor, bytes.baseAddress, bytes.count)
                }
            }
        }
    }

    public func setTunnelNetworkSettings(_ settings: NETunnelNetworkSettings?, completionHandler: (@Sendable (Error?) -> Void)?) {
        queue.async {
            do {
                if let settings = settings as? NEPacketTunnelNetworkSettings {
                    try self.settingsApplier?.apply(settings)
                } else {
                    try self.settingsApplier?.restore()
                }
                completionHandler?(nil)
            } catch {
                completionHandler?(error)
            }
        }
    }

    public func networkPathDidChange() {
        queue.async {
            guard !self.isClosed else { return }
            self.settingsApplier?.networkDidChange()
        }
    }

    public func close() {
        queue.async {
            self.closeOnQueue()
        }
    }

    /// Closes the interface and waits until routes, DNS and the pf anchor are restored, so a caller can safely
    /// install a follow-up filter (lockdown) without racing the teardown.
    public func closeAndWait() {
        queue.sync {
            self.closeOnQueue()
        }
    }

    private func closeOnQueue() {
        guard !isClosed else { return }
        isClosed = true
        readHandler = nil
        try? settingsApplier?.restore()
        readSource.cancel()
        Darwin.close(fileDescriptor)
    }

    private func readAvailablePackets() {
        guard !isClosed else { return }
        var packets = [Data]()
        var families = [NSNumber]()
        var buffer = [UInt8](repeating: 0, count: 65535)
        while packets.count < 256 {
            let count = read(fileDescriptor, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR {
                    continue
                }
                break
            }
            if count <= 4 {
                break
            }
            let family = UInt32(buffer[3])
            guard family == AF_INET || family == AF_INET6 else { continue }
            packets.append(Data(buffer[4..<Int(count)]))
            families.append(NSNumber(value: family))
        }
        if !packets.isEmpty {
            readHandler?(packets, families)
        }
    }
}
