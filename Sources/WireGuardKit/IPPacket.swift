// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

struct IPPacket {
    let data: Data

    var destinationAddress: IPAddress? {
        return address(at: 16, ipv6Offset: 24)
    }

    var sourceAddress: IPAddress? {
        return address(at: 12, ipv6Offset: 8)
    }

    var transportProtocol: UInt8? {
        guard let first = data.first else { return nil }
        switch first >> 4 {
        case 4:
            return data.count > 9 ? data[9] : nil
        case 6:
            return data.count > 6 ? data[6] : nil
        default:
            return nil
        }
    }

    var transportOffset: Int? {
        guard let first = data.first else { return nil }
        switch first >> 4 {
        case 4:
            let headerLength = Int(first & 0x0f) * 4
            return headerLength >= 20 && data.count >= headerLength ? headerLength : nil
        case 6:
            return data.count >= 40 ? 40 : nil
        default:
            return nil
        }
    }

    var sourcePort: UInt16? {
        return port(atRelativeOffset: 0)
    }

    var destinationPort: UInt16? {
        return port(atRelativeOffset: 2)
    }

    var transportPayload: Data? {
        guard let offset = transportOffset, data.count >= offset + 8 else { return nil }
        switch transportProtocol {
        case 17:
            let length = Int(UInt16(data[offset + 4]) << 8 | UInt16(data[offset + 5]))
            guard length >= 8, data.count >= offset + length else { return nil }
            return data.subdata(in: offset + 8..<offset + length)
        case 6:
            let headerLength = Int(data[offset + 12] >> 4) * 4
            guard headerLength >= 20, data.count >= offset + headerLength else { return nil }
            return data.subdata(in: offset + headerLength..<data.count)
        default:
            return nil
        }
    }

    private func address(at ipv4Offset: Int, ipv6Offset: Int) -> IPAddress? {
        guard let first = data.first else { return nil }
        switch first >> 4 {
        case 4:
            guard data.count >= ipv4Offset + 4 else { return nil }
            return IPv4Address(data.subdata(in: ipv4Offset..<ipv4Offset + 4))
        case 6:
            guard data.count >= ipv6Offset + 16 else { return nil }
            return IPv6Address(data.subdata(in: ipv6Offset..<ipv6Offset + 16))
        default:
            return nil
        }
    }

    func replacing(source: IPAddress?, destination: IPAddress?) -> Data {
        guard let version = data.first.map({ $0 >> 4 }) else { return data }
        var bytes = [UInt8](data)
        if version == 4 {
            if let source = source, source.rawValue.count == 4 {
                bytes.replaceSubrange(12..<16, with: [UInt8](source.rawValue))
            }
            if let destination = destination, destination.rawValue.count == 4 {
                bytes.replaceSubrange(16..<20, with: [UInt8](destination.rawValue))
            }
            Self.updateIPv4Checksum(&bytes)
        } else if version == 6 {
            if let source = source, source.rawValue.count == 16 {
                bytes.replaceSubrange(8..<24, with: [UInt8](source.rawValue))
            }
            if let destination = destination, destination.rawValue.count == 16 {
                bytes.replaceSubrange(24..<40, with: [UInt8](destination.rawValue))
            }
        } else {
            return data
        }
        Self.updateTransportChecksum(&bytes, version: version, transportOffset: transportOffset, transportProtocol: transportProtocol)
        return Data(bytes)
    }

    private func port(atRelativeOffset relativeOffset: Int) -> UInt16? {
        guard let offset = transportOffset, data.count >= offset + relativeOffset + 2 else { return nil }
        return UInt16(data[offset + relativeOffset]) << 8 | UInt16(data[offset + relativeOffset + 1])
    }

    private static func updateIPv4Checksum(_ bytes: inout [UInt8]) {
        guard bytes.count >= 20 else { return }
        let length = Int(bytes[0] & 0x0f) * 4
        guard length >= 20, bytes.count >= length else { return }
        bytes[10] = 0
        bytes[11] = 0
        let checksum = internetChecksum(Array(bytes[0..<length]))
        bytes[10] = UInt8(checksum >> 8)
        bytes[11] = UInt8(checksum & 0xff)
    }

    private static func updateTransportChecksum(_ bytes: inout [UInt8], version: UInt8,
                                                transportOffset: Int?, transportProtocol: UInt8?) {
        guard let offset = transportOffset, let transportProtocol = transportProtocol, bytes.count >= offset + 8 else { return }
        if transportProtocol == 17, version == 4 {
            bytes[offset + 6] = 0
            bytes[offset + 7] = 0
            return
        }
        let checksumOffset: Int
        switch transportProtocol {
        case 6:
            checksumOffset = offset + 16
        case 17:
            checksumOffset = offset + 6
        case 1, 58:
            checksumOffset = offset + 2
        default:
            return
        }
        guard bytes.count >= checksumOffset + 2 else { return }
        bytes[checksumOffset] = 0
        bytes[checksumOffset + 1] = 0
        var sumInput = [UInt8]()
        if transportProtocol == 1 || transportProtocol == 58 {
            sumInput.append(contentsOf: bytes[offset..<bytes.count])
        } else {
            if version == 4 {
                sumInput.append(contentsOf: bytes[12..<20])
                sumInput.append(contentsOf: [0, transportProtocol,
                                             UInt8((bytes.count - offset) >> 8), UInt8((bytes.count - offset) & 0xff)])
            } else {
                sumInput.append(contentsOf: bytes[8..<40])
                let length = bytes.count - offset
                sumInput.append(contentsOf: [UInt8(length >> 24), UInt8(length >> 16), UInt8(length >> 8), UInt8(length & 0xff)])
                sumInput.append(contentsOf: [0, 0, 0, transportProtocol])
            }
            sumInput.append(contentsOf: bytes[offset..<bytes.count])
        }
        let checksum = internetChecksum(sumInput)
        bytes[checksumOffset] = UInt8(checksum >> 8)
        bytes[checksumOffset + 1] = UInt8(checksum & 0xff)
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
