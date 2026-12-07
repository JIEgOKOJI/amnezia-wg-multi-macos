// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

struct DNSMessage {
    struct Question {
        let name: String
        let type: UInt16
    }

    struct AddressAnswer {
        let name: String
        let address: IPAddress
        let ttl: UInt32
    }

    let identifier: UInt16
    let isResponse: Bool
    let questions: [Question]
    let addressAnswers: [AddressAnswer]

    init?(data: Data) {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        identifier = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        isResponse = bytes[2] & 0x80 != 0
        let questionCount = Int(UInt16(bytes[4]) << 8 | UInt16(bytes[5]))
        let answerCount = Int(UInt16(bytes[6]) << 8 | UInt16(bytes[7]))
        var offset = 12
        var parsedQuestions = [Question]()
        parsedQuestions.reserveCapacity(questionCount)
        for _ in 0..<questionCount {
            guard let name = Self.readName(bytes: bytes, offset: offset),
                  bytes.count >= name.nextOffset + 4 else { return nil }
            let type = UInt16(bytes[name.nextOffset]) << 8 | UInt16(bytes[name.nextOffset + 1])
            parsedQuestions.append(Question(name: name.value, type: type))
            offset = name.nextOffset + 4
        }

        var parsedAnswers = [AddressAnswer]()
        for _ in 0..<answerCount {
            guard let name = Self.readName(bytes: bytes, offset: offset),
                  bytes.count >= name.nextOffset + 10 else { return nil }
            let type = UInt16(bytes[name.nextOffset]) << 8 | UInt16(bytes[name.nextOffset + 1])
            let ttl = UInt32(bytes[name.nextOffset + 4]) << 24 |
                UInt32(bytes[name.nextOffset + 5]) << 16 |
                UInt32(bytes[name.nextOffset + 6]) << 8 |
                UInt32(bytes[name.nextOffset + 7])
            let dataLength = Int(UInt16(bytes[name.nextOffset + 8]) << 8 | UInt16(bytes[name.nextOffset + 9]))
            let dataOffset = name.nextOffset + 10
            guard bytes.count >= dataOffset + dataLength else { return nil }
            if type == 1, dataLength == 4 {
                let addressData = Data(bytes[dataOffset..<dataOffset + 4])
                if let address = IPv4Address(addressData) {
                    parsedAnswers.append(AddressAnswer(name: name.value, address: address, ttl: ttl))
                }
            } else if type == 28, dataLength == 16 {
                let addressData = Data(bytes[dataOffset..<dataOffset + 16])
                if let address = IPv6Address(addressData) {
                    parsedAnswers.append(AddressAnswer(name: name.value, address: address, ttl: ttl))
                }
            }
            offset = dataOffset + dataLength
        }
        questions = parsedQuestions
        addressAnswers = parsedAnswers
    }

    private static func readName(bytes: [UInt8], offset: Int) -> (value: String, nextOffset: Int)? {
        guard offset >= 0, offset < bytes.count else { return nil }
        var labels = [String]()
        var position = offset
        var nextOffset = offset
        var didJump = false
        var visited = Set<Int>()
        var encodedLength = 1

        while true {
            guard position < bytes.count, !visited.contains(position) else { return nil }
            visited.insert(position)
            let length = bytes[position]
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count else { return nil }
                let pointer = Int(length & 0x3f) << 8 | Int(bytes[position + 1])
                guard pointer < bytes.count else { return nil }
                if !didJump {
                    nextOffset = position + 2
                    didJump = true
                }
                position = pointer
                continue
            }
            guard length & 0xc0 == 0 else { return nil }
            position += 1
            if length == 0 {
                if !didJump {
                    nextOffset = position
                }
                return (labels.joined(separator: "."), nextOffset)
            }
            let labelLength = Int(length)
            guard labelLength <= 63, position + labelLength <= bytes.count else { return nil }
            guard let label = String(bytes: bytes[position..<position + labelLength], encoding: .utf8) else { return nil }
            encodedLength += labelLength + 1
            guard encodedLength <= 255 else { return nil }
            labels.append(label.lowercased())
            position += labelLength
        }
    }
}
