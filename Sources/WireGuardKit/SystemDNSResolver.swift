// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

#if SWIFT_PACKAGE
import WireGuardKitC
#endif

enum SystemDNSResolver {
    static func servers() -> [DNSServer] {
        let capacity = 8
        let stringLength = 46
        var buffer = [CChar](repeating: 0, count: capacity * stringLength)
        let count = buffer.withUnsafeMutableBufferPointer { pointer in
            wg_system_dns_servers(pointer.baseAddress, Int32(capacity))
        }
        guard count > 0 else { return [] }
        return (0..<Int(count)).compactMap { index in
            return buffer.withUnsafeBufferPointer { pointer in
                guard let baseAddress = pointer.baseAddress else { return nil }
                let value = String(cString: baseAddress.advanced(by: index * stringLength))
                return DNSServer(from: value)
            }
        }
    }
}
