// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

final class MultiTunnelPacketRouter {
    struct DynamicRoute {
        let address: IPAddress
        let destination: RoutingDestination
        let expiresAt: Date
        let specificity: Int
        let priority: Int
        let ruleOrder: Int
    }

    private let configuration: MultiTunnelConfiguration
    private var routesByAddress = [String: [DynamicRoute]]()

    init(configuration: MultiTunnelConfiguration) {
        self.configuration = configuration
    }

    func destination(for packet: Data, at date: Date = Date()) -> RoutingDestination {
        guard let address = IPPacket(data: packet).destinationAddress else {
            return .direct
        }
        return destination(for: address, at: date)
    }

    func destination(for address: IPAddress, at date: Date = Date()) -> RoutingDestination {
        purgeExpiredRoutes(at: date)
        let key = "\(address)"
        if let route = routesByAddress[key]?.sorted(by: Self.precedes).first {
            return route.destination
        }
        return configuration.routing.destination(for: address, tunnelConfigurations: configuration.tunnels)
    }

    @discardableResult
    func observeDNSResponse(in packet: Data, at date: Date = Date()) -> Bool {
        let ipPacket = IPPacket(data: packet)
        guard ipPacket.transportProtocol == 17, ipPacket.sourcePort == 53,
              let payload = ipPacket.transportPayload,
              let message = DNSMessage(data: payload), message.isResponse,
              let question = message.questions.first,
              let rule = configuration.routing.domainRule(forDomain: question.name) else {
            return false
        }
        guard let ruleOrder = configuration.routing.domainRules.firstIndex(of: rule) else { return false }
        var didChange = false
        for answer in message.addressAnswers {
            let key = "\(answer.address)"
            let route = DynamicRoute(address: answer.address,
                                     destination: rule.destination,
                                     expiresAt: date.addingTimeInterval(Self.lifetime(ttl: answer.ttl, destination: rule.destination)),
                                     specificity: rule.pattern.specificity,
                                     priority: rule.priority,
                                     ruleOrder: ruleOrder)
            var routes = routesByAddress[key] ?? []
            routes.removeAll { existing in
                existing.expiresAt <= date || (existing.destination == route.destination &&
                    existing.specificity == route.specificity && existing.priority == route.priority &&
                    existing.ruleOrder == route.ruleOrder)
            }
            if answer.ttl > 0 || rule.destination != .direct {
                routes.append(route)
            }
            routesByAddress[key] = routes
            didChange = true
        }
        return didChange
    }

    func activeRoutes(at date: Date = Date()) -> [DynamicRoute] {
        purgeExpiredRoutes(at: date)
        return routesByAddress.values.compactMap { $0.sorted(by: Self.precedes).first }
    }

    private func purgeExpiredRoutes(at date: Date) {
        for (key, routes) in routesByAddress {
            let active = routes.filter { $0.expiresAt > date }
            if active.isEmpty {
                routesByAddress.removeValue(forKey: key)
            } else if active.count != routes.count {
                routesByAddress[key] = active
            }
        }
    }

    /// Tunnel routes outlive the DNS TTL: dropping them would move long-lived connections to the physical
    /// interface. They are refreshed on every answer and kept for a day after the last one.
    private static func lifetime(ttl: UInt32, destination: RoutingDestination) -> TimeInterval {
        if case .tunnel = destination {
            return 86400
        }
        return min(TimeInterval(ttl), 86400)
    }

    private static func precedes(_ lhs: DynamicRoute, _ rhs: DynamicRoute) -> Bool {
        // When one address serves domains with different destinations (CDNs), a tunnel always wins over direct,
        // so a shared IP can never pull tunnel traffic out of the tunnel.
        let lhsIsTunnel = lhs.destination != .direct
        let rhsIsTunnel = rhs.destination != .direct
        if lhsIsTunnel != rhsIsTunnel {
            return lhsIsTunnel
        }
        if lhs.specificity != rhs.specificity {
            return lhs.specificity > rhs.specificity
        }
        if lhs.priority != rhs.priority {
            return lhs.priority > rhs.priority
        }
        if lhs.ruleOrder != rhs.ruleOrder {
            return lhs.ruleOrder < rhs.ruleOrder
        }
        return lhs.expiresAt > rhs.expiresAt
    }
}
