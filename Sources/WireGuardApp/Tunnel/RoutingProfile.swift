// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

struct RoutingProfile: Codable {
    var selectedTunnelNames: [String]
    var routing: MultiTunnelRoutingConfiguration

    var displayName: String {
        return "Multi: " + selectedTunnelNames.joined(separator: " + ")
    }

    private static let storageKey = "MultiTunnelRoutingProfile"

    static func load() -> RoutingProfile {
        let data = UserDefaults.standard.data(forKey: storageKey) ??
            UserDefaults(suiteName: "org.amnezia.awg")?.data(forKey: storageKey)
        guard let data = data, let profile = try? JSONDecoder().decode(RoutingProfile.self, from: data) else {
            return RoutingProfile(selectedTunnelNames: [], routing: MultiTunnelRoutingConfiguration())
        }
        return profile
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        UserDefaults.standard.set(data, forKey: Self.storageKey)
    }
}

enum RoutingRuleTextError: Error {
    case invalidLine(String)
}

enum RoutingRuleText {
    static func networks(_ text: String, tunnelNames: Set<String>) throws -> [NetworkRoutingRule] {
        return try parseLines(text).map { line in
            let (pattern, destinationText) = try splitRule(line)
            guard let network = IPAddressRange(from: pattern) else {
                throw RoutingRuleTextError.invalidLine(line)
            }
            return NetworkRoutingRule(network: network, destination: try destination(destinationText, tunnelNames: tunnelNames))
        }
    }

    static func domains(_ text: String, tunnelNames: Set<String>) throws -> [DomainRoutingRule] {
        return try parseLines(text).map { line in
            let (pattern, destinationText) = try splitRule(line)
            return DomainRoutingRule(pattern: try DomainPattern(pattern),
                                     destination: try destination(destinationText, tunnelNames: tunnelNames))
        }
    }

    static func dns(_ text: String, tunnelNames: Set<String>) throws -> [DNSRoutingRule] {
        return try parseLines(text).map { line in
            let (pattern, value) = try splitRule(line)
            guard let at = value.lastIndex(of: "@") else {
                throw RoutingRuleTextError.invalidLine(line)
            }
            let serverText = value[..<at].trimmingCharacters(in: .whitespacesAndNewlines)
            let destinationText = value[value.index(after: at)...].trimmingCharacters(in: .whitespacesAndNewlines)
            let servers = serverText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard !servers.isEmpty else { throw RoutingRuleTextError.invalidLine(line) }
            let dnsServers = try servers.map { server -> DNSServer in
                guard let dns = DNSServer(from: server) else { throw RoutingRuleTextError.invalidLine(line) }
                return dns
            }
            return try DNSRoutingRule(pattern: DomainPattern(pattern), servers: dnsServers,
                                      destination: destination(destinationText, tunnelNames: tunnelNames))
        }
    }

    static func networks(_ rules: [NetworkRoutingRule]) -> String {
        return rules.map { "\($0.network.stringRepresentation) -> \(destination($0.destination))" }.joined(separator: "\n")
    }

    static func domains(_ rules: [DomainRoutingRule]) -> String {
        return rules.map { "\(pattern($0.pattern)) -> \(destination($0.destination))" }.joined(separator: "\n")
    }

    static func dns(_ rules: [DNSRoutingRule]) -> String {
        return rules.map {
            let servers = $0.servers.map { $0.stringRepresentation }.joined(separator: ", ")
            return "\(pattern($0.pattern)) -> \(servers) @ \(destination($0.destination))"
        }.joined(separator: "\n")
    }

    private static func parseLines(_ text: String) -> [String] {
        return text.split(whereSeparator: { $0.isNewline }).map { line in
            let withoutComment = line.split(separator: "#", maxSplits: 1).first ?? ""
            return withoutComment.trimmingCharacters(in: .whitespacesAndNewlines)
        }.filter { !$0.isEmpty }
    }

    private static func splitRule(_ line: String) throws -> (String, String) {
        guard let range = line.range(of: "->") else { throw RoutingRuleTextError.invalidLine(line) }
        let pattern = line[..<range.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        let value = line[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pattern.isEmpty, !value.isEmpty else { throw RoutingRuleTextError.invalidLine(line) }
        return (pattern, value)
    }

    private static func destination(_ value: String, tunnelNames: Set<String>) throws -> RoutingDestination {
        if value == "direct" {
            return .direct
        }
        guard tunnelNames.contains(value) else { throw RoutingRuleTextError.invalidLine(value) }
        return .tunnel(value)
    }

    private static func destination(_ destination: RoutingDestination) -> String {
        switch destination {
        case .direct:
            return "direct"
        case .tunnel(let name):
            return name
        }
    }

    private static func pattern(_ pattern: DomainPattern) -> String {
        return (pattern.kind == .domainAndSubdomains ? "*." : "") + pattern.domain
    }
}
