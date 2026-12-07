// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network

public enum RoutingDestination: Hashable, Codable {
    case direct
    case tunnel(String)
}

public enum RoutingConfigurationError: Error, Equatable {
    case invalidDomain(String)
    case invalidDNSServer(String)
    case emptyDNSServers
    case unknownTunnel(String)
}

public struct DomainPattern: Hashable, Codable {
    public enum Kind: String, Codable {
        case exact
        case domainAndSubdomains
    }

    public let domain: String
    public let kind: Kind

    public init(_ value: String) throws {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hasSuffixWildcard = trimmed.hasPrefix("*.")
        let domain = String(hasSuffixWildcard ? trimmed.dropFirst(2) : trimmed[...]).dropSuffix(".")
        guard Self.isValid(domain) else {
            throw RoutingConfigurationError.invalidDomain(value)
        }
        self.domain = domain
        kind = hasSuffixWildcard ? .domainAndSubdomains : .exact
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        try self.init(container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        let prefix = kind == .domainAndSubdomains ? "*." : ""
        try container.encode(prefix + domain)
    }

    public func matches(_ hostname: String) -> Bool {
        let hostname = hostname.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().dropSuffix(".")
        switch kind {
        case .exact:
            return hostname == domain
        case .domainAndSubdomains:
            return hostname == domain || hostname.hasSuffix("." + domain)
        }
    }

    public var specificity: Int {
        return domain.count * 2 + (kind == .exact ? 1 : 0)
    }

    private static func isValid(_ domain: String) -> Bool {
        guard !domain.isEmpty, domain.count <= 253,
              domain.range(of: #"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$"#, options: .regularExpression) != nil else {
            return false
        }
        return !domain.contains("..") && !domain.split(separator: ".").contains { label in
            label.hasPrefix("-") || label.hasSuffix("-") || label.count > 63
        }
    }
}

public struct NetworkRoutingRule: Hashable, Codable {
    public let network: IPAddressRange
    public let destination: RoutingDestination
    public let priority: Int

    public init(network: IPAddressRange, destination: RoutingDestination, priority: Int = 0) {
        self.network = network
        self.destination = destination
        self.priority = priority
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let network = try container.decode(String.self, forKey: .network)
        guard let addressRange = IPAddressRange(from: network) else {
            throw DecodingError.dataCorruptedError(forKey: .network, in: container, debugDescription: "Invalid IP network")
        }
        self.network = addressRange
        destination = try container.decode(RoutingDestination.self, forKey: .destination)
        priority = try container.decodeIfPresent(Int.self, forKey: .priority) ?? 0
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(network.stringRepresentation, forKey: .network)
        try container.encode(destination, forKey: .destination)
        try container.encode(priority, forKey: .priority)
    }

    private enum CodingKeys: String, CodingKey {
        case network
        case destination
        case priority
    }
}

public struct DomainRoutingRule: Hashable, Codable {
    public let pattern: DomainPattern
    public let destination: RoutingDestination
    public let priority: Int

    public init(pattern: DomainPattern, destination: RoutingDestination, priority: Int = 0) {
        self.pattern = pattern
        self.destination = destination
        self.priority = priority
    }
}

public struct DNSRoutingRule: Equatable, Codable {
    public let pattern: DomainPattern
    public let servers: [DNSServer]
    public let destination: RoutingDestination
    public let priority: Int

    public init(pattern: DomainPattern, servers: [DNSServer], destination: RoutingDestination, priority: Int = 0) throws {
        guard !servers.isEmpty else {
            throw RoutingConfigurationError.emptyDNSServers
        }
        self.pattern = pattern
        self.servers = servers
        self.destination = destination
        self.priority = priority
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        pattern = try container.decode(DomainPattern.self, forKey: .pattern)
        let serverStrings = try container.decode([String].self, forKey: .servers)
        var decodedServers = [DNSServer]()
        for serverString in serverStrings {
            guard let server = DNSServer(from: serverString) else {
                throw RoutingConfigurationError.invalidDNSServer(serverString)
            }
            decodedServers.append(server)
        }
        guard !decodedServers.isEmpty else {
            throw RoutingConfigurationError.emptyDNSServers
        }
        servers = decodedServers
        destination = try container.decode(RoutingDestination.self, forKey: .destination)
        priority = try container.decodeIfPresent(Int.self, forKey: .priority) ?? 0
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(pattern, forKey: .pattern)
        try container.encode(servers.map { $0.stringRepresentation }, forKey: .servers)
        try container.encode(destination, forKey: .destination)
        try container.encode(priority, forKey: .priority)
    }

    private enum CodingKeys: String, CodingKey {
        case pattern
        case servers
        case destination
        case priority
    }
}

public struct MultiTunnelRoutingConfiguration: Codable {
    public var defaultDestination: RoutingDestination
    public var defaultDNSDestination: RoutingDestination
    public var defaultDNSServers: [String]
    public var networkRules: [NetworkRoutingRule]
    public var domainRules: [DomainRoutingRule]
    public var dnsRules: [DNSRoutingRule]

    public init(defaultDestination: RoutingDestination = .direct,
                defaultDNSDestination: RoutingDestination = .direct,
                defaultDNSServers: [String] = [],
                networkRules: [NetworkRoutingRule] = [],
                domainRules: [DomainRoutingRule] = [],
                dnsRules: [DNSRoutingRule] = []) {
        self.defaultDestination = defaultDestination
        self.defaultDNSDestination = defaultDNSDestination
        self.defaultDNSServers = defaultDNSServers
        self.networkRules = networkRules
        self.domainRules = domainRules
        self.dnsRules = dnsRules
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        defaultDestination = try container.decode(RoutingDestination.self, forKey: .defaultDestination)
        defaultDNSDestination = try container.decodeIfPresent(RoutingDestination.self, forKey: .defaultDNSDestination) ?? .direct
        defaultDNSServers = try container.decodeIfPresent([String].self, forKey: .defaultDNSServers) ?? []
        networkRules = try container.decode([NetworkRoutingRule].self, forKey: .networkRules)
        domainRules = try container.decode([DomainRoutingRule].self, forKey: .domainRules)
        dnsRules = try container.decode([DNSRoutingRule].self, forKey: .dnsRules)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(defaultDestination, forKey: .defaultDestination)
        try container.encode(defaultDNSDestination, forKey: .defaultDNSDestination)
        try container.encode(defaultDNSServers, forKey: .defaultDNSServers)
        try container.encode(networkRules, forKey: .networkRules)
        try container.encode(domainRules, forKey: .domainRules)
        try container.encode(dnsRules, forKey: .dnsRules)
    }

    private enum CodingKeys: String, CodingKey {
        case defaultDestination
        case defaultDNSDestination
        case defaultDNSServers
        case networkRules
        case domainRules
        case dnsRules
    }

    public func validate(tunnelIDs: Set<String>) throws {
        for destination in [defaultDestination, defaultDNSDestination] + networkRules.map({ $0.destination }) +
            domainRules.map({ $0.destination }) + dnsRules.map({ $0.destination }) {
            if case .tunnel(let tunnelID) = destination, !tunnelIDs.contains(tunnelID) {
                throw RoutingConfigurationError.unknownTunnel(tunnelID)
            }
        }
        for server in defaultDNSServers where DNSServer(from: server) == nil {
            throw RoutingConfigurationError.invalidDNSServer(server)
        }
    }

    public func destination(for address: IPAddress,
                            tunnelConfigurations: [String: TunnelConfiguration] = [:]) -> RoutingDestination {
        var candidates = networkRules.compactMap { rule -> RouteCandidate? in
            guard rule.network.contains(address) else { return nil }
            return RouteCandidate(prefixLength: rule.network.networkPrefixLength,
                                  priority: rule.priority,
                                  isExplicit: true,
                                  destination: rule.destination)
        }
        for (tunnelID, configuration) in tunnelConfigurations {
            for peer in configuration.peers {
                for network in peer.allowedIPs where network.contains(address) {
                    candidates.append(RouteCandidate(prefixLength: network.networkPrefixLength,
                                                     priority: Int.min,
                                                     isExplicit: false,
                                                     destination: .tunnel(tunnelID)))
                }
            }
        }
        return candidates.sorted(by: RouteCandidate.precedes).first?.destination ?? defaultDestination
    }

    public func domainRule(forDomain domain: String) -> DomainRoutingRule? {
        return domainRules.enumerated().filter { $0.element.pattern.matches(domain) }.sorted {
            if $0.element.pattern.specificity != $1.element.pattern.specificity {
                return $0.element.pattern.specificity > $1.element.pattern.specificity
            }
            if $0.element.priority != $1.element.priority {
                return $0.element.priority > $1.element.priority
            }
            return $0.offset < $1.offset
        }.first?.element
    }

    public func destination(forDomain domain: String) -> RoutingDestination {
        return domainRule(forDomain: domain)?.destination ?? defaultDestination
    }

    public func dnsRule(forDomain domain: String) -> DNSRoutingRule? {
        return dnsRules.enumerated().filter { $0.element.pattern.matches(domain) }.sorted {
            if $0.element.pattern.specificity != $1.element.pattern.specificity {
                return $0.element.pattern.specificity > $1.element.pattern.specificity
            }
            if $0.element.priority != $1.element.priority {
                return $0.element.priority > $1.element.priority
            }
            return $0.offset < $1.offset
        }.first?.element
    }
}

private struct RouteCandidate {
    let prefixLength: UInt8
    let priority: Int
    let isExplicit: Bool
    let destination: RoutingDestination

    static func precedes(_ lhs: RouteCandidate, _ rhs: RouteCandidate) -> Bool {
        if lhs.prefixLength != rhs.prefixLength {
            return lhs.prefixLength > rhs.prefixLength
        }
        if lhs.priority != rhs.priority {
            return lhs.priority > rhs.priority
        }
        return lhs.isExplicit && !rhs.isExplicit
    }
}

extension IPAddressRange {
    func contains(_ otherAddress: IPAddress) -> Bool {
        let networkBytes = [UInt8](address.rawValue)
        let addressBytes = [UInt8](otherAddress.rawValue)
        guard networkBytes.count == addressBytes.count else { return false }
        let fullBytes = Int(networkPrefixLength / 8)
        let remainingBits = networkPrefixLength % 8
        if fullBytes > 0 && networkBytes.prefix(fullBytes) != addressBytes.prefix(fullBytes) {
            return false
        }
        guard remainingBits > 0 else { return true }
        let mask = UInt8(truncatingIfNeeded: 0xff << (8 - remainingBits))
        return networkBytes[fullBytes] & mask == addressBytes[fullBytes] & mask
    }
}

private extension String {
    func dropSuffix(_ suffix: String) -> String {
        return hasSuffix(suffix) ? String(dropLast(suffix.count)) : self
    }
}
