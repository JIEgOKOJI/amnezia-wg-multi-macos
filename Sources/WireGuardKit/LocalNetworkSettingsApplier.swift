// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import NetworkExtension

/// Applies `NEPacketTunnelNetworkSettings` to a utun interface owned by the local daemon (macOS without
/// Network Extension). Leak protection does not rely on routes alone: a pf anchor only lets traffic leave
/// through the utun interface or towards explicitly direct destinations (WireGuard endpoints, `direct`
/// rules, direct DNS servers). If routes are lost (DHCP renew, network switch, daemon crash) traffic is
/// blocked instead of going out directly.
final class LocalNetworkSettingsApplier {
    private struct RouteRecord: Hashable {
        enum Target: Hashable {
            case interface(String)
            case gateway(String)
        }

        let network: String
        let prefix: Int
        let isIPv6: Bool
        let target: Target
    }

    private let interfaceName: String
    private let originalInterface: String?
    private var routes = Set<RouteRecord>()
    private var configuredAddresses = Set<String>()
    private var configuredMTU: Int?
    private var hasDNS = false
    private var resolverDomains = [String]()
    private let networkServiceName: String?
    private let originalDNSServers: [String]?
    private var lastSettings: NEPacketTunnelNetworkSettings?

    init(interfaceName: String) {
        self.interfaceName = interfaceName
        let defaultRoute = LocalNetworkSettingsApplier.defaultGateway(ipv6: false)
        originalInterface = defaultRoute?.interface
        if let interface = defaultRoute?.interface,
           let service = LocalNetworkSettingsApplier.readNetworkService(interface: interface) {
            networkServiceName = service
            originalDNSServers = LocalNetworkSettingsApplier.readOriginalDNSServers(service: service)
        } else {
            networkServiceName = nil
            originalDNSServers = nil
        }
    }

    func apply(_ settings: NEPacketTunnelNetworkSettings) throws {
        // Filter first: from this point on nothing can leave outside of the tunnel, even while routes change.
        try PacketFilter.shared.setTunnel(PacketFilter.tunnelSection(for: settings, interfaceName: interfaceName))
        lastSettings = settings

        if let mtu = settings.mtu?.intValue, mtu != configuredMTU {
            try run("/sbin/ifconfig", [interfaceName, "mtu", String(mtu)])
            configuredMTU = mtu
        }
        for address in settings.ipv4Settings?.addresses ?? [] where !configuredAddresses.contains(address) {
            try run("/sbin/ifconfig", [interfaceName, "inet", address, address, "alias"])
            configuredAddresses.insert(address)
        }
        if let ipv6 = settings.ipv6Settings {
            for (index, address) in ipv6.addresses.enumerated() {
                let prefix = ipv6.networkPrefixLengths[index].intValue
                let value = "\(address)/\(prefix)"
                guard !configuredAddresses.contains(value) else { continue }
                try run("/sbin/ifconfig", [interfaceName, "inet6", value, "alias"])
                configuredAddresses.insert(value)
            }
        }
        try run("/sbin/ifconfig", [interfaceName, "up"])
        try applyRoutes(settings)
        try applyDNS(settings.dnsSettings)
    }

    /// Re-points endpoint and `direct` routes to the current physical gateway after a network change.
    func networkDidChange() {
        guard let settings = lastSettings else { return }
        try? applyRoutes(settings)
    }

    func restore() throws {
        for route in routes {
            try? delete(route)
        }
        routes.removeAll()
        if hasDNS {
            try? restoreGlobalDNS()
            hasDNS = false
        }
        removeResolverDomains()
        lastSettings = nil
        NetworkRecovery.saveGatewayRoutes([])
        // Filter last, so nothing leaks while routes and DNS are being torn down.
        PacketFilter.shared.clearTunnel()
    }

    private func desiredRoutes(_ settings: NEPacketTunnelNetworkSettings) -> Set<RouteRecord> {
        var desired = Set<RouteRecord>()
        let interface = RouteRecord.Target.interface(interfaceName)

        for route in settings.ipv4Settings?.includedRoutes ?? [] {
            let prefix = Self.prefixLength(ofMask: route.destinationSubnetMask)
            if prefix == 0 {
                // Never replace the system default route: two /1 routes override it and survive DHCP renewals.
                desired.insert(RouteRecord(network: "0.0.0.0", prefix: 1, isIPv6: false, target: interface))
                desired.insert(RouteRecord(network: "128.0.0.0", prefix: 1, isIPv6: false, target: interface))
            } else {
                desired.insert(RouteRecord(network: route.destinationAddress, prefix: prefix, isIPv6: false, target: interface))
            }
        }

        // Without an IPv6 address on utun the kernel cannot route IPv6 into it; pf blocks that traffic instead.
        if let ipv6 = settings.ipv6Settings, !ipv6.addresses.isEmpty {
            for route in ipv6.includedRoutes ?? [] {
                let prefix = route.destinationNetworkPrefixLength.intValue
                if prefix == 0 {
                    desired.insert(RouteRecord(network: "::", prefix: 1, isIPv6: true, target: interface))
                    desired.insert(RouteRecord(network: "8000::", prefix: 1, isIPv6: true, target: interface))
                } else {
                    desired.insert(RouteRecord(network: route.destinationAddress, prefix: prefix, isIPv6: true, target: interface))
                }
            }
        }

        if let gateway = Self.defaultGateway(ipv6: false)?.gateway {
            for route in settings.ipv4Settings?.excludedRoutes ?? [] {
                let prefix = Self.prefixLength(ofMask: route.destinationSubnetMask)
                guard prefix > 0 else { continue }
                desired.insert(RouteRecord(network: route.destinationAddress, prefix: prefix, isIPv6: false, target: .gateway(gateway)))
            }
        }
        if let gateway = Self.defaultGateway(ipv6: true)?.gateway {
            for route in settings.ipv6Settings?.excludedRoutes ?? [] {
                let prefix = route.destinationNetworkPrefixLength.intValue
                guard prefix > 0 else { continue }
                desired.insert(RouteRecord(network: route.destinationAddress, prefix: prefix, isIPv6: true, target: .gateway(gateway)))
            }
        }
        return desired
    }

    private func applyRoutes(_ settings: NEPacketTunnelNetworkSettings) throws {
        let desired = desiredRoutes(settings)
        for route in routes.subtracting(desired) {
            try? delete(route)
            routes.remove(route)
        }
        for route in desired.subtracting(routes) {
            do {
                try add(route)
                routes.insert(route)
            } catch {
                // IPv6 and direct routes are best effort: pf keeps the traffic from leaking if they are missing.
                if case .interface = route.target, !route.isIPv6 {
                    throw error
                }
            }
        }
        // Gateway routes outlive the utun interface; remember them so an emergency recovery can remove them.
        NetworkRecovery.saveGatewayRoutes(routes.compactMap { route in
            guard case .gateway = route.target else { return nil }
            return ["-n", "delete"] + routeArguments(route)
        })
    }

    private func applyDNS(_ dns: NEDNSSettings?) throws {
        guard let dns = dns, !dns.servers.isEmpty else {
            if hasDNS {
                try restoreGlobalDNS()
                hasDNS = false
            }
            removeResolverDomains()
            return
        }
        let specificDomains = (dns.matchDomains?.filter { !$0.isEmpty } ?? []).sorted()
        if specificDomains.isEmpty {
            removeResolverDomains()
        } else if specificDomains != resolverDomains.sorted() {
            try applyResolverDomains(specificDomains, servers: dns.servers)
        }
        if dns.matchDomains?.contains("") == true {
            if !hasDNS {
                try applyGlobalDNS(servers: dns.servers, searchDomains: dns.searchDomains ?? [])
                hasDNS = true
            }
        } else if hasDNS {
            try restoreGlobalDNS()
            hasDNS = false
        }
    }

    private func applyGlobalDNS(servers: [String], searchDomains: [String]) throws {
        guard let service = networkServiceName else { return }
        try run("/usr/sbin/networksetup", ["-setdnsservers", service] + servers)
        if !searchDomains.isEmpty {
            try run("/usr/sbin/networksetup", ["-setsearchdomains", service] + searchDomains)
        }
    }

    private func restoreGlobalDNS() throws {
        guard let service = networkServiceName else { return }
        if let originalDNSServers = originalDNSServers, !originalDNSServers.isEmpty {
            try run("/usr/sbin/networksetup", ["-setdnsservers", service] + originalDNSServers)
        } else {
            try run("/usr/sbin/networksetup", ["-setdnsservers", service, "Empty"])
        }
        try run("/usr/sbin/networksetup", ["-setsearchdomains", service, "Empty"])
    }

    private func applyResolverDomains(_ domains: [String], servers: [String]) throws {
        removeResolverDomains()
        let directory = URL(fileURLWithPath: "/etc/resolver")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        for domain in domains {
            let url = directory.appendingPathComponent(domain)
            let text = "\(NetworkRecovery.resolverMarker)\ndomain \(domain)\nnameserver \(servers[0])\n"
            try text.write(to: url, atomically: true, encoding: .utf8)
            resolverDomains.append(domain)
        }
    }

    private func removeResolverDomains() {
        for domain in resolverDomains {
            try? FileManager.default.removeItem(at: URL(fileURLWithPath: "/etc/resolver/\(domain)"))
        }
        resolverDomains.removeAll()
    }

    private func routeArguments(_ route: RouteRecord) -> [String] {
        if route.isIPv6 {
            return ["-inet6", "-net", "\(route.network)/\(route.prefix)"]
        }
        return ["-net", route.network, "-netmask", Self.mask(ofPrefix: route.prefix)]
    }

    private func add(_ route: RouteRecord) throws {
        let target: [String]
        switch route.target {
        case .interface(let name):
            target = ["-interface", name]
        case .gateway(let gateway):
            target = [gateway]
        }
        do {
            try run("/sbin/route", ["-n", "add"] + routeArguments(route) + target)
        } catch {
            // A stale entry with the same destination (e.g. from a crashed run) is replaced in place.
            try run("/sbin/route", ["-n", "change"] + routeArguments(route) + target)
        }
    }

    private func delete(_ route: RouteRecord) throws {
        try run("/sbin/route", ["-n", "delete"] + routeArguments(route))
    }

    static func prefixLength(ofMask mask: String) -> Int {
        return mask.split(separator: ".").compactMap { UInt8($0) }.reduce(0) { $0 + $1.nonzeroBitCount }
    }

    static func mask(ofPrefix prefix: Int) -> String {
        let value: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << (32 - UInt32(prefix))
        return [24, 16, 8, 0].map { String((value >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }

    /// The physical default gateway. `route get default` cannot be used: it resolves to the utun /1 routes.
    static func defaultGateway(ipv6: Bool) -> (gateway: String, interface: String)? {
        guard let output = try? run("/usr/sbin/netstat", ["-nr", "-f", ipv6 ? "inet6" : "inet"]) else { return nil }
        return parseDefaultGateway(netstatOutput: output)
    }

    static func parseDefaultGateway(netstatOutput: String) -> (gateway: String, interface: String)? {
        var scoped: (String, String)?
        for line in netstatOutput.split(whereSeparator: { $0.isNewline }) {
            let columns = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard columns.count >= 4, columns[0] == "default" else { continue }
            let gateway = columns[1]
            let flags = columns[2]
            let interface = columns[3]
            guard !gateway.hasPrefix("link#"), !interface.hasPrefix("utun"), flags.contains("G") else { continue }
            if !flags.contains("I") {
                return (gateway, interface)
            }
            scoped = scoped ?? (gateway, interface)
        }
        return scoped
    }

    private static func readNetworkService(interface: String) -> String? {
        guard let output = try? run("/usr/sbin/networksetup", ["-listnetworkserviceorder"]) else { return nil }
        var currentService: String?
        for line in output.split(whereSeparator: { $0.isNewline }) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("("), let closing = trimmed.firstIndex(of: ")") {
                currentService = String(trimmed[trimmed.index(after: closing)...].trimmingCharacters(in: .whitespaces))
            } else if trimmed.contains("Device: \(interface))") {
                return currentService
            }
        }
        return nil
    }

    private static func readOriginalDNSServers(service: String) -> [String]? {
        guard let output = try? run("/usr/sbin/networksetup", ["-getdnsservers", service]),
              !output.contains("aren't any DNS Servers set") else { return nil }
        // A crashed run may have left the proxy address behind; never "restore" it.
        let servers = output.split(whereSeparator: { $0.isNewline }).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }.filter { !$0.isEmpty && $0 != DNSProxy.address }
        return servers.isEmpty ? nil : servers
    }
}

/// pf anchor that enforces "tunnel or explicitly direct, nothing else", plus per-application restrictions.
/// It lives under `com.apple/*`, which the system pf.conf already evaluates, so the main ruleset is never touched.
/// The ruleset is composed from independent parts so the tunnel, the lockdown and app restrictions never
/// overwrite each other.
public final class PacketFilter {
    public static let shared = PacketFilter()
    public static let anchor = "com.apple/250.AmneziaWG"
    private static let tokenPath = "/Library/Application Support/AmneziaWG/pf-token"

    struct Section: Equatable {
        var tables: [String]
        var rules: [String]
    }

    private let lock = NSRecursiveLock()
    private var token: String?
    private var tunnel: Section?
    private var isLockedDown = false
    private var appRules = [String]()
    private var loadedRuleset: String?

    func setTunnel(_ section: Section) throws {
        try update { $0.tunnel = section }
    }

    public func clearTunnel() {
        try? update { $0.tunnel = nil }
    }

    /// Fail-closed state used while the tunnel should be up but is not running.
    public func setLockdown(_ isLockedDown: Bool) throws {
        try update { $0.isLockedDown = isLockedDown }
    }

    public func setAppRules(_ rules: [String]) throws {
        try update { $0.appRules = rules }
    }

    /// Drops every rule of this anchor and every enable reference, including ones left by crashed runs.
    public func releaseAll() {
        lock.lock()
        defer { lock.unlock() }
        tunnel = nil
        isLockedDown = false
        appRules = []
        disable()
    }

    private func update(_ change: (PacketFilter) -> Void) throws {
        lock.lock()
        defer { lock.unlock() }
        change(self)
        guard let ruleset = Self.compose(tunnel: tunnel, lockdown: isLockedDown, appRules: appRules) else {
            disable()
            return
        }
        guard ruleset != loadedRuleset || token == nil else { return }
        if token == nil {
            try enable()
        }
        try run("/sbin/pfctl", ["-a", Self.anchor, "-f", "-"], standardInput: ruleset)
        loadedRuleset = ruleset
    }

    private func disable() {
        _ = try? run("/sbin/pfctl", ["-a", Self.anchor, "-F", "all"])
        for value in Set([token, Self.storedToken()].compactMap({ $0 })) {
            _ = try? run("/sbin/pfctl", ["-X", value])
        }
        token = nil
        loadedRuleset = nil
        try? FileManager.default.removeItem(atPath: Self.tokenPath)
    }

    private func enable() throws {
        let previous = Self.storedToken()
        let output = try run("/sbin/pfctl", ["-E"], includeStandardError: true)
        guard let value = output.split(whereSeparator: { $0.isNewline }).first(where: { $0.contains("Token") })?
            .split(separator: ":").last?.trimmingCharacters(in: .whitespaces), !value.isEmpty else {
            throw LocalNetworkCommandError.failed("pfctl -E did not return an enable token")
        }
        token = value
        let directory = (Self.tokenPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        try? value.write(toFile: Self.tokenPath, atomically: true, encoding: .utf8)
        // Release the reference left by a crashed run only after holding our own, so pf never switches off in between.
        if let previous = previous, previous != value {
            _ = try? run("/sbin/pfctl", ["-X", previous])
        }
    }

    private static func storedToken() -> String? {
        return (try? String(contentsOfFile: tokenPath, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static let linkRules = [
        "pass out quick inet proto udp from any port 68 to any port 67",
        "pass in quick inet proto udp from any port 67 to any port 68",
        "pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
        "pass out quick inet6 proto udp from any port 546 to any port 547",
        "pass in quick inet6 proto udp from any port 547 to any port 546"
    ]

    /// Full anchor ruleset, or `nil` when nothing has to be enforced.
    static func compose(tunnel: Section?, lockdown: Bool, appRules: [String]) -> String? {
        guard tunnel != nil || lockdown || !appRules.isEmpty else { return nil }
        var lines = tunnel?.tables ?? []
        lines.append("pass quick on lo0 all no state")
        // App restrictions come before anything that passes traffic, so they cannot be bypassed by direct rules.
        lines += appRules
        lines += linkRules
        if let tunnel = tunnel {
            lines += tunnel.rules
        } else if lockdown {
            lines += ["block return out quick all", "block drop in quick all"]
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Restricted groups can use only destinations routed to their required tunnel, only on the shared utun,
    /// and only while that tunnel has a live handshake. Longest-prefix rules match the packet router.
    public static func appRules(restrictions: [(gid: UInt32, tunnelName: String)], interfaceName: String?,
                                connectedTunnels: Set<String>, configuration: MultiTunnelConfiguration?,
                                dynamicRoutes: [String: RoutingDestination]) -> [String] {
        var candidates = [(network: IPAddressRange, destination: RoutingDestination,
                           priority: Int, isExplicit: Bool, order: Int)]()
        if let configuration = configuration {
            for (index, rule) in configuration.routing.networkRules.enumerated() {
                candidates.append((rule.network, rule.destination, rule.priority, true, index))
            }
            var order = configuration.routing.networkRules.count
            for (tunnelID, tunnel) in configuration.tunnels {
                for peer in tunnel.peers {
                    for network in peer.allowedIPs {
                        candidates.append((network, .tunnel(tunnelID), Int.min, false, order))
                        order += 1
                    }
                }
            }
        }
        for (index, key) in dynamicRoutes.keys.sorted().enumerated() {
            guard let destination = dynamicRoutes[key], let network = IPAddressRange(from: key) else { continue }
            candidates.append((network, destination, Int.max, true, Int.max - dynamicRoutes.count + index))
        }
        let sortedCandidates = candidates.sorted { lhs, rhs in
            if lhs.network.networkPrefixLength != rhs.network.networkPrefixLength {
                return lhs.network.networkPrefixLength > rhs.network.networkPrefixLength
            }
            if lhs.priority != rhs.priority {
                return lhs.priority > rhs.priority
            }
            if lhs.isExplicit != rhs.isExplicit {
                return lhs.isExplicit && !rhs.isExplicit
            }
            return lhs.order < rhs.order
        }

        var lines = [String]()
        for gid in Set(restrictions.map({ $0.gid })).sorted() {
            let tunnels = Set(restrictions.filter { $0.gid == gid }.map { $0.tunnelName })
            guard let interfaceName = interfaceName, let configuration = configuration,
                  !tunnels.isDisjoint(with: connectedTunnels) else {
                lines.append("block return out quick proto { tcp udp } group \(gid)")
                continue
            }

            lines.append("block return out quick on ! \(interfaceName) proto { tcp udp } group \(gid)")
            lines.append("pass out quick on \(interfaceName) proto { tcp udp } to \(DNSProxy.address)/32 group \(gid) no state")
            var seen = Set<String>()
            for candidate in sortedCandidates {
                let network = candidate.network.stringRepresentation
                guard seen.insert(network).inserted else { continue }
                let isAllowed: Bool
                switch candidate.destination {
                case .direct:
                    isAllowed = false
                case .tunnel(let tunnelID):
                    isAllowed = tunnels.contains(tunnelID)
                }
                if isAllowed {
                    lines.append("pass out quick on \(interfaceName) proto { tcp udp } to \(network) group \(gid) no state")
                } else {
                    lines.append("block return out quick on \(interfaceName) proto { tcp udp } to \(network) group \(gid)")
                }
            }
            var defaultIsAllowed = false
            if case .tunnel(let tunnelID) = configuration.routing.defaultDestination {
                defaultIsAllowed = tunnels.contains(tunnelID)
            }
            if !defaultIsAllowed {
                lines.append("block return out quick on \(interfaceName) proto { tcp udp } group \(gid)")
            }
        }
        return lines
    }

    static func tunnelSection(for settings: NEPacketTunnelNetworkSettings, interfaceName: String) -> Section {
        var direct = [String]()
        var tunnel = [String]()
        var tunnelsEverything = false
        for route in settings.ipv4Settings?.excludedRoutes ?? [] {
            direct.append("\(route.destinationAddress)/\(LocalNetworkSettingsApplier.prefixLength(ofMask: route.destinationSubnetMask))")
        }
        for route in settings.ipv6Settings?.excludedRoutes ?? [] {
            direct.append("\(route.destinationAddress)/\(route.destinationNetworkPrefixLength.intValue)")
        }
        for route in settings.ipv4Settings?.includedRoutes ?? [] {
            let prefix = LocalNetworkSettingsApplier.prefixLength(ofMask: route.destinationSubnetMask)
            tunnelsEverything = tunnelsEverything || prefix == 0
            tunnel.append("\(route.destinationAddress)/\(prefix)")
        }
        for route in settings.ipv6Settings?.includedRoutes ?? [] {
            let prefix = route.destinationNetworkPrefixLength.intValue
            tunnelsEverything = tunnelsEverything || prefix == 0
            tunnel.append("\(route.destinationAddress)/\(prefix)")
        }
        return tunnelSection(interfaceName: interfaceName, direct: direct, tunnel: tunnel, tunnelsEverything: tunnelsEverything)
    }

    static func tunnelSection(interfaceName: String, direct: [String], tunnel: [String], tunnelsEverything: Bool) -> Section {
        var tables = [table("awg_direct", direct)]
        if !tunnelsEverything {
            tables.append(table("awg_tunnel", tunnel))
        }
        var rules = ["pass quick on \(interfaceName) all no state", "pass out quick to <awg_direct> flags any keep state"]
        if tunnelsEverything {
            // Default route is a tunnel: anything that is not explicitly direct may only leave through utun.
            rules += ["block return out quick all", "block drop in quick all"]
        } else {
            // Default route is direct: whatever is assigned to a tunnel must never fall back to a physical interface.
            rules.append("block return out quick to <awg_tunnel>")
        }
        return Section(tables: tables, rules: rules)
    }

    private static func table(_ name: String, _ entries: [String]) -> String {
        let unique = Array(Set(entries)).sorted()
        return unique.isEmpty ? "table <\(name)> persist" : "table <\(name)> persist { \(unique.joined(separator: ", ")) }"
    }
}

/// Emergency cleanup of everything the tunnel changes in the system. Works without a running tunnel, so it can
/// repair the network after a crash or a hung daemon.
public enum NetworkRecovery {
    static let resolverMarker = "# AmneziaWG"
    private static let routesPath = "/Library/Application Support/AmneziaWG/gateway-routes.json"

    static func saveGatewayRoutes(_ commands: [[String]]) {
        if commands.isEmpty {
            try? FileManager.default.removeItem(atPath: routesPath)
            return
        }
        let directory = (routesPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(commands) {
            try? data.write(to: URL(fileURLWithPath: routesPath), options: .atomic)
        }
    }

    /// Removes routes, DNS overrides and resolver files left by the tunnel. pf is handled by the caller, because
    /// app restrictions may have to stay in place.
    public static func restoreSystemNetwork() {
        if let data = FileManager.default.contents(atPath: routesPath),
           let commands = try? JSONDecoder().decode([[String]].self, from: data) {
            for arguments in commands {
                _ = try? run("/sbin/route", arguments)
            }
        }
        try? FileManager.default.removeItem(atPath: routesPath)

        for (network, prefix) in [("0.0.0.0", 1), ("128.0.0.0", 1)] {
            if (try? run("/sbin/route", ["-n", "get", "-net", network, "-netmask", LocalNetworkSettingsApplier.mask(ofPrefix: prefix)]))?
                .contains("interface: utun") == true {
                _ = try? run("/sbin/route", ["-n", "delete", "-net", network, "-netmask", LocalNetworkSettingsApplier.mask(ofPrefix: prefix)])
            }
        }
        // Older builds replaced the default route itself.
        if (try? run("/sbin/route", ["-n", "get", "default"]))?.contains("interface: utun") == true,
           let gateway = LocalNetworkSettingsApplier.defaultGateway(ipv6: false)?.gateway {
            _ = try? run("/sbin/route", ["-n", "change", "default", gateway])
        }

        if let services = try? run("/usr/sbin/networksetup", ["-listallnetworkservices"]) {
            for line in services.split(whereSeparator: { $0.isNewline }).dropFirst() {
                let service = line.hasPrefix("*") ? String(line.dropFirst()) : String(line)
                guard let dns = try? run("/usr/sbin/networksetup", ["-getdnsservers", service]),
                      dns.split(whereSeparator: { $0.isNewline }).contains(where: { $0 == Substring(DNSProxy.address) }) else { continue }
                _ = try? run("/usr/sbin/networksetup", ["-setdnsservers", service, "Empty"])
                _ = try? run("/usr/sbin/networksetup", ["-setsearchdomains", service, "Empty"])
            }
        }

        let resolverDirectory = URL(fileURLWithPath: "/etc/resolver")
        for file in (try? FileManager.default.contentsOfDirectory(at: resolverDirectory, includingPropertiesForKeys: nil)) ?? [] {
            if let text = try? String(contentsOf: file, encoding: .utf8), text.hasPrefix(resolverMarker) {
                try? FileManager.default.removeItem(at: file)
            }
        }
        _ = try? run("/usr/bin/dscacheutil", ["-flushcache"])
        _ = try? run("/usr/bin/killall", ["-HUP", "mDNSResponder"])
    }
}

enum LocalNetworkCommandError: Error {
    case failed(String)
}

@discardableResult
private func run(_ executable: String, _ arguments: [String], standardInput: String? = nil,
                 includeStandardError: Bool = false) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    let output = Pipe()
    let errors = Pipe()
    process.standardOutput = output
    process.standardError = errors
    let input = standardInput.map { _ in Pipe() }
    if let input = input {
        process.standardInput = input
    }
    try process.run()
    if let input = input, let standardInput = standardInput {
        input.fileHandleForWriting.write(Data(standardInput.utf8))
        input.fileHandleForWriting.closeFile()
    }
    let outputData = output.fileHandleForReading.readDataToEndOfFile()
    let errorData = errors.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    let outputText = String(data: outputData, encoding: .utf8) ?? ""
    let errorText = String(data: errorData, encoding: .utf8) ?? ""
    guard process.terminationStatus == 0 else {
        throw LocalNetworkCommandError.failed("\(executable) \(arguments.joined(separator: " ")): \(errorText)")
    }
    return includeStandardError ? outputText + "\n" + errorText : outputText
}
