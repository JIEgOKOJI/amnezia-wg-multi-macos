// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Network
import NetworkExtension

#if SWIFT_PACKAGE
import WireGuardKitGo
import WireGuardKitC
#endif

public final class MultiWireGuardAdapter {
    public typealias LogHandler = (WireGuardLogLevel, String) -> Void

    private enum State {
        case stopped
        case started
    }

    private let packetTransport: MultiTunnelPacketTransport
    private let logHandler: LogHandler
    private let workQueue = DispatchQueue(label: "MultiWireGuardAdapterWorkQueue")
    private var state = State.stopped
    private var handles = [String: Int32]()
    private var sourceTranslations = [String: IPAddress]()
    private var activeConfiguration: MultiTunnelConfiguration?
    private var settingsGenerator: MultiTunnelSettingsGenerator?
    private var router: MultiTunnelPacketRouter?
    private var dnsProxy: DNSProxy?
    private var networkMonitor: NWPathMonitor?
    private var settingsUpdateWorkItem: DispatchWorkItem?

    public convenience init(with packetTunnelProvider: NEPacketTunnelProvider, logHandler: @escaping LogHandler) {
        self.init(packetTransport: packetTunnelProvider, logHandler: logHandler)
    }

    public init(packetTransport: MultiTunnelPacketTransport, logHandler: @escaping LogHandler) {
        self.packetTransport = packetTransport
        self.logHandler = logHandler
        setupLogHandler()
    }

    deinit {
        wgSetLogger(nil, nil)
        networkMonitor?.cancel()
        for handle in handles.values {
            wgTurnOff(handle)
        }
    }

    public func start(configuration: MultiTunnelConfiguration,
                      completionHandler: @escaping (WireGuardAdapterError?) -> Void) {
        workQueue.async {
            guard case .stopped = self.state else {
                completionHandler(.invalidState)
                return
            }
            do {
                let routedConfiguration = try configuration.addingRoutingAllowedIPs()
                self.activeConfiguration = routedConfiguration
                var generators = [String: PacketTunnelSettingsGenerator]()
                for (tunnelID, tunnel) in routedConfiguration.tunnels {
                    let endpoints = try self.resolvePeers(for: tunnel)
                    generators[tunnelID] = PacketTunnelSettingsGenerator(tunnelConfiguration: tunnel,
                                                                          resolvedEndpoints: endpoints)
                }
                // Never treat our own proxy as an upstream (a crashed run may have left it as the system resolver).
                let directServers = SystemDNSResolver.servers().filter { $0.stringRepresentation != DNSProxy.address }
                let settingsGenerator = MultiTunnelSettingsGenerator(configuration: routedConfiguration, generators: generators,
                                                                     directDNSServers: directServers)
                self.settingsGenerator = settingsGenerator
                self.router = MultiTunnelPacketRouter(configuration: routedConfiguration)
                self.dnsProxy = DNSProxy(configuration: routedConfiguration,
                                         directServers: directServers,
                                         queue: self.workQueue,
                                         sendPacket: { [weak self] packet in
                                             self?.didReceiveProxiedDNSPacket(packet)
                                         },
                                         sendTunnelPacket: { [weak self] tunnelID, packet in
                                             self?.sendPacketToTunnel(packet, tunnelID: tunnelID)
                                         })
                try self.setNetworkSettings(settingsGenerator.generateNetworkSettings())

                let context = Unmanaged.passUnretained(self).toOpaque()
                for tunnelID in routedConfiguration.tunnels.keys.sorted() {
                    guard let wgConfig = settingsGenerator.uapiConfiguration(for: tunnelID) else { continue }
                    let handle = wgTurnOnVirtual(wgConfig, Self.packetCallback, context)
                    guard handle >= 0 else {
                        throw WireGuardAdapterError.startWireGuardBackend(handle)
                    }
                    self.handles[tunnelID] = handle
                    #if os(iOS)
                    wgDisableSomeRoamingForBrokenMobileSemantics(handle)
                    #endif
                }

                self.state = .started
                self.startNetworkMonitor()
                self.readPackets()
                completionHandler(nil)
            } catch let error as WireGuardAdapterError {
                self.stopBackends()
                self.settingsGenerator = nil
                self.activeConfiguration = nil
                self.sourceTranslations.removeAll()
                self.router = nil
                self.dnsProxy?.cancel()
                self.dnsProxy = nil
                completionHandler(error)
            } catch {
                self.stopBackends()
                self.settingsGenerator = nil
                self.activeConfiguration = nil
                self.sourceTranslations.removeAll()
                self.router = nil
                self.dnsProxy?.cancel()
                self.dnsProxy = nil
                completionHandler(.invalidConfiguration(error))
            }
        }
    }

    public func stop(completionHandler: @escaping (WireGuardAdapterError?) -> Void) {
        workQueue.async {
            guard case .started = self.state else {
                completionHandler(.invalidState)
                return
            }
            self.state = .stopped
            self.settingsUpdateWorkItem?.cancel()
            self.settingsUpdateWorkItem = nil
            self.networkMonitor?.cancel()
            self.networkMonitor = nil
            self.stopBackends()
            self.settingsGenerator = nil
            self.activeConfiguration = nil
            self.sourceTranslations.removeAll()
            self.router = nil
            self.dnsProxy?.cancel()
            self.dnsProxy = nil
            completionHandler(nil)
        }
    }

    public func getRuntimeConfigurations(completionHandler: @escaping ([String: String]) -> Void) {
        workQueue.async {
            var configurations = [String: String]()
            for (tunnelID, handle) in self.handles {
                if let value = wgGetConfig(handle) {
                    configurations[tunnelID] = String(cString: value)
                    free(value)
                }
            }
            completionHandler(configurations)
        }
    }

    public func getDynamicRoutes(completionHandler: @escaping ([String: RoutingDestination]) -> Void) {
        workQueue.async {
            var result = [String: RoutingDestination]()
            for route in self.router?.activeRoutes() ?? [] {
                let prefixLength: UInt8 = route.address is IPv4Address ? 32 : 128
                let network = IPAddressRange(address: route.address, networkPrefixLength: prefixLength)
                result[network.stringRepresentation] = route.destination
            }
            completionHandler(result)
        }
    }

    /// Keeps handshakes live without traffic so per-tunnel status and app restrictions reflect connectivity.
    public func ensurePersistentKeepalive(seconds: UInt16, forTunnels tunnelIDs: Set<String>) {
        workQueue.async {
            for tunnelID in tunnelIDs {
                guard let handle = self.handles[tunnelID], let tunnel = self.activeConfiguration?.tunnels[tunnelID] else { continue }
                for peer in tunnel.peers where peer.persistentKeepAlive == nil || peer.persistentKeepAlive == "0" {
                    let update = "public_key=\(peer.publicKey.hexKey)\npersistent_keepalive_interval=\(seconds)\n"
                    if wgSetConfig(handle, update) != 0 {
                        self.logHandler(.error, "Failed to enable keepalive for \(tunnelID)")
                    }
                }
            }
        }
    }

    /// Tunnels with a WireGuard handshake younger than `maximumAge` seconds.
    public func connectedTunnels(maximumAge: TimeInterval = 180, completionHandler: @escaping (Set<String>) -> Void) {
        getRuntimeConfigurations { configurations in
            let now = Date().timeIntervalSince1970
            var connected = Set<String>()
            for (tunnelID, configuration) in configurations {
                let isFresh = configuration.split(whereSeparator: { $0.isNewline }).contains { line in
                    guard line.hasPrefix("last_handshake_time_sec="),
                          let seconds = TimeInterval(line.dropFirst("last_handshake_time_sec=".count)), seconds > 0 else {
                        return false
                    }
                    return now - seconds < maximumAge
                }
                if isFresh {
                    connected.insert(tunnelID)
                }
            }
            completionHandler(connected)
        }
    }

    private func resolvePeers(for tunnel: TunnelConfiguration) throws -> [Endpoint?] {
        let results = DNSResolver.resolveSync(endpoints: tunnel.peers.map { $0.endpoint })
        let errors = results.compactMap { result -> DNSResolutionError? in
            if case .failure(let error) = result {
                return error
            }
            return nil
        }
        guard errors.isEmpty else {
            throw WireGuardAdapterError.dnsResolution(errors)
        }
        return results.map { result -> Endpoint? in
            if case .some(.success(let endpoint)) = result {
                return endpoint
            }
            return nil
        }
    }

    private func setupLogHandler() {
        let context = Unmanaged.passUnretained(self).toOpaque()
        wgSetLogger(context) { context, logLevel, message in
            guard let context = context, let message = message else { return }
            let adapter = Unmanaged<MultiWireGuardAdapter>.fromOpaque(context).takeUnretainedValue()
            let text = String(cString: message).trimmingCharacters(in: .newlines)
            adapter.logHandler(WireGuardLogLevel(rawValue: logLevel) ?? .verbose, text)
        }
    }

    private func readPackets() {
        packetTransport.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            self.workQueue.async {
                guard case .started = self.state else { return }
                for packet in packets {
                    self.routePacketFromSystem(packet)
                }
                self.readPackets()
            }
        }
    }

    private func routePacketFromSystem(_ packet: Data) {
        if dnsProxy?.handleQuery(packet) == true {
            return
        }
        guard let router = router else { return }
        switch router.destination(for: packet) {
        case .direct:
            logHandler(.verbose, "Dropping a direct packet delivered to the packet tunnel")
        case .tunnel(let tunnelID):
            sendPacketToTunnel(packet, tunnelID: tunnelID)
        }
    }

    private func sendPacketToTunnel(_ packet: Data, tunnelID: String) {
        guard let handle = handles[tunnelID] else { return }
        let preparedPacket = preparePacketForTunnel(packet, tunnelID: tunnelID)
        let result = preparedPacket.withUnsafeBytes { bytes -> Int32 in
            guard let baseAddress = bytes.baseAddress else { return -1 }
            return wgWritePacket(handle, baseAddress, Int32(preparedPacket.count))
        }
        if result < 0 {
            logHandler(.error, "Failed to write a packet to tunnel \(tunnelID)")
        }
    }

    private func preparePacketForTunnel(_ packet: Data, tunnelID: String) -> Data {
        let ipPacket = IPPacket(data: packet)
        guard let originalSource = ipPacket.sourceAddress,
              let preferredSource = activeConfiguration?.tunnels[tunnelID]?.interface.addresses.first(where: {
                  $0.address.rawValue.count == originalSource.rawValue.count
              })?.address,
              originalSource.rawValue != preferredSource.rawValue else { return packet }
        sourceTranslations["\(tunnelID)|\(preferredSource)"] = originalSource
        return ipPacket.replacing(source: preferredSource, destination: nil)
    }

    private func restorePacketFromBackend(_ packet: Data, handle: Int32) -> Data {
        guard let tunnelID = handles.first(where: { $0.value == handle })?.key,
              let destination = IPPacket(data: packet).destinationAddress,
              let originalSource = sourceTranslations["\(tunnelID)|\(destination)"] else { return packet }
        return IPPacket(data: packet).replacing(source: nil, destination: originalSource)
    }

    private func didReceivePacketFromBackend(_ packet: Data, handle: Int32) {
        workQueue.async {
            guard case .started = self.state else { return }
            let packet = self.restorePacketFromBackend(packet, handle: handle)
            // Only answers to queries the proxy itself sent may create domain routes. Arbitrary port-53 packets
            // from a tunnel are passed through untouched, so a tunnel cannot hijack another tunnel's traffic.
            if self.dnsProxy?.handleUpstreamResponse(packet) == true {
                return
            }
            self.writePacketToSystem(packet)
        }
    }

    private func didReceiveProxiedDNSPacket(_ packet: Data) {
        guard case .started = state else { return }
        if router?.observeDNSResponse(in: packet) == true && !scheduleNetworkSettingsUpdate() {
            return
        }
        writePacketToSystem(packet)
    }

    private func writePacketToSystem(_ packet: Data) {
        guard let first = packet.first else { return }
        let protocolFamily: NSNumber
        switch first >> 4 {
        case 4:
            protocolFamily = NSNumber(value: AF_INET)
        case 6:
            protocolFamily = NSNumber(value: AF_INET6)
        default:
            return
        }
        packetTransport.writePackets([packet], withProtocols: [protocolFamily])
    }

    @discardableResult
    private func scheduleNetworkSettingsUpdate() -> Bool {
        settingsUpdateWorkItem?.cancel()
        guard case .started = state, let generator = settingsGenerator, let router = router else { return false }
        let routes = router.activeRoutes()
        guard ensureDynamicRoutesAllowed(routes) else { return false }
        do {
            try setNetworkSettings(generator.generateNetworkSettings(dynamicRoutes: routes))
        } catch {
            logHandler(.error, "Failed to update domain routes: \(error.localizedDescription)")
            return false
        }
        guard let nextExpiration = routes.map({ $0.expiresAt }).min() else { return true }
        let workItem = DispatchWorkItem { [weak self] in
            self?.scheduleNetworkSettingsUpdate()
        }
        settingsUpdateWorkItem = workItem
        workQueue.asyncAfter(deadline: .now() + max(0.01, nextExpiration.timeIntervalSinceNow), execute: workItem)
        return true
    }

    private func ensureDynamicRoutesAllowed(_ routes: [MultiTunnelPacketRouter.DynamicRoute]) -> Bool {
        for route in routes {
            guard case .tunnel(let tunnelID) = route.destination,
                  let tunnel = activeConfiguration?.tunnels[tunnelID],
                  let handle = handles[tunnelID] else { continue }
            let prefixLength: UInt8 = route.address is IPv4Address ? 32 : 128
            let network = IPAddressRange(address: route.address, networkPrefixLength: prefixLength)
            let isCovered = tunnel.peers.contains { peer in
                peer.allowedIPs.contains { $0.networkPrefixLength <= prefixLength && $0.contains(route.address) }
            }
            if isCovered {
                continue
            }
            guard tunnel.peers.count == 1 else {
                logHandler(.error, "Cannot route \(network.stringRepresentation) through \(tunnelID): no unique WireGuard peer")
                return false
            }
            let peer = tunnel.peers[0]
            let update = "public_key=\(peer.publicKey.hexKey)\nallowed_ip=\(network.stringRepresentation)\n"
            guard wgSetConfig(handle, update) == 0 else {
                logHandler(.error, "Failed to add \(network.stringRepresentation) to AllowedIPs of \(tunnelID)")
                return false
            }
            activeConfiguration?.tunnels[tunnelID]?.peers[0].allowedIPs.append(network)
        }
        return true
    }

    private func startNetworkMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            self.workQueue.async {
                let directInterface = path.availableInterfaces.first { interface in
                    interface.type == .wifi || interface.type == .cellular || interface.type == .wiredEthernet
                }
                self.dnsProxy?.updateDirectInterface(directInterface)
                if case .started = self.state {
                    self.packetTransport.networkPathDidChange()
                }
                for handle in self.handles.values {
                    #if os(macOS)
                    wgBumpSockets(handle)
                    #elseif os(iOS)
                    wgDisableSomeRoamingForBrokenMobileSemantics(handle)
                    #endif
                }
            }
        }
        monitor.start(queue: workQueue)
        networkMonitor = monitor
    }

    private func stopBackends() {
        for handle in handles.values {
            wgTurnOff(handle)
        }
        handles.removeAll()
    }

    private func setNetworkSettings(_ networkSettings: NEPacketTunnelNetworkSettings) throws {
        let condition = NSCondition()
        var isFinished = false
        var systemError: Error?
        packetTransport.setTunnelNetworkSettings(networkSettings) { error in
            condition.lock()
            systemError = error
            isFinished = true
            condition.signal()
            condition.unlock()
        }
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(30)
        while !isFinished {
            if !condition.wait(until: deadline) {
                break
            }
        }
        guard isFinished else {
            // Treat as failure: callers must not release DNS answers or report success before routes exist.
            throw WireGuardAdapterError.setNetworkSettings(MultiTunnelConfigurationError.networkSettingsTimeout)
        }
        if let systemError = systemError {
            throw WireGuardAdapterError.setNetworkSettings(systemError)
        }
    }

    private static let packetCallback: wg_packet_callback_t = { handle, packet, length, context in
        guard let packet = packet, let context = context, length > 0 else { return }
        let adapter = Unmanaged<MultiWireGuardAdapter>.fromOpaque(context).takeUnretainedValue()
        adapter.didReceivePacketFromBackend(Data(bytes: packet, count: Int(length)), handle: handle)
    }
}
