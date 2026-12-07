// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import NetworkExtension

enum PacketTunnelProviderError: String, Error {
    case savedProtocolConfigurationIsInvalid
    case dnsResolutionFailure
    case couldNotStartBackend
    case couldNotDetermineFileDescriptor
    case couldNotSetNetworkSettings
}

extension NETunnelProviderProtocol {
    private static let multiTunnelMarkerKey = "IsMultiTunnel"
    private static let multiTunnelReferencesKey = "MultiTunnelReferences"
    private static let multiTunnelRoutingKey = "MultiTunnelRouting"

    convenience init?(multiTunnelConfiguration: MultiTunnelConfiguration,
                      primaryTunnelID: String,
                      called name: String,
                      previouslyFrom old: NEVPNProtocol? = nil) {
        self.init()
        guard let appId = Bundle.main.bundleIdentifier,
              multiTunnelConfiguration.tunnels[primaryTunnelID] != nil,
              let routing = try? JSONEncoder().encode(multiTunnelConfiguration.routing) else { return nil }

        let oldProtocol = old as? NETunnelProviderProtocol
        let oldReferences = oldProtocol?.providerConfiguration?[Self.multiTunnelReferencesKey] as? [String: Data]
        var references = [String: Data]()
        for (tunnelID, tunnel) in multiTunnelConfiguration.tunnels {
            let oldReference = tunnelID == primaryTunnelID ? old?.passwordReference : oldReferences?[tunnelID]
            guard let reference = Keychain.makeReference(containing: tunnel.asWgQuickConfig(),
                                                         called: "\(name).\(tunnelID)",
                                                         previouslyReferencedBy: oldReference) else {
                references.values.forEach { Keychain.deleteReference(called: $0) }
                return nil
            }
            references[tunnelID] = reference
        }
        guard let primaryReference = references[primaryTunnelID] else { return nil }
        passwordReference = primaryReference
        providerBundleIdentifier = "\(appId).network-extension"
        serverAddress = "Multiple tunnels"
        providerConfiguration = [
            Self.multiTunnelMarkerKey: true,
            Self.multiTunnelReferencesKey: references,
            Self.multiTunnelRoutingKey: routing
        ]
        #if os(macOS)
        providerConfiguration?["UID"] = getuid()
        #endif
    }

    convenience init?(tunnelConfiguration: TunnelConfiguration, previouslyFrom old: NEVPNProtocol? = nil) {
        self.init()

        guard let name = tunnelConfiguration.name else { return nil }
        guard let appId = Bundle.main.bundleIdentifier else { return nil }
        providerBundleIdentifier = "\(appId).network-extension"
        passwordReference = Keychain.makeReference(containing: tunnelConfiguration.asWgQuickConfig(), called: name, previouslyReferencedBy: old?.passwordReference)
        if passwordReference == nil {
            return nil
        }
        #if os(macOS)
        providerConfiguration = ["UID": getuid()]
        #endif

        let endpoints = tunnelConfiguration.peers.compactMap { $0.endpoint }
        if endpoints.count == 1 {
            serverAddress = endpoints[0].stringRepresentation
        } else if endpoints.isEmpty {
            serverAddress = "Unspecified"
        } else {
            serverAddress = "Multiple endpoints"
        }
    }

    func asTunnelConfiguration(called name: String? = nil) -> TunnelConfiguration? {
        if let passwordReference = passwordReference,
            let config = Keychain.openReference(called: passwordReference) {
            return try? TunnelConfiguration(fromWgQuickConfig: config, called: name)
        }
        if let oldConfig = providerConfiguration?["WgQuickConfig"] as? String {
            return try? TunnelConfiguration(fromWgQuickConfig: oldConfig, called: name)
        }
        return nil
    }

    func asMultiTunnelConfiguration() -> MultiTunnelConfiguration? {
        guard providerConfiguration?[Self.multiTunnelMarkerKey] as? Bool == true,
              let references = providerConfiguration?[Self.multiTunnelReferencesKey] as? [String: Data],
              let routingData = providerConfiguration?[Self.multiTunnelRoutingKey] as? Data,
              let routing = try? JSONDecoder().decode(MultiTunnelRoutingConfiguration.self, from: routingData) else {
            return nil
        }
        var tunnels = [String: TunnelConfiguration]()
        for (tunnelID, reference) in references {
            guard let config = Keychain.openReference(called: reference),
                  let tunnel = try? TunnelConfiguration(fromWgQuickConfig: config, called: tunnelID) else {
                return nil
            }
            tunnels[tunnelID] = tunnel
        }
        return try? MultiTunnelConfiguration(tunnels: tunnels, routing: routing)
    }

    var multiTunnelPrimaryID: String? {
        let references = providerConfiguration?[Self.multiTunnelReferencesKey] as? [String: Data]
        return references?.first { $0.value == passwordReference }?.key
    }

    var allConfigurationReferences: [Data] {
        let additional = providerConfiguration?[Self.multiTunnelReferencesKey] as? [String: Data]
        return Array(Set(([passwordReference] + (additional?.values.map { $0 } ?? [])).compactMap { $0 }))
    }

    func destroyConfigurationReference() {
        allConfigurationReferences.forEach { Keychain.deleteReference(called: $0) }
    }

    func verifyConfigurationReference() -> Bool {
        let references = allConfigurationReferences
        return !references.isEmpty && references.allSatisfy { Keychain.verifyReference(called: $0) }
    }

    @discardableResult
    func migrateConfigurationIfNeeded(called name: String) -> Bool {
        /* This is how we did things before we switched to putting items
         * in the keychain. But it's still useful to keep the migration
         * around so that .mobileconfig files are easier.
         */
        if let oldConfig = providerConfiguration?["WgQuickConfig"] as? String {
            #if os(macOS)
            providerConfiguration = ["UID": getuid()]
            #elseif os(iOS)
            providerConfiguration = nil
            #else
            #error("Unimplemented")
            #endif
            guard passwordReference == nil else { return true }
            wg_log(.info, message: "Migrating tunnel configuration '\(name)'")
            passwordReference = Keychain.makeReference(containing: oldConfig, called: name)
            return true
        }
        #if os(macOS)
        if passwordReference != nil && providerConfiguration?["UID"] == nil && verifyConfigurationReference() {
            providerConfiguration = providerConfiguration ?? [:]
            providerConfiguration?["UID"] = getuid()
            return true
        }
        #elseif os(iOS)
        /* Update the stored reference from the old iOS 14 one to the canonical iOS 15 one.
         * The iOS 14 ones are 96 bits, while the iOS 15 ones are 160 bits. We do this so
         * that we can have fast set exclusion in deleteReferences safely. */
        if passwordReference != nil && passwordReference!.count == 12 {
            var result: CFTypeRef?
            let ret = SecItemCopyMatching([kSecValuePersistentRef: passwordReference!,
                                           kSecReturnPersistentRef: true] as CFDictionary,
                                           &result)
            if ret != errSecSuccess || result == nil {
                return false
            }
            guard let newReference = result as? Data else { return false }
            if !newReference.elementsEqual(passwordReference!) {
                wg_log(.info, message: "Migrating iOS 14-style keychain reference to iOS 15-style keychain reference for '\(name)'")
                passwordReference = newReference
                return true
            }
        }
        #endif
        return false
    }
}
