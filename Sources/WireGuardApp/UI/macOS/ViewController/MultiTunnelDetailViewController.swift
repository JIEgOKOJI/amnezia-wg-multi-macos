// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Cocoa

final class MultiTunnelDetailViewController: NSViewController {
    private let tunnelsManager: TunnelsManager
    private let tunnel: TunnelContainer
    private let stack = NSStackView()
    private let toggleButton = NSButton()
    private let editButton = NSButton()
    private var statusLabels = [String: NSTextField]()
    private var statusToken: AnyObject?
    private var connectedToken: AnyObject?
    private var timer: Timer?

    init(tunnelsManager: TunnelsManager, tunnel: TunnelContainer) {
        self.tunnelsManager = tunnelsManager
        self.tunnel = tunnel
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)

        let title = NSTextField(labelWithString: tunnel.name)
        title.font = NSFont.boldSystemFont(ofSize: 20)
        stack.addArrangedSubview(title)

        let controls = NSStackView()
        controls.orientation = .horizontal
        controls.spacing = 12
        toggleButton.target = self
        toggleButton.action = #selector(toggle)
        toggleButton.bezelStyle = .rounded
        editButton.title = tr("macButtonEdit")
        editButton.target = self
        editButton.action = #selector(edit)
        editButton.bezelStyle = .rounded
        controls.addArrangedSubview(toggleButton)
        controls.addArrangedSubview(editButton)
        stack.addArrangedSubview(controls)

        guard let configuration = tunnel.multiTunnelConfiguration else {
            stack.addArrangedSubview(NSTextField(labelWithString: tr("routingProfileInvalidTitle")))
            finishLoading()
            return
        }

        for id in configuration.tunnels.keys.sorted() {
            guard let tunnelConfiguration = configuration.tunnels[id] else { continue }
            let box = NSBox()
            box.title = id
            let content = NSStackView()
            content.orientation = .vertical
            content.alignment = .leading
            content.spacing = 5
            content.edgeInsets = NSEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
            let status = NSTextField(labelWithString: "")
            statusLabels[id] = status
            content.addArrangedSubview(status)
            addRow(tr("tunnelInterfaceAddresses"),
                   tunnelConfiguration.interface.addresses.map { $0.stringRepresentation }.joined(separator: ", "), to: content)
            addRow(tr("tunnelInterfaceDNS"),
                   tunnelConfiguration.interface.dns.map { $0.stringRepresentation }.joined(separator: ", "), to: content)
            if let mtu = tunnelConfiguration.interface.mtu {
                addRow(tr("tunnelInterfaceMTU"), String(mtu), to: content)
            }
            for (index, peer) in tunnelConfiguration.peers.enumerated() {
                addRow("\(tr("tunnelPeerEndpoint")) #\(index + 1)", peer.endpoint?.stringRepresentation ?? "", to: content)
                addRow(tr("tunnelPeerAllowedIPs"), peer.allowedIPs.map { $0.stringRepresentation }.joined(separator: ", "), to: content)
            }
            box.contentView = content
            stack.addArrangedSubview(box)
            box.translatesAutoresizingMaskIntoConstraints = false
            box.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }

        let routingBox = NSBox()
        routingBox.title = tr("routingProfileTitle")
        let routing = NSStackView()
        routing.orientation = .vertical
        routing.alignment = .leading
        routing.spacing = 5
        routing.edgeInsets = NSEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
        let rules = configuration.routing
        addRow(tr("routingProfileDefaultRoute"), destination(rules.defaultDestination), to: routing)
        addRow(tr("routingProfileDefaultDNS"),
               rules.defaultDNSServers.joined(separator: ", ") + " @ " + destination(rules.defaultDNSDestination), to: routing)
        addRow(tr("routingProfileNetworks"), RoutingRuleText.networks(rules.networkRules), to: routing)
        addRow(tr("routingProfileDomains"), RoutingRuleText.domains(rules.domainRules), to: routing)
        addRow(tr("routingProfileDNS"), RoutingRuleText.dns(rules.dnsRules), to: routing)
        routingBox.contentView = routing
        stack.addArrangedSubview(routingBox)
        routingBox.translatesAutoresizingMaskIntoConstraints = false
        routingBox.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        finishLoading()
    }

    private func finishLoading() {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = stack
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: scroll.contentView.trailingAnchor),
            scroll.widthAnchor.constraint(greaterThanOrEqualToConstant: 540),
            scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 420)
        ])
        view = scroll
        updateStatus()
        statusToken = tunnel.observe(\.status) { [weak self] _, _ in self?.updateStatus() }
        connectedToken = tunnel.observe(\.connectedTunnelNames) { [weak self] _, _ in self?.updateStatus() }
    }

    private func addRow(_ key: String, _ value: String, to stack: NSStackView) {
        guard !value.isEmpty else { return }
        let label = NSTextField(wrappingLabelWithString: "\(key): \(value)")
        label.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        label.lineBreakMode = .byWordWrapping
        label.setContentCompressionResistancePriority(.required, for: .vertical)
        stack.addArrangedSubview(label)
        label.translatesAutoresizingMaskIntoConstraints = false
        label.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }

    private func destination(_ destination: RoutingDestination) -> String {
        switch destination {
        case .direct: return "direct"
        case .tunnel(let name): return name
        }
    }

    private func updateStatus() {
        toggleButton.title = tunnel.status == .inactive ? tr("macToggleStatusButtonActivate") : tr("macToggleStatusButtonDeactivate")
        for (id, label) in statusLabels {
            label.stringValue = tunnel.connectedTunnelNames.contains(id) ?
                tr("multiTunnelConnected") : tr("multiTunnelNoHandshake")
            label.textColor = tunnel.connectedTunnelNames.contains(id) ? .systemGreen : .systemOrange
        }
    }

    @objc private func toggle() {
        if tunnel.status == .inactive {
            tunnelsManager.startActivation(of: tunnel)
        } else {
            tunnelsManager.startDeactivation(of: tunnel)
        }
    }

    @objc private func edit() {
        presentAsSheet(RoutingProfileViewController(tunnelsManager: tunnelsManager))
    }

    override func viewWillAppear() {
        super.viewWillAppear()
        tunnel.refreshStatus()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            self?.tunnel.refreshStatus()
        }
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        timer?.invalidate()
        timer = nil
    }
}
