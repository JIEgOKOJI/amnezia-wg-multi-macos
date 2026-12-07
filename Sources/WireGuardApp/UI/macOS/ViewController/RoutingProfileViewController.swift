// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Cocoa

final class RoutingProfileViewController: NSViewController {
    private let tunnelsManager: TunnelsManager
    private var profile = RoutingProfile.load()
    private var tunnelButtons = [String: NSButton]()
    private let defaultPopup = NSPopUpButton()
    private let defaultDNSPopup = NSPopUpButton()
    private let defaultDNSServersField = NSTextField()
    private let networkText = NSTextView()
    private let domainText = NSTextView()
    private let dnsText = NSTextView()

    init(tunnelsManager: TunnelsManager) {
        self.tunnelsManager = tunnelsManager
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.addArrangedSubview(label(tr("routingProfileTunnels")))
        for index in 0..<tunnelsManager.numberOfSourceTunnels() {
            let tunnel = tunnelsManager.sourceTunnel(at: index)
            let button = NSButton(checkboxWithTitle: tunnel.name, target: self, action: #selector(updateDefaultDestinations))
            button.state = profile.selectedTunnelNames.contains(tunnel.name) ? .on : .off
            tunnelButtons[tunnel.name] = button
            stack.addArrangedSubview(button)
        }
        stack.addArrangedSubview(label(tr("routingProfileDefaultRoute")))
        defaultPopup.target = self
        stack.addArrangedSubview(defaultPopup)
        stack.addArrangedSubview(label(tr("routingProfileDefaultDNS")))
        defaultDNSServersField.stringValue = profile.routing.defaultDNSServers.joined(separator: ", ")
        stack.addArrangedSubview(defaultDNSServersField)
        stack.addArrangedSubview(defaultDNSPopup)
        addRule(stack, title: tr("routingProfileNetworks"), textView: networkText,
                text: RoutingRuleText.networks(profile.routing.networkRules), example: "10.0.0.0/8 -> Office")
        addRule(stack, title: tr("routingProfileDomains"), textView: domainText,
                text: RoutingRuleText.domains(profile.routing.domainRules), example: "*.example.com -> direct")
        addRule(stack, title: tr("routingProfileDNS"), textView: dnsText,
                text: RoutingRuleText.dns(profile.routing.dnsRules), example: "*.example.com -> 1.1.1.1 @ Office")

        let buttons = NSStackView()
        buttons.orientation = .horizontal
        buttons.spacing = 12
        let cancel = NSButton(title: tr("actionCancel"), target: self, action: #selector(close))
        let save = NSButton(title: tr("macEditSave"), target: self, action: #selector(saveOnly))
        let activate = NSButton(title: tr("routingProfileSaveActivate"), target: self, action: #selector(saveAndActivate))
        activate.keyEquivalent = "\r"
        buttons.addArrangedSubview(cancel)
        buttons.addArrangedSubview(save)
        buttons.addArrangedSubview(activate)
        stack.addArrangedSubview(buttons)
        view = stack
        view.frame = NSRect(x: 0, y: 0, width: 620, height: 700)
        updateDefaultDestinations()
    }

    private func label(_ text: String) -> NSTextField {
        let field = NSTextField(labelWithString: text)
        field.font = NSFont.boldSystemFont(ofSize: NSFont.systemFontSize)
        return field
    }

    private func addRule(_ stack: NSStackView, title: String, textView: NSTextView, text: String, example: String) {
        stack.addArrangedSubview(label("\(title) (\(example))"))
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        textView.string = text
        textView.font = NSFont(name: "Menlo", size: 12)
        textView.isAutomaticQuoteSubstitutionEnabled = false
        scroll.documentView = textView
        scroll.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            scroll.heightAnchor.constraint(equalToConstant: 75),
            scroll.widthAnchor.constraint(equalToConstant: 560)
        ])
        stack.addArrangedSubview(scroll)
    }

    @objc private func updateDefaultDestinations() {
        let selected = selectedNames()
        let previous = profile.routing.defaultDestination
        defaultPopup.removeAllItems()
        defaultPopup.addItems(withTitles: ["direct"] + selected)
        if case .tunnel(let name) = previous, selected.contains(name) {
            defaultPopup.selectItem(withTitle: name)
        } else {
            defaultPopup.selectItem(withTitle: "direct")
        }
        let previousDNS = profile.routing.defaultDNSDestination
        defaultDNSPopup.removeAllItems()
        defaultDNSPopup.addItems(withTitles: ["direct"] + selected)
        if case .tunnel(let name) = previousDNS, selected.contains(name) {
            defaultDNSPopup.selectItem(withTitle: name)
        } else {
            defaultDNSPopup.selectItem(withTitle: "direct")
        }
    }

    private func selectedNames() -> [String] {
        return (0..<tunnelsManager.numberOfSourceTunnels()).map { tunnelsManager.sourceTunnel(at: $0).name }.filter {
            tunnelButtons[$0]?.state == .on
        }
    }

    @objc private func saveOnly() {
        save(activate: false)
    }

    @objc private func saveAndActivate() {
        save(activate: true)
    }

    private func save(activate: Bool) {
        let names = selectedNames()
        guard !names.isEmpty else {
            showError(tr("routingProfileNoTunnels"))
            return
        }
        let defaultTitle = defaultPopup.selectedItem?.title ?? "direct"
        let destination = defaultTitle == "direct" ? RoutingDestination.direct : .tunnel(defaultTitle)
        let defaultDNSTitle = defaultDNSPopup.selectedItem?.title ?? "direct"
        let defaultDNSDestination = defaultDNSTitle == "direct" ? RoutingDestination.direct : .tunnel(defaultDNSTitle)
        let defaultDNSServers = defaultDNSServersField.stringValue.splitToArray(trimmingCharacters: .whitespacesAndNewlines)
        do {
            let routing = MultiTunnelRoutingConfiguration(
                defaultDestination: destination,
                defaultDNSDestination: defaultDNSDestination,
                defaultDNSServers: defaultDNSServers,
                networkRules: try RoutingRuleText.networks(networkText.string, tunnelNames: Set(names)),
                domainRules: try RoutingRuleText.domains(domainText.string, tunnelNames: Set(names)),
                dnsRules: try RoutingRuleText.dns(dnsText.string, tunnelNames: Set(names)))
            try routing.validate(tunnelIDs: Set(names))
            profile = RoutingProfile(selectedTunnelNames: names, routing: routing)
            profile.save()
            tunnelsManager.apply(routingProfile: profile, activate: activate) { [weak self] error in
                guard let self = self else { return }
                if let error = error {
                    let text = error.alertText
                    self.showError(text.message)
                } else {
                    self.close()
                }
            }
        } catch RoutingRuleTextError.invalidLine(let line) {
            showError(tr(format: "routingProfileInvalidRule (%@)", line))
        } catch {
            showError(error.localizedDescription)
        }
    }

    private func showError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = tr("routingProfileInvalidTitle")
        alert.informativeText = message
        if let window = view.window {
            alert.beginSheetModal(for: window)
        } else {
            alert.runModal()
        }
    }

    @objc private func close() {
        presentingViewController?.dismiss(self)
    }
}
