// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import UIKit

final class RoutingProfileTableViewController: UITableViewController {
    private let tunnelsManager: TunnelsManager
    private var profile = RoutingProfile.load()
    private var selectedNames = Set<String>()
    private var defaultDestination = RoutingDestination.direct
    private var defaultDNSDestination = RoutingDestination.direct
    private var defaultDNSServers = ""
    private let networkTextView = UITextView()
    private let domainTextView = UITextView()
    private let dnsTextView = UITextView()

    init(tunnelsManager: TunnelsManager) {
        self.tunnelsManager = tunnelsManager
        super.init(style: .grouped)
        selectedNames = Set(profile.selectedTunnelNames)
        defaultDestination = profile.routing.defaultDestination
        defaultDNSDestination = profile.routing.defaultDNSDestination
        defaultDNSServers = profile.routing.defaultDNSServers.joined(separator: ", ")
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = tr("routingProfileTitle")
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .done, target: self, action: #selector(doneTapped))
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .save, target: self, action: #selector(saveTapped))
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "Default")
        tableView.register(RoutingTextCell.self, forCellReuseIdentifier: "Rules")
        tableView.register(ButtonCell.self)
        tableView.register(EditableTextCell.self)
        configure(networkTextView, text: RoutingRuleText.networks(profile.routing.networkRules))
        configure(domainTextView, text: RoutingRuleText.domains(profile.routing.domainRules))
        configure(dnsTextView, text: RoutingRuleText.dns(profile.routing.dnsRules))
    }

    private func configure(_ textView: UITextView, text: String) {
        textView.text = text
        textView.font = UIFont(name: "Menlo", size: 13)
        textView.autocapitalizationType = .none
        textView.autocorrectionType = .no
        textView.spellCheckingType = .no
    }

    @objc private func doneTapped() {
        dismiss(animated: true)
    }

    @objc private func saveTapped() {
        save(activate: false)
    }

    private func save(activate: Bool) {
        view.endEditing(false)
        let names = orderedSelectedNames()
        guard !names.isEmpty else {
            showError(tr("routingProfileNoTunnels"))
            return
        }
        do {
            let routing = MultiTunnelRoutingConfiguration(
                defaultDestination: defaultDestination,
                defaultDNSDestination: defaultDNSDestination,
                defaultDNSServers: defaultDNSServers.splitToArray(trimmingCharacters: .whitespacesAndNewlines),
                networkRules: try RoutingRuleText.networks(networkTextView.text, tunnelNames: Set(names)),
                domainRules: try RoutingRuleText.domains(domainTextView.text, tunnelNames: Set(names)),
                dnsRules: try RoutingRuleText.dns(dnsTextView.text, tunnelNames: Set(names)))
            try routing.validate(tunnelIDs: Set(names))
            profile = RoutingProfile(selectedTunnelNames: names, routing: routing)
            profile.save()
            tunnelsManager.apply(routingProfile: profile, activate: activate) { [weak self] error in
                guard let self = self else { return }
                if let error = error {
                    ErrorPresenter.showErrorAlert(error: error, from: self)
                } else {
                    self.dismiss(animated: true)
                }
            }
        } catch RoutingRuleTextError.invalidLine(let line) {
            showError(tr(format: "routingProfileInvalidRule (%@)", line))
        } catch {
            showError(error.localizedDescription)
        }
    }

    private func showError(_ message: String) {
        let alert = UIAlertController(title: tr("routingProfileInvalidTitle"), message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: tr("actionOK"), style: .default))
        present(alert, animated: true)
    }

    private func orderedSelectedNames() -> [String] {
        return (0..<tunnelsManager.numberOfSourceTunnels()).map { tunnelsManager.sourceTunnel(at: $0).name }.filter { selectedNames.contains($0) }
    }

    private func showDefaultRouteOptions() {
        let alert = UIAlertController(title: tr("routingProfileDefaultRoute"), message: nil, preferredStyle: .actionSheet)
        alert.addAction(UIAlertAction(title: "direct", style: .default) { [weak self] _ in
            self?.defaultDestination = .direct
            self?.tableView.reloadSections(IndexSet(integer: 1), with: .none)
        })
        for name in orderedSelectedNames() {
            alert.addAction(UIAlertAction(title: name, style: .default) { [weak self] _ in
                self?.defaultDestination = .tunnel(name)
                self?.tableView.reloadSections(IndexSet(integer: 1), with: .none)
            })
        }
        alert.addAction(UIAlertAction(title: tr("actionCancel"), style: .cancel))
        if let cell = tableView.cellForRow(at: IndexPath(row: 0, section: 1)) {
            alert.popoverPresentationController?.sourceView = cell
            alert.popoverPresentationController?.sourceRect = cell.bounds
        }
        present(alert, animated: true)
    }

    override func numberOfSections(in tableView: UITableView) -> Int {
        return 7
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        if section == 0 {
            return tunnelsManager.numberOfSourceTunnels()
        }
        return section == 5 ? 2 : 1
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch section {
        case 0: return tr("routingProfileTunnels")
        case 1: return tr("routingProfileDefaultRoute")
        case 2: return tr("routingProfileNetworks")
        case 3: return tr("routingProfileDomains")
        case 4: return tr("routingProfileDNS")
        case 5: return tr("routingProfileDefaultDNS")
        default: return nil
        }
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        switch section {
        case 2: return "10.0.0.0/8 -> Office\n2001:db8::/32 -> direct"
        case 3: return "example.com -> direct\n*.example.org -> Office"
        case 4: return "*.example.com -> 1.1.1.1, 8.8.8.8 @ Office"
        default: return nil
        }
    }

    override func tableView(_ tableView: UITableView, heightForRowAt indexPath: IndexPath) -> CGFloat {
        return (2...4).contains(indexPath.section) ? 130 : UITableView.automaticDimension
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        if indexPath.section == 0 {
            let tunnel = tunnelsManager.sourceTunnel(at: indexPath.row)
            let cell = tableView.dequeueReusableCell(withIdentifier: "Default", for: indexPath)
            cell.textLabel?.text = tunnel.name
            cell.accessoryType = selectedNames.contains(tunnel.name) ? .checkmark : .none
            return cell
        }
        if indexPath.section == 1 {
            let cell = tableView.dequeueReusableCell(withIdentifier: "Default", for: indexPath)
            switch defaultDestination {
            case .direct: cell.textLabel?.text = "direct"
            case .tunnel(let name): cell.textLabel?.text = name
            }
            cell.accessoryType = .disclosureIndicator
            return cell
        }
        if indexPath.section == 5 {
            if indexPath.row == 0 {
                let cell: EditableTextCell = tableView.dequeueReusableCell(for: indexPath)
                cell.message = defaultDNSServers
                cell.placeholder = "1.1.1.1, 8.8.8.8"
                cell.onValueBeingEdited = { [weak self] value in
                    self?.defaultDNSServers = value
                }
                return cell
            }
            let cell = tableView.dequeueReusableCell(withIdentifier: "Default", for: indexPath)
            switch defaultDNSDestination {
            case .direct: cell.textLabel?.text = "direct"
            case .tunnel(let name): cell.textLabel?.text = name
            }
            cell.accessoryType = .disclosureIndicator
            return cell
        }
        if (2...4).contains(indexPath.section) {
            guard let cell = tableView.dequeueReusableCell(withIdentifier: "Rules", for: indexPath) as? RoutingTextCell else {
                fatalError("Unexpected routing rule cell")
            }
            cell.textView = indexPath.section == 2 ? networkTextView : indexPath.section == 3 ? domainTextView : dnsTextView
            return cell
        }
        let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
        cell.buttonText = tr("routingProfileSaveActivate")
        cell.onTapped = { [weak self] in self?.save(activate: true) }
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        if indexPath.section == 0 {
            let name = tunnelsManager.sourceTunnel(at: indexPath.row).name
            if selectedNames.contains(name) {
                selectedNames.remove(name)
                if case .tunnel(name) = defaultDestination {
                    defaultDestination = .direct
                }
                if case .tunnel(name) = defaultDNSDestination {
                    defaultDNSDestination = .direct
                }
            } else {
                selectedNames.insert(name)
            }
            tableView.reloadSections(IndexSet([0, 1]), with: .none)
        } else if indexPath.section == 1 {
            showDefaultRouteOptions()
        } else if indexPath.section == 5 && indexPath.row == 1 {
            showDefaultDNSRouteOptions()
        }
    }

    private func showDefaultDNSRouteOptions() {
        let alert = UIAlertController(title: tr("routingProfileDefaultDNS"), message: nil, preferredStyle: .actionSheet)
        alert.addAction(UIAlertAction(title: "direct", style: .default) { [weak self] _ in
            self?.defaultDNSDestination = .direct
            self?.tableView.reloadSections(IndexSet(integer: 5), with: .none)
        })
        for name in orderedSelectedNames() {
            alert.addAction(UIAlertAction(title: name, style: .default) { [weak self] _ in
                self?.defaultDNSDestination = .tunnel(name)
                self?.tableView.reloadSections(IndexSet(integer: 5), with: .none)
            })
        }
        alert.addAction(UIAlertAction(title: tr("actionCancel"), style: .cancel))
        if let cell = tableView.cellForRow(at: IndexPath(row: 1, section: 5)) {
            alert.popoverPresentationController?.sourceView = cell
            alert.popoverPresentationController?.sourceRect = cell.bounds
        }
        present(alert, animated: true)
    }
}

private final class RoutingTextCell: UITableViewCell {
    var textView: UITextView? {
        didSet {
            oldValue?.removeFromSuperview()
            guard let textView = textView else { return }
            contentView.addSubview(textView)
            textView.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                textView.leadingAnchor.constraint(equalTo: contentView.layoutMarginsGuide.leadingAnchor),
                textView.trailingAnchor.constraint(equalTo: contentView.layoutMarginsGuide.trailingAnchor),
                textView.topAnchor.constraint(equalTo: contentView.topAnchor),
                textView.bottomAnchor.constraint(equalTo: contentView.bottomAnchor)
            ])
        }
    }
}
