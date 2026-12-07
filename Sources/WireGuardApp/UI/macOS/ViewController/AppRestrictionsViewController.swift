// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Cocoa

/// "Restore internet": asks the daemon to drop the kill switch, routes and DNS overrides. If the daemon cannot be
/// reached, shows the Terminal command that does the same as root.
enum EmergencyRecovery {
    static func run(from window: NSWindow?, tunnelsManager: TunnelsManager) {
        let confirm = NSAlert()
        confirm.alertStyle = .critical
        confirm.messageText = tr("recoverConfirmTitle")
        confirm.informativeText = tr("recoverConfirmMessage")
        confirm.addButton(withTitle: tr("recoverConfirmButton"))
        confirm.addButton(withTitle: tr("actionCancel"))
        present(confirm, in: window) { response in
            guard response == .alertFirstButtonReturn else { return }
            LocalDaemonClient.shared.recover { error in
                if let error = error {
                    showManualRecovery(error: error, in: window)
                    return
                }
                // The daemon restarts itself without the tunnel; refresh once it is back.
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                    tunnelsManager.refreshStatuses()
                }
                let done = NSAlert()
                done.messageText = tr("recoverDoneTitle")
                done.informativeText = tr("recoverDoneMessage")
                present(done, in: window, completion: nil)
            }
        }
    }

    private static func showManualRecovery(error: Error, in window: NSWindow?) {
        let command = LocalDaemonClient.manualRecoveryCommand
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = tr("recoverFailedTitle")
        alert.informativeText = tr(format: "recoverFailedMessage (%@ %@)", error.localizedDescription, command)
        alert.addButton(withTitle: tr("recoverCopyCommand"))
        alert.addButton(withTitle: tr("actionOK"))
        present(alert, in: window) { response in
            guard response == .alertFirstButtonReturn else { return }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(command, forType: .string)
        }
    }

    private static func present(_ alert: NSAlert, in window: NSWindow?, completion: ((NSApplication.ModalResponse) -> Void)?) {
        if let window = window {
            alert.beginSheetModal(for: window, completionHandler: completion)
        } else {
            NSApp.activate(ignoringOtherApps: true)
            completion?(alert.runModal())
        }
    }
}

/// Launchers in ~/Applications/AmneziaWG. Starting an app through one makes the daemon launch it with the
/// restriction group, so the app and all of its subprocesses are covered by the network restriction.
enum AppRestrictionLaunchers {
    static var directory: URL {
        return AppRestrictionLauncherStore.directory(for: getuid())
    }
}

final class AppRestrictionsViewController: NSViewController {
    private let tunnelsManager: TunnelsManager
    private var restrictions = [AppRestriction]()
    private let rowsStack = NSStackView()
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private var tunnelPopups = [String: NSPopUpButton]()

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
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)

        let title = NSTextField(labelWithString: tr("appRestrictionsTitle"))
        title.font = NSFont.boldSystemFont(ofSize: NSFont.systemFontSize + 2)
        stack.addArrangedSubview(title)

        let explanation = NSTextField(wrappingLabelWithString: tr("appRestrictionsExplanation"))
        explanation.textColor = .secondaryLabelColor
        explanation.preferredMaxLayoutWidth = 600
        stack.addArrangedSubview(explanation)

        rowsStack.orientation = .vertical
        rowsStack.alignment = .leading
        rowsStack.spacing = 6
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.drawsBackground = false
        let clip = FlippedView()
        clip.translatesAutoresizingMaskIntoConstraints = false
        rowsStack.translatesAutoresizingMaskIntoConstraints = false
        clip.addSubview(rowsStack)
        scroll.documentView = clip
        NSLayoutConstraint.activate([
            scroll.widthAnchor.constraint(equalToConstant: 600),
            scroll.heightAnchor.constraint(equalToConstant: 240),
            clip.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
            rowsStack.leadingAnchor.constraint(equalTo: clip.leadingAnchor, constant: 8),
            rowsStack.trailingAnchor.constraint(equalTo: clip.trailingAnchor, constant: -8),
            rowsStack.topAnchor.constraint(equalTo: clip.topAnchor, constant: 8),
            rowsStack.bottomAnchor.constraint(equalTo: clip.bottomAnchor, constant: -8)
        ])
        stack.addArrangedSubview(scroll)

        statusLabel.textColor = .secondaryLabelColor
        statusLabel.preferredMaxLayoutWidth = 600
        stack.addArrangedSubview(statusLabel)

        let buttons = NSStackView()
        buttons.orientation = .horizontal
        buttons.spacing = 12
        buttons.addArrangedSubview(NSButton(title: tr("appRestrictionsAdd"), target: self, action: #selector(addApplication)))
        buttons.addArrangedSubview(NSButton(title: tr("appRestrictionsShowLaunchers"), target: self, action: #selector(showLaunchers)))
        buttons.addArrangedSubview(NSView())
        buttons.addArrangedSubview(NSButton(title: tr("actionCancel"), target: self, action: #selector(close)))
        let save = NSButton(title: tr("macEditSave"), target: self, action: #selector(save))
        save.keyEquivalent = "\r"
        buttons.addArrangedSubview(save)
        stack.addArrangedSubview(buttons)

        view = stack
        view.frame = NSRect(x: 0, y: 0, width: 640, height: 460)
        reloadRows()
        load()
    }

    private var tunnelNames: [String] {
        return (0..<tunnelsManager.numberOfSourceTunnels()).map { tunnelsManager.sourceTunnel(at: $0).name }
    }

    private func load() {
        statusLabel.stringValue = tr("appRestrictionsLoading")
        LocalDaemonClient.shared.appRestrictions { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let restrictions):
                self.restrictions = restrictions
                self.statusLabel.stringValue = ""
                self.reloadRows()
            case .failure(let error):
                self.statusLabel.stringValue = error.localizedDescription
            }
        }
    }

    private func reloadRows() {
        rowsStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        tunnelPopups.removeAll()
        if restrictions.isEmpty {
            rowsStack.addArrangedSubview(NSTextField(labelWithString: tr("appRestrictionsEmpty")))
            return
        }
        for restriction in restrictions {
            rowsStack.addArrangedSubview(makeRow(for: restriction))
        }
    }

    private func makeRow(for restriction: AppRestriction) -> NSView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.spacing = 8

        let icon = NSImageView(image: NSWorkspace.shared.icon(forFile: restriction.appPath))
        icon.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([icon.widthAnchor.constraint(equalToConstant: 20), icon.heightAnchor.constraint(equalToConstant: 20)])
        row.addArrangedSubview(icon)

        let name = NSTextField(labelWithString: restriction.displayName)
        name.lineBreakMode = .byTruncatingTail
        name.translatesAutoresizingMaskIntoConstraints = false
        name.widthAnchor.constraint(equalToConstant: 170).isActive = true
        row.addArrangedSubview(name)

        row.addArrangedSubview(NSTextField(labelWithString: tr("appRestrictionsRequires")))
        let popup = NSPopUpButton()
        var names = tunnelNames
        if !names.contains(restriction.tunnelName) {
            names.append(restriction.tunnelName)
        }
        popup.addItems(withTitles: names)
        popup.selectItem(withTitle: restriction.tunnelName)
        tunnelPopups[restriction.id] = popup
        row.addArrangedSubview(popup)

        let launch = NSButton(title: tr("appRestrictionsLaunch"), target: self, action: #selector(launch(_:)))
        launch.identifier = NSUserInterfaceItemIdentifier(restriction.id)
        launch.isEnabled = restriction.groupID != nil
        launch.toolTip = restriction.groupID == nil ? tr("appRestrictionsSaveFirst") : nil
        row.addArrangedSubview(launch)

        let remove = NSButton(title: tr("appRestrictionsRemove"), target: self, action: #selector(remove(_:)))
        remove.identifier = NSUserInterfaceItemIdentifier(restriction.id)
        row.addArrangedSubview(remove)
        return row
    }

    private func collectTunnelSelections() {
        for index in restrictions.indices {
            if let title = tunnelPopups[restrictions[index].id]?.titleOfSelectedItem, title != restrictions[index].tunnelName {
                restrictions[index].tunnelName = title
                restrictions[index].groupID = nil
            }
        }
    }

    @objc private func addApplication() {
        guard let defaultTunnel = tunnelNames.first else {
            statusLabel.stringValue = tr("routingProfileNoTunnels")
            return
        }
        collectTunnelSelections()
        let panel = NSOpenPanel()
        panel.allowedFileTypes = ["app"]
        panel.allowsMultipleSelection = true
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.beginSheetModal(for: view.window!) { [weak self] response in
            guard let self = self, response == .OK else { return }
            for url in panel.urls {
                guard let bundle = Bundle(url: url), let executable = bundle.executableURL?.resolvingSymlinksInPath().path else {
                    self.statusLabel.stringValue = tr(format: "appRestrictionsNotAnApp (%@)", url.lastPathComponent)
                    continue
                }
                guard !self.restrictions.contains(where: { $0.executablePath == executable }) else { continue }
                let name = FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
                self.restrictions.append(AppRestriction(displayName: name, appPath: url.path, executablePath: executable,
                                                        tunnelName: defaultTunnel))
            }
            self.reloadRows()
        }
    }

    @objc private func remove(_ sender: NSButton) {
        collectTunnelSelections()
        restrictions.removeAll { $0.id == sender.identifier?.rawValue }
        reloadRows()
    }

    @objc private func launch(_ sender: NSButton) {
        guard let restriction = restrictions.first(where: { $0.id == sender.identifier?.rawValue }) else { return }
        LocalDaemonClient.shared.launchApp(restriction) { [weak self] error in
            self?.statusLabel.stringValue = error?.localizedDescription ?? tr(format: "appRestrictionsLaunched (%@)", restriction.displayName)
        }
    }

    @objc private func showLaunchers() {
        try? FileManager.default.createDirectory(at: AppRestrictionLaunchers.directory, withIntermediateDirectories: true)
        NSWorkspace.shared.open(AppRestrictionLaunchers.directory)
    }

    @objc private func save() {
        collectTunnelSelections()
        statusLabel.stringValue = tr("appRestrictionsSaving")
        LocalDaemonClient.shared.setAppRestrictions(restrictions) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let saved):
                self.restrictions = saved
                self.close()
            case .failure(let error):
                self.statusLabel.stringValue = error.localizedDescription
            }
        }
    }

    @objc private func close() {
        presentingViewController?.dismiss(self)
    }
}

private final class FlippedView: NSView {
    override var isFlipped: Bool { return true }
}
