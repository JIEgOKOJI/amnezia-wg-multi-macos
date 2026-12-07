// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Darwin
import Foundation
import WireGuardKit

enum DaemonError: Error, LocalizedError {
    case rootRequired
    case missingProfile
    case socketFailed(Int32)
    case startInProgress
    case unknownRestriction
    case appAlreadyRunningUnrestricted(String)
    case invalidCaller

    var errorDescription: String? {
        switch self {
        case .rootRequired: return "Run as root"
        case .missingProfile: return "Profile is missing"
        case .socketFailed(let code): return "Socket error \(code)"
        case .startInProgress: return "Another start is already in progress"
        case .unknownRestriction: return "Unknown application restriction"
        case .appAlreadyRunningUnrestricted(let name):
            return "\(name) is already running without the network restriction. Quit it and launch it again from AmneziaWG."
        case .invalidCaller: return "Unable to identify the requesting user"
        }
    }
}

private struct AppRestrictionStore: Codable {
    var restrictions: [AppRestriction] = []
    var tunnelGroups: [String: UInt32] = [:]

    static func load() -> AppRestrictionStore {
        guard let data = FileManager.default.contents(atPath: LocalDaemonPaths.appRestrictions),
              let store = try? JSONDecoder().decode(AppRestrictionStore.self, from: data) else { return AppRestrictionStore() }
        return store
    }

    func save() throws {
        let url = URL(fileURLWithPath: LocalDaemonPaths.appRestrictions)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(self).write(to: url, options: .atomic)
        chmod(url.path, 0o644)
    }

    /// One group per required tunnel; groups are only numbers for pf and setgid, nothing is added to the directory.
    mutating func assignGroups() {
        let tunnels = Set(restrictions.map { $0.tunnelName })
        tunnelGroups = tunnelGroups.filter { tunnels.contains($0.key) }
        for tunnel in tunnels.sorted() where tunnelGroups[tunnel] == nil {
            var candidate: UInt32 = 7300
            while Set(tunnelGroups.values).contains(candidate) || getgrgid(gid_t(candidate)) != nil {
                candidate += 1
            }
            tunnelGroups[tunnel] = candidate
        }
        for index in restrictions.indices {
            restrictions[index].groupID = tunnelGroups[restrictions[index].tunnelName]
        }
    }
}

final class DaemonServer {
    private var socketDescriptor: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    /// Tunnel state. Requests are read on `ioQueue`, so an emergency recovery still works if this queue is stuck.
    private let queue = DispatchQueue(label: "AmneziaWGDaemonQueue")
    private let ioQueue = DispatchQueue(label: "AmneziaWGDaemonIOQueue", attributes: .concurrent)
    private var adapter: MultiWireGuardAdapter?
    private var transport: UtunPacketTransport?
    private var isStarting = false
    private var restrictions = AppRestrictionStore.load()
    private var connectedTunnels = Set<String>()
    private var activeConfiguration: MultiTunnelConfiguration?
    private var dynamicRoutes = [String: RoutingDestination]()
    private var monitorTimer: DispatchSourceTimer?
    private var launchedProcesses = Set<Process>()

    func listen() throws {
        unlink(LocalDaemonPaths.socket)
        socketDescriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard socketDescriptor >= 0 else { throw DaemonError.socketFailed(errno) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let path = Array(LocalDaemonPaths.socket.utf8)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: path.count) { destination in
                for (index, byte) in path.enumerated() {
                    destination[index] = CChar(bitPattern: byte)
                }
            }
        }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                bind(socketDescriptor, socketAddress, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else { throw DaemonError.socketFailed(errno) }
        chmod(LocalDaemonPaths.socket, 0o660)
        chown(LocalDaemonPaths.socket, 0, 20)
        guard Darwin.listen(socketDescriptor, 8) == 0 else { throw DaemonError.socketFailed(errno) }
        let source = DispatchSource.makeReadSource(fileDescriptor: socketDescriptor, queue: ioQueue)
        source.setEventHandler { [weak self] in
            self?.acceptClient()
        }
        source.setCancelHandler { [weak self] in
            guard let self = self else { return }
            Darwin.close(self.socketDescriptor)
            unlink(LocalDaemonPaths.socket)
        }
        acceptSource = source
        source.resume()
        print("Listening on \(LocalDaemonPaths.socket)")
    }

    /// SIGTERM/SIGINT (launchd unload, shutdown). The active marker is kept: if the user had the tunnel on,
    /// the next daemon start restores it. Traffic stays blocked in between, and app restrictions stay in force.
    func shutdown() {
        queue.async {
            self.acceptSource?.cancel()
            self.stopTunnel { _ in
                self.queue.async {
                    self.connectedTunnels = []
                    self.applyAppRules()
                    self.lockdownIfActive()
                    exit(0)
                }
            }
        }
    }

    // MARK: - Requests

    private func acceptClient() {
        let client = accept(socketDescriptor, nil, nil)
        guard client >= 0 else { return }
        // A client that connects and never sends must not stall the daemon.
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var data = Data()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        var request: LocalDaemonRequest?
        while data.count < 4 * 1024 * 1024 {
            let count = read(client, &chunk, chunk.count)
            if count <= 0 {
                break
            }
            data.append(contentsOf: chunk[0..<count])
            if let decoded = try? JSONDecoder().decode(LocalDaemonRequest.self, from: data) {
                request = decoded
                break
            }
        }
        guard let request = request else {
            send(LocalDaemonResponse(status: "error", message: "Malformed request"), client: client)
            return
        }
        if request.command == .recover {
            recover(client: client)
            return
        }
        queue.async {
            self.handle(request, client: client)
        }
    }

    private func handle(_ request: LocalDaemonRequest, client: Int32) {
        switch request.command {
        case .save:
            do {
                guard let profile = request.profile else { throw DaemonError.missingProfile }
                try profile.write(to: URL(fileURLWithPath: LocalDaemonPaths.profile))
                send(LocalDaemonResponse(status: "saved"), client: client)
            } catch {
                send(LocalDaemonResponse(status: "error", message: error.localizedDescription), client: client)
            }
        case .start:
            start(client: client)
        case .stop:
            stop(client: client)
        case .status:
            send(LocalDaemonResponse(status: adapter == nil ? "stopped" : "running",
                                     connectedTunnels: connectedTunnels.sorted()), client: client)
        case .recover:
            recover(client: client)
        case .listAppRestrictions:
            send(LocalDaemonResponse(status: "ok", appRestrictions: restrictions.restrictions), client: client)
        case .setAppRestrictions:
            setAppRestrictions(request.appRestrictions ?? [], client: client)
        case .launchApp:
            launchApp(id: request.restrictionID, client: client)
        }
    }

    // MARK: - Tunnel

    private func start(client: Int32) {
        setActiveMarker(true)
        start { [weak self] error in
            if let error = error {
                self?.send(LocalDaemonResponse(status: "error", message: error.localizedDescription), client: client)
            } else {
                self?.send(LocalDaemonResponse(status: "running"), client: client)
            }
        }
    }

    /// Called at launch. If the user left the tunnel on (crash, reboot, launchd restart), bring it back and keep
    /// traffic blocked until it is up; otherwise only app restrictions (if any) are enforced.
    func restoreState() {
        queue.async {
            self.applyAppRules()
            self.startMonitor()
            if FileManager.default.fileExists(atPath: LocalDaemonPaths.activeMarker) {
                print("Tunnel was active before the daemon started; restoring it")
                self.lockdownIfActive()
                self.restoreTunnel()
            } else {
                try? PacketFilter.shared.setLockdown(false)
            }
        }
    }

    private func restoreTunnel() {
        guard FileManager.default.fileExists(atPath: LocalDaemonPaths.activeMarker), adapter == nil, !isStarting else { return }
        start { [weak self] error in
            guard let error = error else { return }
            print("Restoring the tunnel failed, retrying in 10 seconds: \(error)")
            self?.queue.asyncAfter(deadline: .now() + 10) {
                self?.restoreTunnel()
            }
        }
    }

    private func setActiveMarker(_ isActive: Bool) {
        if isActive {
            let directory = (LocalDaemonPaths.activeMarker as NSString).deletingLastPathComponent
            try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: LocalDaemonPaths.activeMarker, contents: Data())
        } else {
            try? FileManager.default.removeItem(atPath: LocalDaemonPaths.activeMarker)
        }
    }

    /// Fail closed: while the user wants the tunnel but it is not running, nothing may leave the machine.
    private func lockdownIfActive() {
        guard FileManager.default.fileExists(atPath: LocalDaemonPaths.activeMarker) else { return }
        do {
            try PacketFilter.shared.setLockdown(true)
            print("Traffic is blocked until the tunnel is running or explicitly stopped")
        } catch {
            print("Unable to enable lockdown: \(error)")
        }
    }

    private func start(completion: @escaping (Error?) -> Void) {
        guard !isStarting else {
            completion(DaemonError.startInProgress)
            return
        }
        if adapter != nil {
            stopTunnel { [weak self] _ in
                self?.start(completion: completion)
            }
            return
        }
        do {
            let document = try MultiTunnelProfileDocument.read(from: URL(fileURLWithPath: LocalDaemonPaths.profile))
            let configuration = try document.makeConfiguration()
            print("Starting tunnels: \(configuration.tunnels.keys.sorted())")
            let transport = try UtunPacketTransport()
            let adapter = MultiWireGuardAdapter(packetTransport: transport) { level, message in
                print("[\(level)] \(message)")
            }
            self.transport = transport
            self.adapter = adapter
            isStarting = true
            adapter.start(configuration: configuration) { [weak self] error in
                self?.queue.async {
                    guard let self = self else { return }
                    self.isStarting = false
                    if let error = error {
                        self.adapter = nil
                        self.activeConfiguration = nil
                        self.dynamicRoutes = [:]
                        self.transport?.closeAndWait()
                        self.transport = nil
                        self.lockdownIfActive()
                        completion(error)
                    } else {
                        self.activeConfiguration = configuration
                        self.dynamicRoutes = [:]
                        try? PacketFilter.shared.setLockdown(false)
                        adapter.ensurePersistentKeepalive(seconds: 25, forTunnels: Set(configuration.tunnels.keys))
                        self.refreshConnectedTunnels()
                        completion(nil)
                    }
                }
            }
        } catch {
            transport?.closeAndWait()
            transport = nil
            adapter = nil
            activeConfiguration = nil
            dynamicRoutes = [:]
            lockdownIfActive()
            completion(error)
        }
    }

    private func stop(client: Int32) {
        // Explicit user stop: the only path (besides recovery) that lifts the kill switch.
        setActiveMarker(false)
        stopTunnel { [weak self] _ in
            self?.queue.async {
                try? PacketFilter.shared.setLockdown(false)
                self?.send(LocalDaemonResponse(status: "stopped"), client: client)
            }
        }
    }

    private func stopTunnel(completion: @escaping (Error?) -> Void) {
        connectedTunnels = []
        activeConfiguration = nil
        dynamicRoutes = [:]
        applyAppRules()
        guard let adapter = adapter else {
            transport?.closeAndWait()
            transport = nil
            completion(nil)
            return
        }
        self.adapter = nil
        adapter.stop { [weak self] error in
            self?.queue.async {
                self?.transport?.closeAndWait()
                self?.transport = nil
                completion(error)
            }
        }
    }

    // MARK: - Recovery

    /// "Restore internet": runs on the I/O queue so it works even when the tunnel machinery is stuck. Removes the
    /// kill switch, routes and DNS overrides, then exits; launchd starts a clean daemon that does not bring the
    /// tunnel back. App restrictions stay in force (they never affect other applications).
    private func recover(client: Int32) {
        print("Emergency network recovery requested")
        setActiveMarker(false)
        try? PacketFilter.shared.setLockdown(false)
        PacketFilter.shared.clearTunnel()
        NetworkRecovery.restoreSystemNetwork()
        send(LocalDaemonResponse(status: "recovered"), client: client)
        // Exiting closes utun (its routes vanish with it) and drops any stuck adapter state.
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) {
            exit(0)
        }
    }

    // MARK: - App restrictions

    private func setAppRestrictions(_ newRestrictions: [AppRestriction], client: Int32) {
        var store = restrictions
        store.restrictions = newRestrictions
        store.assignGroups()
        do {
            var uid = uid_t(0)
            var gid = gid_t(0)
            guard getpeereid(client, &uid, &gid) == 0, uid != 0 else { throw DaemonError.invalidCaller }
            try store.save()
            try AppRestrictionLauncherStore.sync(store.restrictions, uid: uid, daemonPath: Self.executablePath)
            restrictions = store
            applyAppRules()
            adapter?.ensurePersistentKeepalive(seconds: 25, forTunnels: Set(store.restrictions.map { $0.tunnelName }))
            send(LocalDaemonResponse(status: "ok", appRestrictions: store.restrictions), client: client)
        } catch {
            send(LocalDaemonResponse(status: "error", message: error.localizedDescription), client: client)
        }
    }

    private func applyAppRules() {
        let rules = PacketFilter.appRules(
            restrictions: restrictions.restrictions.compactMap { restriction in
                restriction.groupID.map { (gid: $0, tunnelName: restriction.tunnelName) }
            },
            interfaceName: transport?.interfaceName,
            connectedTunnels: connectedTunnels,
            configuration: activeConfiguration,
            dynamicRoutes: dynamicRoutes)
        do {
            try PacketFilter.shared.setAppRules(rules)
        } catch {
            print("Unable to apply app restrictions: \(error)")
        }
    }

    private func startMonitor() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 3, repeating: 3)
        timer.setEventHandler { [weak self] in
            self?.refreshConnectedTunnels()
        }
        timer.resume()
        monitorTimer = timer
    }

    private func refreshConnectedTunnels() {
        guard let adapter = adapter, !isStarting else {
            if !connectedTunnels.isEmpty {
                connectedTunnels = []
                applyAppRules()
            }
            return
        }
        adapter.getDynamicRoutes { [weak self] routes in
            self?.queue.async {
                guard let self = self, self.adapter === adapter, self.dynamicRoutes != routes else { return }
                self.dynamicRoutes = routes
                self.applyAppRules()
            }
        }
        adapter.connectedTunnels { [weak self] connected in
            self?.queue.async {
                guard let self = self, self.adapter === adapter, connected != self.connectedTunnels else { return }
                print("Connected tunnels: \(connected.sorted())")
                self.connectedTunnels = connected
                self.applyAppRules()
            }
        }
    }

    private func launchApp(id: String?, client: Int32) {
        do {
            guard let restriction = restrictions.restrictions.first(where: { $0.id == id }),
                  let groupID = restriction.groupID else { throw DaemonError.unknownRestriction }
            var uid = uid_t(0)
            var gid = gid_t(0)
            guard getpeereid(client, &uid, &gid) == 0, uid != 0 else { throw DaemonError.invalidCaller }
            let running = Self.runningGroups(executablePath: restriction.executablePath)
            if running.contains(where: { $0 != groupID }) {
                throw DaemonError.appAlreadyRunningUnrestricted(restriction.displayName)
            }
            if !running.isEmpty {
                send(LocalDaemonResponse(status: "running"), client: client)
                return
            }
            // `launchctl asuser` puts the process into the user's GUI session; the helper then drops to the user
            // with the restriction group, which every subprocess inherits.
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["asuser", String(uid), Self.executablePath, "--exec-as", String(uid), String(groupID),
                                 restriction.executablePath]
            let logURL = URL(fileURLWithPath: "/var/log/amneziawg-app-launches.log")
            if !FileManager.default.fileExists(atPath: logURL.path) {
                _ = FileManager.default.createFile(atPath: logURL.path, contents: nil, attributes: nil)
            }
            let launchLog = FileHandle(forWritingAtPath: logURL.path)
            launchLog?.seekToEndOfFile()
            process.standardOutput = launchLog ?? FileHandle.nullDevice
            process.standardError = launchLog ?? FileHandle.nullDevice
            process.terminationHandler = { [weak self] process in
                print("Launch helper for \(restriction.displayName) exited with status \(process.terminationStatus)")
                try? launchLog?.close()
                self?.queue.async {
                    self?.launchedProcesses.remove(process)
                }
            }
            try process.run()
            launchedProcesses.insert(process)
            print("Launched \(restriction.displayName) with group \(groupID) for uid \(uid)")
            send(LocalDaemonResponse(status: "launched"), client: client)
        } catch {
            send(LocalDaemonResponse(status: "error", message: error.localizedDescription), client: client)
        }
    }

    /// Real group IDs of running processes with this executable.
    private static func runningGroups(executablePath: String) -> [UInt32] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/ps")
        process.arguments = ["-axww", "-o", "rgid=,comm="]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return [] }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.split(whereSeparator: { $0.isNewline }).compactMap { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard let space = trimmed.firstIndex(of: " "),
                  trimmed[trimmed.index(after: space)...].trimmingCharacters(in: .whitespaces) == executablePath else { return nil }
            return UInt32(trimmed[..<space])
        }
    }

    static var executablePath: String {
        return Bundle.main.executablePath ?? URL(fileURLWithPath: CommandLine.arguments[0]).standardized.path
    }

    private func send(_ response: LocalDaemonResponse, client: Int32) {
        do {
            var data = try JSONEncoder().encode(response)
            data.append(0x0a)
            _ = data.withUnsafeBytes { bytes in
                write(client, bytes.baseAddress, bytes.count)
            }
        } catch {
            print("Unable to encode response: \(error)")
        }
        Darwin.close(client)
    }
}

// MARK: - Command line modes

/// `--exec-as <uid> <gid> <executable>`: runs inside the user's session (via `launchctl asuser`) as root, drops to
/// the user with the restriction group as real and effective group, and replaces itself with the application.
private func execAs(arguments: [String]) -> Never {
    guard arguments.count >= 3, let uid = uid_t(arguments[0]), let gid = gid_t(arguments[1]),
          let user = getpwuid(uid) else {
        fputs("Invalid --exec-as arguments\n", stderr)
        exit(64)
    }
    let name = String(cString: user.pointee.pw_name)
    let home = String(cString: user.pointee.pw_dir)
    let shell = String(cString: user.pointee.pw_shell)
    var supplementary = [gid_t(user.pointee.pw_gid), gid_t(20), gid]
    supplementary = supplementary.reduce(into: []) { result, group in
        if !result.contains(group) {
            result.append(group)
        }
    }
    if setgroups(Int32(supplementary.count), supplementary) != 0 {
        fputs("setgroups failed: \(String(cString: strerror(errno)))\n", stderr)
        exit(77)
    }
    if setgid(gid) != 0 {
        fputs("setgid(\(gid)) failed: \(String(cString: strerror(errno)))\n", stderr)
        exit(77)
    }
    if setuid(uid) != 0 {
        fputs("setuid(\(uid)) failed: \(String(cString: strerror(errno)))\n", stderr)
        exit(77)
    }
    guard getuid() == uid, geteuid() == uid, getgid() == gid, getegid() == gid else {
        fputs("UID/GID verification failed after credential switch\n", stderr)
        exit(77)
    }
    if setuid(0) == 0 {
        fputs("Credential switch still allows restoring root\n", stderr)
        exit(77)
    }
    setenv("HOME", home, 1)
    setenv("USER", name, 1)
    setenv("LOGNAME", name, 1)
    setenv("SHELL", shell, 1)
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1)
    var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
    if confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count) > 0 {
        setenv("TMPDIR", String(cString: buffer), 1)
    }
    chdir(home)
    let executable = arguments[2]
    var argv: [UnsafeMutablePointer<CChar>?] = [strdup(executable), nil]
    execv(executable, &argv)
    fputs("Unable to start \(executable): \(String(cString: strerror(errno)))\n", stderr)
    exit(126)
}

/// `--launch <restriction id>`: used by the launchers in ~/Applications/AmneziaWG; asks the daemon to start the app.
private func launchViaDaemon(id: String) -> Never {
    do {
        let response = try LocalDaemonConnection.send(LocalDaemonRequest(command: .launchApp, restrictionID: id))
        if response.status == "error" {
            showLaunchError(response.message ?? "Unknown error")
            exit(1)
        }
        exit(0)
    } catch {
        showLaunchError(error.localizedDescription)
        exit(1)
    }
}

private func showLaunchError(_ message: String) {
    let escaped = message.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    process.arguments = ["-e", "display alert \"AmneziaWG\" message \"\(escaped)\" as critical"]
    try? process.run()
    process.waitUntilExit()
}

/// `sudo AmneziaWGDaemon --recover`: last resort when the app or the daemon cannot be reached.
private func recoverFromCommandLine() throws {
    guard geteuid() == 0 else { throw DaemonError.rootRequired }
    try? FileManager.default.removeItem(atPath: LocalDaemonPaths.activeMarker)
    NetworkRecovery.restoreSystemNetwork()
    PacketFilter.shared.releaseAll()
    let restart = Process()
    restart.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    restart.arguments = ["kickstart", "-k", "system/\(LocalDaemonPaths.launchdLabel)"]
    try? restart.run()
    restart.waitUntilExit()
    print("Network restored. The daemon was restarted without the tunnel; app restrictions are re-applied by it.")
}

private func installDaemon() throws {
    guard geteuid() == 0 else { throw DaemonError.rootRequired }
    let executable = URL(fileURLWithPath: CommandLine.arguments[0]).standardized.path
    let plist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0"><dict>
      <key>Label</key><string>\(LocalDaemonPaths.launchdLabel)</string>
      <key>ProgramArguments</key><array><string>\(executable)</string><string>--run</string></array>
      <key>RunAtLoad</key><true/>
      <key>KeepAlive</key><true/>
      <key>StandardOutPath</key><string>/var/log/amneziawg-multi.log</string>
      <key>StandardErrorPath</key><string>/var/log/amneziawg-multi.log</string>
    </dict></plist>
    """
    let url = URL(fileURLWithPath: LocalDaemonPaths.launchdPlist)
    try plist.write(to: url, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
    let bootout = Process()
    bootout.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    bootout.arguments = ["bootout", "system", url.path]
    try? bootout.run()
    bootout.waitUntilExit()
    let bootstrap = Process()
    bootstrap.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    bootstrap.arguments = ["bootstrap", "system", url.path]
    try bootstrap.run()
    bootstrap.waitUntilExit()
    guard bootstrap.terminationStatus == 0 else {
        throw DaemonError.socketFailed(bootstrap.terminationStatus)
    }
    print("Installed \(LocalDaemonPaths.launchdPlist)")
}

let arguments = CommandLine.arguments
if let index = arguments.firstIndex(of: "--exec-as") {
    execAs(arguments: Array(arguments[(index + 1)...]))
}
if let index = arguments.firstIndex(of: "--launch"), index + 1 < arguments.count {
    launchViaDaemon(id: arguments[index + 1])
}

let server = DaemonServer()
var signalSources = [DispatchSourceSignal]()
for signalNumber in [SIGTERM, SIGINT] {
    signal(signalNumber, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: signalNumber, queue: .main)
    source.setEventHandler {
        server.shutdown()
    }
    source.resume()
    signalSources.append(source)
}

do {
    if arguments.contains("--install") {
        try installDaemon()
    } else if arguments.contains("--recover") {
        try recoverFromCommandLine()
    } else {
        try server.listen()
        server.restoreState()
        RunLoop.main.run()
    }
} catch {
    print("Fatal: \(error.localizedDescription)")
    exit(1)
}
