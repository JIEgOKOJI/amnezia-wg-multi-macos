// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Darwin
import Foundation

final class LocalDaemonClient {
    static let shared = LocalDaemonClient()
    static var activeTunnelName: String?

    enum ClientError: Error, LocalizedError {
        case unavailable(Int32)
        case invalidResponse
        case daemonError(String)

        var errorDescription: String? {
            switch self {
            case .unavailable(let code):
                return "Multi-tunnel daemon is unavailable (\(String(cString: strerror(code)))). Install it with: sudo \"\(LocalDaemonClient.daemonExecutablePath)\" --install"
            case .invalidResponse:
                return "Invalid response from multi-tunnel daemon"
            case .daemonError(let message):
                return message
            }
        }
    }

    func save(_ document: MultiTunnelProfileDocument, activate: Bool,
              completion: @escaping (Error?) -> Void) {
        send(LocalDaemonRequest(command: .save, profile: document)) { [weak self] result in
            switch result {
            case .success:
                if activate {
                    self?.start(completion: completion)
                } else {
                    completion(nil)
                }
            case .failure(let error):
                completion(error)
            }
        }
    }

    func start(completion: @escaping (Error?) -> Void) {
        send(LocalDaemonRequest(command: .start)) { result in
            switch result {
            case .success: completion(nil)
            case .failure(let error): completion(error)
            }
        }
    }

    func stop(completion: @escaping (Error?) -> Void) {
        send(LocalDaemonRequest(command: .stop)) { result in
            switch result {
            case .success: completion(nil)
            case .failure(let error): completion(error)
            }
        }
    }

    func status(completion: @escaping (Result<(isRunning: Bool, connectedTunnels: [String]), Error>) -> Void) {
        send(LocalDaemonRequest(command: .status)) { result in
            switch result {
            case .success(let response):
                completion(.success((response.status == "running", response.connectedTunnels ?? [])))
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    private func send(_ request: LocalDaemonRequest, completion: @escaping (Result<LocalDaemonResponse, Error>) -> Void) {
        send(request) { response, error in
            if let error = error {
                completion(.failure(error))
            } else if let response = response {
                if response.status == "error" {
                    completion(.failure(ClientError.daemonError(response.message ?? "Unknown daemon error")))
                } else {
                    completion(.success(response))
                }
            } else {
                completion(.failure(ClientError.invalidResponse))
            }
        }
    }

    private func send(_ request: LocalDaemonRequest, completion: @escaping (LocalDaemonResponse?, Error?) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let response = try LocalDaemonConnection.send(request)
                DispatchQueue.main.async {
                    completion(response, nil)
                }
            } catch LocalDaemonConnectionError.unavailable(let code) {
                DispatchQueue.main.async {
                    completion(nil, ClientError.unavailable(code))
                }
            } catch {
                DispatchQueue.main.async {
                    completion(nil, error)
                }
            }
        }
    }

    // MARK: - Emergency recovery

    /// Path of the daemon binary inside the installed app (used in the manual recovery command).
    static var daemonExecutablePath: String {
        return Bundle.main.bundleURL.appendingPathComponent("Contents/PlugIns/AmneziaWGDaemon").path
    }

    static var manualRecoveryCommand: String {
        return "sudo \"\(daemonExecutablePath)\" --recover"
    }

    func recover(completion: @escaping (Error?) -> Void) {
        send(LocalDaemonRequest(command: .recover)) { result in
            switch result {
            case .success:
                LocalDaemonClient.activeTunnelName = nil
                completion(nil)
            case .failure(let error):
                completion(error)
            }
        }
    }

    // MARK: - App restrictions

    func appRestrictions(completion: @escaping (Result<[AppRestriction], Error>) -> Void) {
        send(LocalDaemonRequest(command: .listAppRestrictions)) { result in
            completion(result.map { $0.appRestrictions ?? [] })
        }
    }

    func setAppRestrictions(_ restrictions: [AppRestriction], completion: @escaping (Result<[AppRestriction], Error>) -> Void) {
        send(LocalDaemonRequest(command: .setAppRestrictions, appRestrictions: restrictions)) { result in
            completion(result.map { $0.appRestrictions ?? [] })
        }
    }

    func launchApp(_ restriction: AppRestriction, completion: @escaping (Error?) -> Void) {
        send(LocalDaemonRequest(command: .launchApp, restrictionID: restriction.id)) { result in
            switch result {
            case .success: completion(nil)
            case .failure(let error): completion(error)
            }
        }
    }
}
