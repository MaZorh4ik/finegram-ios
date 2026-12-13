import Foundation
import CryptoKit
import SwiftSignalKit
import class Network.NWPathMonitor

private final class FinegramManifestRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private final class FinegramRoutingConfiguration: @unchecked Sendable {
    static let shared = FinegramRoutingConfiguration()

    private static let enabledKey = "FinegramRoutingEnabled"
    private static let manifestKey = "FinegramRoutingManifest"
    private static let preferredKey = "FinegramRoutingLastWorkingRoute"
    private let queue = Queue(name: "FinegramRoutingConfiguration")
    private let defaults = UserDefaults.standard
    private let key: Curve25519.Signing.PublicKey?
    private let mirrors: [URL]
    private let manifest: Atomic<FinegramManifest?>
    private let preferred: Atomic<FinegramRoute?>
    private var refreshTask: Task<Void, Never>?
    private var nextRefresh: TimeInterval = 0

    let enabled: ValuePromise<Bool>
    var isConfigured: Bool { self.key != nil && !self.mirrors.isEmpty }
    var lastWorkingRoute: FinegramRoute? { self.preferred.with { $0 } }

    private init() {
        let info = Bundle.main.infoDictionary ?? [:]
        let defaults = UserDefaults.standard
        self.key = (info["FinegramRoutingPublicKey"] as? String)
            .flatMap { Data(base64Encoded: $0) }
            .flatMap { try? Curve25519.Signing.PublicKey(rawRepresentation: $0) }
        self.mirrors = (info["FinegramRoutingMirrors"] as? [String] ?? []).prefix(4).compactMap { value in
            guard let url = URL(string: value), url.scheme == "https", url.user == nil,
                  url.password == nil, url.fragment == nil, url.query == nil,
                  let host = url.host, FinegramRoute.isHostname(host) else { return nil }
            return url
        }
        let now = Date()
        let cached = defaults.data(forKey: Self.manifestKey)
        let bootstrap = (info["FinegramRoutingBootstrap"] as? String).flatMap { Data(base64Encoded: $0) }
        let key = self.key
        let cachedManifest = cached.flatMap { data in
            key.flatMap { FinegramManifest.verify(data, key: $0, now: now) }
        }
        let bootstrapManifest = bootstrap.flatMap { data in
            key.flatMap { FinegramManifest.verify(data, key: $0, now: now) }
        }
        if let bootstrapManifest, bootstrapManifest.canReplace(cachedManifest, at: now),
           bootstrapManifest.revision > (cachedManifest?.revision ?? 0) {
            self.manifest = Atomic(value: bootstrapManifest)
            defaults.set(bootstrap, forKey: Self.manifestKey)
        } else {
            self.manifest = Atomic(value: cachedManifest)
        }
        self.preferred = Atomic(value: defaults.data(forKey: Self.preferredKey).flatMap {
            try? JSONDecoder().decode(FinegramRoute.self, from: $0)
        })
        self.enabled = ValuePromise(defaults.object(forKey: Self.enabledKey) as? Bool ?? true, ignoreRepeated: true)
    }

    func setEnabled(_ value: Bool) {
        self.queue.async {
            self.defaults.set(value, forKey: Self.enabledKey)
            self.enabled.set(value)
            if !value {
                self.refreshTask?.cancel()
            }
            self.nextRefresh = 0
        }
    }

    func availableRoutes(now: Date) -> [FinegramRoute] {
        self.manifest.with { manifest in
            guard let manifest, manifest.isCurrent(at: now) else { return [] }
            return manifest.routes
        }
    }

    func recordWorking(_ route: FinegramRoute) {
        self.queue.async {
            guard self.lastWorkingRoute != route, let data = try? JSONEncoder().encode(route) else { return }
            self.defaults.set(data, forKey: Self.preferredKey)
            _ = self.preferred.swap(route)
        }
    }

    func refreshIfNeeded() {
        self.queue.async {
            let time = ProcessInfo.processInfo.systemUptime
            guard self.refreshTask == nil, time >= self.nextRefresh, let key = self.key,
                  !self.mirrors.isEmpty, self.defaults.object(forKey: Self.enabledKey) as? Bool != false else { return }
            let mirrors = self.mirrors
            let previous = self.manifest.with { $0 }
            self.refreshTask = Task { [weak self] in
                let result = await Self.fetch(mirrors: mirrors, key: key, previous: previous)
                let cancelled = Task.isCancelled
                self?.queue.async { [weak self] in
                    guard let self else { return }
                    self.refreshTask = nil
                    guard !cancelled, self.defaults.object(forKey: Self.enabledKey) as? Bool != false else { return }
                    if let (manifest, data) = result, manifest.revision > (previous?.revision ?? 0) {
                        self.defaults.set(data, forKey: Self.manifestKey)
                        _ = self.manifest.swap(manifest)
                    }
                    self.nextRefresh = ProcessInfo.processInfo.systemUptime + (result == nil ? 60 : 20 * 60)
                }
            }
        }
    }

    private static func fetch(mirrors: [URL], key: Curve25519.Signing.PublicKey, previous: FinegramManifest?) async -> (FinegramManifest, Data)? {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 15
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let delegate = FinegramManifestRedirectPolicy()
        var best: (FinegramManifest, Data)?
        for mirror in mirrors {
            if Task.isCancelled { break }
            var request = URLRequest(url: mirror, cachePolicy: .reloadIgnoringLocalCacheData)
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            do {
                let (bytes, response) = try await session.bytes(for: request, delegate: delegate)
                guard let response = response as? HTTPURLResponse, response.statusCode == 200,
                      response.url == mirror, response.expectedContentLength <= FinegramManifest.maxEnvelopeSize else { continue }
                var data = Data()
                for try await byte in bytes {
                    data.append(byte)
                    if data.count > FinegramManifest.maxEnvelopeSize { break }
                }
                let now = Date()
                guard let candidate = FinegramManifest.verify(data, key: key, now: now),
                      candidate.canReplace(previous, at: now),
                      candidate.revision > (best?.0.revision ?? 0) else { continue }
                best = (candidate, data)
            } catch {
                continue
            }
        }
        return best
    }
}

public var finegramAutomaticRoutingAvailable: Bool {
    FinegramRoutingConfiguration.shared.isConfigured
}

public func finegramAutomaticRoutingEnabled() -> Signal<Bool, NoError> {
    FinegramRoutingConfiguration.shared.enabled.get()
}

public func setFinegramAutomaticRoutingEnabled(_ value: Bool) {
    FinegramRoutingConfiguration.shared.setEnabled(value)
}

final class FinegramRoutingController {
    private let queue: Queue
    private let monitor = NWPathMonitor()
    private let configuration = FinegramRoutingConfiguration.shared
    private let updateProxy: (ProxyServerSettings?) -> Void
    private let subscriptions = DisposableSet()
    private var timer: SwiftSignalKit.Timer?
    private var manualServer: ProxyServerSettings?
    private var appliedServer: ProxyServerSettings?
    private var selection = FinegramRouteSelection()
    private var status: ConnectionStatus = .waitingForNetwork
    private var active = false
    private var networkAvailable = false
    private var enabled = false

    init(queue: Queue, manualServer: ProxyServerSettings?, connectionStatus: Signal<ConnectionStatus, NoError>, keepConnection: Signal<Bool, NoError>, updateProxy: @escaping (ProxyServerSettings?) -> Void) {
        self.queue = queue
        self.manualServer = manualServer
        self.appliedServer = manualServer
        self.updateProxy = updateProxy
        self.monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.networkAvailable = path.status == .satisfied
            self.evaluate()
        }
        self.monitor.start(queue: queue.queue)
        self.subscriptions.add((connectionStatus |> deliverOn(queue)).start(next: { [weak self] status in
            self?.status = status
            self?.evaluate()
        }))
        self.subscriptions.add((keepConnection |> distinctUntilChanged |> deliverOn(queue)).start(next: { [weak self] active in
            self?.active = active
            self?.updateTimer()
        }))
        self.subscriptions.add((self.configuration.enabled.get() |> deliverOn(queue)).start(next: { [weak self] enabled in
            self?.enabled = enabled
            self?.updateTimer()
        }))
    }

    func setManualServer(_ server: ProxyServerSettings?) {
        self.queue.async {
            guard self.manualServer != server else { return }
            self.manualServer = server
            self.updateTimer()
        }
    }

    private func updateTimer() {
        if self.active && self.enabled && self.manualServer == nil {
            if self.timer == nil {
                let timer = SwiftSignalKit.Timer(timeout: 2, repeat: true, completion: { [weak self] in
                    self?.evaluate()
                }, queue: self.queue)
                self.timer = timer
                timer.start()
            }
        } else {
            self.timer?.invalidate()
            self.timer = nil
        }
        self.evaluate()
    }

    private func evaluate() {
        let time = ProcessInfo.processInfo.systemUptime
        guard self.enabled && self.manualServer == nil else {
            self.selection.reset(at: time)
            self.apply(self.manualServer)
            return
        }

        let canConnect = self.active && self.networkAvailable
        if canConnect {
            self.configuration.refreshIfNeeded()
        }
        let online: Bool
        switch self.status {
        case let .online(address), let .updating(address):
            online = address == self.appliedServer?.host
        default:
            online = false
        }
        if canConnect, case .online = self.status, online, let route = self.selection.route {
            self.configuration.recordWorking(route)
        }
        self.selection.evaluate(routes: self.configuration.availableRoutes(now: Date()), preferred: self.configuration.lastWorkingRoute, online: online, active: canConnect, now: time)
        let server = self.selection.route.flatMap { route in
            route.secretData.map { ProxyServerSettings(host: route.host, port: Int32(route.port), connection: .mtp(secret: $0)) }
        }
        self.apply(server)
    }

    private func apply(_ server: ProxyServerSettings?) {
        guard self.appliedServer != server else { return }
        self.appliedServer = server
        self.status = .waitingForNetwork
        self.updateProxy(server)
    }

    deinit {
        self.monitor.cancel()
        self.timer?.invalidate()
        self.subscriptions.dispose()
    }
}
