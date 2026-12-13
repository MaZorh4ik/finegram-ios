import Foundation

struct FinegramRouteSelection {
    private(set) var route: FinegramRoute?
    private var stalledSince: TimeInterval?

    mutating func reset(at now: TimeInterval) {
        self.route = nil
        self.stalledSince = now
    }

    mutating func evaluate(routes: [FinegramRoute], preferred: FinegramRoute?, online: Bool, active: Bool, now: TimeInterval) {
        if let route = self.route, !routes.contains(route) {
            self.route = nil
            self.stalledSince = now
            return
        }
        guard active && !online else {
            self.stalledSince = nil
            return
        }
        guard let stalledSince = self.stalledSince else {
            self.stalledSince = now
            return
        }
        let timeout: TimeInterval = self.route == nil ? 12 : 15
        guard !routes.isEmpty, now - stalledSince >= timeout else { return }
        var ordered = routes
        if let preferred, let index = ordered.firstIndex(of: preferred) {
            ordered.remove(at: index)
            ordered.insert(preferred, at: 0)
        }
        let currentIndex = self.route.flatMap { ordered.firstIndex(of: $0) }
        let nextIndex = currentIndex.map { $0 + 1 } ?? 0
        self.route = nextIndex < ordered.count ? ordered[nextIndex] : nil
        self.stalledSince = now
    }
}
