import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

@main
struct RoutingChecks {
    static func main() throws {
        if CommandLine.arguments.count == 2 {
            try self.verifyBootstrap(at: CommandLine.arguments[1])
            return
        }
        try self.verifyManifest()
        self.verifyRouteSelection()
        print("Signed-manifest and route selection checks passed.")
    }

    private static let routeA = FinegramRoute(host: "a.example.net", port: 443, secret: String(repeating: "00", count: 16))
    private static let routeB = FinegramRoute(host: "b.example.net", port: 443, secret: "dd" + String(repeating: "01", count: 16))

    private static func verifyManifest() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let otherKey = Curve25519.Signing.PrivateKey().publicKey
        let now = Date(timeIntervalSince1970: 1_800_000_000)

        func envelope(revision: Int, lifetime: Int = 3_600, host: String = "relay.example.net", tamper: Bool = false) throws -> Data {
            var payload = try JSONSerialization.data(withJSONObject: [
                "schema": 1, "revision": revision, "issuedAt": 1_800_000_000, "expiresAt": 1_800_000_000 + lifetime,
                "routes": [["host": host, "port": 443, "secret": self.routeB.secret]],
            ])
            let signature = try privateKey.signature(for: payload)
            if tamper { payload.append(0x20) }
            return try JSONSerialization.data(withJSONObject: [
                "payload": payload.base64EncodedString(), "signature": signature.base64EncodedString(),
            ])
        }

        let good = try envelope(revision: 10)
        let forged = try envelope(revision: 11, tamper: true)
        let malformed = try envelope(revision: 11, host: "user@relay.example.net")
        let longLived = try envelope(revision: 11, lifetime: 200 * 24 * 60 * 60)
        let older = try envelope(revision: 9)
        let equalButChanged = try envelope(revision: 10, host: "other.example.net")
        let newer = try envelope(revision: 11)
        let key = privateKey.publicKey
        let verified = FinegramManifest.verify(good, key: key, now: now)
        precondition(verified?.routes.count == 1 && verified?.revision == 10)
        precondition(FinegramManifest.verify(good, key: otherKey, now: now) == nil)
        precondition(FinegramManifest.verify(forged, key: key, now: now) == nil)
        precondition(FinegramManifest.verify(malformed, key: key, now: now) == nil)
        precondition(FinegramManifest.verify(longLived, key: key, now: now) == nil)
        precondition(FinegramManifest.verify(good, key: key, now: now.addingTimeInterval(-301)) == nil)
        precondition(FinegramManifest.verify(older, key: key, now: now)?.canReplace(verified, at: now) == false)
        precondition(FinegramManifest.verify(equalButChanged, key: key, now: now)?.canReplace(verified, at: now) == false)
        precondition(FinegramManifest.verify(newer, key: key, now: now)?.canReplace(verified, at: now) == true)
        precondition(verified?.canReplace(nil, at: now.addingTimeInterval(3_600)) == false)
    }

    private static func verifyRouteSelection() {
        let a = self.routeA
        let b = self.routeB
        let routes = [a, b]
        var selection = FinegramRouteSelection()
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 0)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 11)
        precondition(selection.route == nil)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 12)
        precondition(selection.route == b)
        selection.evaluate(routes: routes, preferred: b, online: true, active: true, now: 28)
        precondition(selection.route == b)
        selection.evaluate(routes: routes, preferred: b, online: false, active: false, now: 40)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 100)
        precondition(selection.route == b)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 115)
        precondition(selection.route == a)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 130)
        precondition(selection.route == nil)
        selection.evaluate(routes: routes, preferred: b, online: false, active: true, now: 142)
        precondition(selection.route == b)
        selection.evaluate(routes: [a], preferred: b, online: true, active: true, now: 145)
        precondition(selection.route == nil)
        selection.evaluate(routes: [a], preferred: b, online: false, active: true, now: 157)
        precondition(selection.route == a)
        selection.reset(at: 158)
        precondition(selection.route == nil)
    }

    private static func verifyBootstrap(at path: String) throws {
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: URL(fileURLWithPath: path)), format: nil)
        guard let info = plist as? [String: Any], let bootstrap = info["FinegramRoutingBootstrap"] as? String else { return }
        guard let rawKey = (info["FinegramRoutingPublicKey"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: rawKey),
              let data = Data(base64Encoded: bootstrap),
              let manifest = FinegramManifest.verify(data, key: key, now: Date()),
              manifest.isCurrent(at: Date()) else {
            throw NSError(domain: "Bootstrap manifest signature or validity", code: 1)
        }
        print("Verified the bundled signed manifest (revision \(manifest.revision)).")
    }
}
