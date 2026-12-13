import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

struct FinegramRoute: Codable, Equatable, Hashable {
    let host: String
    let port: UInt16
    let secret: String

    var secretData: Data? {
        let characters = Array(self.secret.utf8)
        guard characters.count >= 32, characters.count <= 542, characters.count.isMultiple(of: 2),
              characters.allSatisfy({ (48 ... 57).contains($0) || (97 ... 102).contains($0) }) else {
            return nil
        }
        let bytes = stride(from: 0, to: characters.count, by: 2).compactMap {
            UInt8(String(decoding: characters[$0 ..< $0 + 2], as: UTF8.self), radix: 16)
        }
        // MTProxy supports regular, padded (dd) and fake TLS (ee) secrets.
        switch bytes.count {
        case 16:
            return Data(bytes)
        case 17 where bytes.first == 0xdd:
            return Data(bytes)
        case 18 ... 271 where bytes.first == 0xee:
            let domain = String(decoding: bytes.dropFirst(17), as: UTF8.self)
            return Self.isHostname(domain) ? Data(bytes) : nil
        default:
            return nil
        }
    }

    static func isHostname(_ host: String) -> Bool {
        guard host.utf8.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return labels.count >= 2 && labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy { (48 ... 57).contains($0) || (97 ... 122).contains($0) || $0 == 45 }
        }
    }

    var isValid: Bool {
        self.port != 0 && Self.isHostname(self.host) && self.secretData != nil
    }
}

struct FinegramManifest: Decodable, Equatable {
    static let maxEnvelopeSize = 32 * 1024
    static let maxLifetime: TimeInterval = 180 * 24 * 60 * 60

    private struct Envelope: Decodable {
        let payload: Data
        let signature: Data
    }

    let schema: Int
    let revision: Int64
    let issuedAt: Int64
    let expiresAt: Int64
    let routes: [FinegramRoute]

    static func verify(_ data: Data, key: Curve25519.Signing.PublicKey, now: Date) -> Self? {
        let decoder = JSONDecoder()
        guard data.count <= Self.maxEnvelopeSize,
              let envelope = try? decoder.decode(Envelope.self, from: data),
              key.isValidSignature(envelope.signature, for: envelope.payload),
              let manifest = try? decoder.decode(Self.self, from: envelope.payload),
              manifest.schema == 1, manifest.revision > 0, manifest.issuedAt > 0,
              Double(manifest.issuedAt) <= now.timeIntervalSince1970 + 300,
              manifest.expiresAt > manifest.issuedAt,
              Double(manifest.expiresAt - manifest.issuedAt) <= Self.maxLifetime,
              manifest.routes.count <= 16,
              Set(manifest.routes).count == manifest.routes.count,
              manifest.routes.allSatisfy({ $0.isValid }) else {
            return nil
        }
        return manifest
    }

    func canReplace(_ previous: Self?, at now: Date) -> Bool {
        guard self.isCurrent(at: now) else { return false }
        guard let previous else { return true }
        return self.revision > previous.revision || self == previous
    }

    func isCurrent(at now: Date) -> Bool {
        Double(self.expiresAt) > now.timeIntervalSince1970
    }
}
