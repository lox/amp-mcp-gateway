import CryptoKit
import Foundation
import Security

/// The wire format shared with the gateway's local relay endpoint.
public enum RelayProtocol {
    static let context = "amp-mcp-gateway local relay v1"

    /// The exact bytes a device signs. The action and gateway origin bind a
    /// signature to one purpose on one gateway.
    public static func message(action: String, origin: String, value: String) -> Data {
        Data("\(context)\n\(action)\n\(origin)\n\(value)".utf8)
    }

    /// The gateway origin for a URL, such as `https://gateway.example`.
    /// Plain HTTP is accepted only for loopback, like the gateway itself.
    public static func origin(of url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), url.user == nil else {
            return nil
        }
        let loopback = ["localhost", "127.0.0.1", "::1"].contains(host)
        guard scheme == "https" || (scheme == "http" && loopback) else { return nil }
        var origin = "\(scheme)://\(host.contains(":") ? "[\(host)]" : host)"
        if let port = url.port { origin += ":\(port)" }
        return origin
    }
}

/// The device's P-256 signing key. The gateway pins its public key when the
/// owner approves pairing; every connection signs a fresh challenge with it.
public struct RelayIdentity: Sendable {
    let privateKey: P256.Signing.PrivateKey

    public init(privateKey: P256.Signing.PrivateKey) { self.privateKey = privateKey }

    /// Base64 SubjectPublicKeyInfo DER, the form the gateway pins.
    public var publicKey: String { privateKey.publicKey.derRepresentation.base64EncodedString() }

    /// Hex SHA-256 of the public key; routes connections to the right account.
    public var fingerprint: String {
        SHA256.hash(data: privateKey.publicKey.derRepresentation).map { String(format: "%02x", $0) }.joined()
    }

    /// The code the owner compares with the gateway dashboard.
    public var code: String {
        let prefix = fingerprint.prefix(8).uppercased()
        return "\(prefix.prefix(4))-\(prefix.suffix(4))"
    }

    public func sign(action: String, origin: String, value: String) throws -> String {
        try privateKey.signature(for: RelayProtocol.message(action: action, origin: origin, value: value))
            .derRepresentation.base64EncodedString()
    }

    public static func loadOrCreate(from store: KeyStore) throws -> RelayIdentity {
        if let raw = try store.load() {
            return RelayIdentity(privateKey: try P256.Signing.PrivateKey(rawRepresentation: raw))
        }
        let key = P256.Signing.PrivateKey()
        try store.save(key.rawRepresentation)
        return RelayIdentity(privateKey: key)
    }
}

public protocol KeyStore: Sendable {
    func load() throws -> Data?
    func save(_ raw: Data) throws
    func delete() throws
}

public struct KeychainError: Error, CustomStringConvertible {
    public let status: OSStatus
    public var description: String { "Keychain error \(status)" }
}

/// Stores the private key as a generic password in the login Keychain,
/// readable only on this device after first unlock.
public struct KeychainKeyStore: KeyStore {
    let service: String
    let account = "signing-key"

    public init(service: String) { self.service = service }

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    public func load() throws -> Data? {
        var query = self.query
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        return item as? Data
    }

    public func save(_ raw: Data) throws {
        var attributes = query
        attributes[kSecValueData as String] = raw
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        attributes[kSecAttrLabel as String] = "Amp local relay signing key"
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    public func delete() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }
}
