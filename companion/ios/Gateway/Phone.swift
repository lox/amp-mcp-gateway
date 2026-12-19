import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum InterruptionMode: String, Sendable {
    case never, requested, always
}

struct Receipt: Identifiable, Codable, Sendable {
    let id, tool, connection, account, thread, project, status, arguments, digest: String
    let shared: Bool
    let alertGroup: String?
    let urgent: Bool?
    let urgencyReason: String?
    let created, expires: Int64
}

final class Phone: Sendable {
    let origin: String
    let code: String
    private let pairing: Pairing

    private struct Pairing: Codable, Sendable {
        let origin, owner, code: String
        let read, sign: Data
    }

    private init(_ pairing: Pairing) {
        self.pairing = pairing
        origin = pairing.origin
        code = pairing.code
    }

    struct PairingLink: Sendable {
        let origin: String
        fileprivate let owner, token: String
    }

    static func parseLink(_ link: String) throws -> PairingLink {
        guard var url = URLComponents(string: link, encodingInvalidCharacters: false),
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.percentEncodedPath == "/iphone", url.query == nil,
              let fragment = url.percentEncodedFragment else { throw Failure.link }
        let parts = fragment.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, let owner = parts[0].removingPercentEncoding,
              owner.wholeMatch(of: #/[a-zA-Z0-9_-]+/#) != nil,
              parts[1].wholeMatch(of: #/[A-Z2-7]{26,}/#) != nil else { throw Failure.link }
        url.fragment = nil
        url.path = ""
        guard let origin = url.string else { throw Failure.link }
        if url.scheme != "https" {
            #if targetEnvironment(simulator)
            guard origin == "http://localhost:8080" else { throw Failure.link }
            #else
            throw Failure.link
            #endif
        }

        return PairingLink(origin: origin, owner: owner, token: String(parts[1]))
    }

    static func pair(_ link: PairingLink) async throws -> Phone {
        let read = try makeKey(decision: false)
        let sign = try makeKey(decision: true)
        let code = SHA256.hash(data: read.publicKey + sign.publicKey).prefix(6)
            .map { String(format: "%02x", $0) }.joined()
        let phone = Phone(Pairing(origin: link.origin, owner: link.owner, code: code, read: read.key, sign: sign.key))
        _ = try await phone.post([
            "action": "pair", "token": link.token,
            "read": read.publicKey.base64EncodedString(), "sign": sign.publicKey.base64EncodedString(),
        ], expecting: 204)
        try phone.save()
        return phone
    }

    func inbox() async throws -> [Receipt] {
        try await Self.decode([Receipt].self, from: request(.inbox)).sorted { $0.urgent == true && $1.urgent != true }
    }

    func receipt(_ id: String) async throws -> Receipt {
        try await Self.decode(Receipt.self, from: request(.receipt, id: id))
    }

    func notification(_ reference: String) async throws -> Receipt {
        try await Self.decode(Receipt.self, from: request(.notification, id: reference))
    }

    func decide(_ receipt: Receipt, approve: Bool) async throws -> Receipt {
        let data = try await request(approve ? .approve : .deny, id: receipt.id, digest: receipt.digest)
        return try Self.decode(Receipt.self, from: data)
    }

    func register(_ token: String, start: String, timeSensitive: InterruptionMode) async throws {
        _ = try await request(.grouped, id: timeSensitive.rawValue, digest: start, token: token)
    }

    func registerActivity(_ session: String, token: String) async throws {
        _ = try await request(.activity, id: session, token: token)
    }

    private enum Action: String { case inbox, receipt, notification, approve, deny, grouped, activity }
    private struct Challenge: Decodable { let nonce: String }

    private func request(_ action: Action, id: String = "", digest: String = "", token: String = "") async throws -> Data {
        let challenge = try await post(["action": "challenge", "code": code])
        let nonce = try Self.decode(Challenge.self, from: challenge).nonce
        let fields = ["gateway-phone-v1", origin, pairing.owner, code, nonce, action.rawValue, id, digest, token]
        guard !nonce.isEmpty, fields.allSatisfy({ $0.rangeOfCharacter(from: .newlines) == nil }) else {
            throw Failure.response
        }
        let message = Data(fields.joined(separator: "\n").utf8)
        let signature = try sign(message, action: action)
        return try await post([
            "action": action.rawValue, "code": code, "nonce": nonce, "id": id,
            "digest": digest, "token": token, "signature": signature,
        ], expecting: action == .grouped || action == .activity ? 204 : 200)
    }

    private static func makeKey(decision: Bool) throws -> (key: Data, publicKey: Data) {
        #if targetEnvironment(simulator)
        let key = P256.Signing.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
        #else
        let flags: SecAccessControlCreateFlags = decision ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil
        ), let key = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
            throw Failure.keys
        }
        return (key.dataRepresentation, key.publicKey.x963Representation)
        #endif
    }

    private func sign(_ message: Data, action: Action) throws -> String {
        let decision = action == .approve || action == .deny
        let data = decision ? pairing.sign : pairing.read
        do {
            #if targetEnvironment(simulator)
            let key = try P256.Signing.PrivateKey(rawRepresentation: data)
            #else
            let context = LAContext()
            defer { context.invalidate() }
            if decision {
                context.localizedReason = action == .approve
                    ? String(localized: "Approve this gateway request.")
                    : String(localized: "Deny this gateway request.")
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: context)
            #endif
            return try key.signature(for: message).derRepresentation.base64EncodedString()
        } catch {
            throw decision ? Failure.authentication : Failure.keys
        }
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.urlCredentialStorage = nil
        // A signed inbox read needs two requests within iOS's 30-second background budget.
        config.timeoutIntervalForResource = 10
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }()

    private func post(_ body: [String: String], expecting status: Int = 200) async throws -> Data {
        guard let url = URL(string: origin + "/phone") else { throw Failure.link }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.setValue(pairing.owner, forHTTPHeaderField: "X-Gateway-Owner")
        guard let encoded = try? JSONEncoder().encode(body) else { throw Failure.response }
        request.httpBody = encoded
        let result: (Data, URLResponse)
        do {
            result = try await Self.session.data(for: request)
        } catch {
            throw Failure.network
        }
        guard let response = result.1 as? HTTPURLResponse else { throw Failure.response }
        guard response.statusCode == status else { throw Failure.status(response.statusCode) }
        return result.0
    }

    private static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        guard let value = try? JSONDecoder().decode(type, from: data) else { throw Failure.response }
        return value
    }

    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "gateway-phone-v1",
         kSecAttrAccount as String: "pairing"]
    }

    static func load() throws -> Phone? {
        var query = Self.query
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data,
              let pairing = try? JSONDecoder().decode(Pairing.self, from: data) else { throw Failure.storage }
        return Phone(pairing)
    }

    private func save() throws {
        guard let data = try? JSONEncoder().encode(pairing) else { throw Failure.storage }
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let status = SecItemUpdate(Self.query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            let item = Self.query.merging(attributes) { _, value in value }
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw Failure.storage }
        } else if status != errSecSuccess {
            throw Failure.storage
        }
    }

    func forget() throws {
        let status = SecItemDelete(Self.query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.storage }
    }

    enum Failure: LocalizedError {
        case link, keys, authentication, storage, network, response, status(Int)

        var errorDescription: String? {
            switch self {
            case .link: return String(localized: "Invalid gateway pairing link.")
            case .keys: return String(localized: "Cannot use the device keys. Check biometric enrollment and pair again.")
            case .authentication: return String(localized: "Biometric confirmation failed or was cancelled.")
            case .storage: return String(localized: "Could not access the pairing in Keychain.")
            case .network: return String(localized: "Could not confirm the result. Refresh before trying again.")
            case .response: return String(localized: "The gateway returned an invalid response.")
            case .status(let status): return String(localized: "Unexpected gateway response (HTTP \(status)).")
            }
        }
    }
}
