import CryptoKit
import Foundation

// Small HMAC signer. Not an app target. No third-party SDK.
// Sort the query locally. Do not rebuild it with URLComponents.
// That API decodes and re-encodes, and the signature would change.

let sampleOriginalSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
let sampleVersion101Secret = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

enum SignError: Error {
    case unknownVersion(String)
    case secretMissing
}

func canonicalPathAndQuery(_ raw: String) -> String {
    guard let mark = raw.firstIndex(of: "?") else {
        return raw
    }
    let base = String(raw[..<mark])
    let query = String(raw[raw.index(after: mark)...])
    if query.isEmpty {
        return base
    }
    let pairs = splitOnAmpersand(query).sorted { pairKey($0).utf8.lexicographicallyPrecedes(pairKey($1).utf8) }
    return base + "?" + pairs.joined(separator: "&")
}

func canonicalString(
    method: String,
    pathAndQuery: String,
    timestamp: String,
    body: String,
    appVersion: String?
) -> String {
    var parts = [
        method.uppercased(with: Locale(identifier: "en_US_POSIX")),
        canonicalPathAndQuery(pathAndQuery),
        timestamp,
        body,
    ]
    if let appVersion {
        parts.append(appVersion)
    }
    return parts.joined(separator: "\n")
}

func signRequest(
    method: String,
    pathAndQuery: String,
    timestamp: String,
    body: String,
    appVersion: String? = nil,
    originalSecret: String = sampleOriginalSecret,
    version101Secret: String = sampleVersion101Secret
) throws -> String {
    let secret: String
    switch appVersion {
    case nil:
        secret = originalSecret
    case "1.0.0":
        secret = originalSecret
    case "1.0.1":
        secret = version101Secret
    default:
        throw SignError.unknownVersion(appVersion ?? "")
    }
    if secret.isEmpty {
        throw SignError.secretMissing
    }
    let message = canonicalString(
        method: method,
        pathAndQuery: pathAndQuery,
        timestamp: timestamp,
        body: body,
        appVersion: appVersion
    )
    let key = SymmetricKey(data: Data(secret.utf8))
    let code = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: key)
    return code.map { String(format: "%02x", $0) }.joined()
}

private func pairKey(_ pair: String) -> String {
    guard let mark = pair.firstIndex(of: "=") else {
        return pair
    }
    return String(pair[..<mark])
}

private func splitOnAmpersand(_ query: String) -> [String] {
    var pairs: [String] = []
    var current = ""
    for character in query {
        if character == "&" {
            pairs.append(current)
            current = ""
        } else {
            current.append(character)
        }
    }
    pairs.append(current)
    return pairs
}
