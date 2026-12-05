import CryptoKit
import DeviceCheck
import Foundation
import Security

// One P-256 key in the Secure Enclave for this install.
// The private key is not exported. A hardware key is harder to copy out.
// A jailbroken phone can still ask the chip to sign. This sample does not
// claim otherwise.
//
// App Attest runs once, at registration. It is not the signature of each
// request. Each request is signed with the Secure Enclave key below.
//
// This file is sample source for an app target. It is not a program, and it
// does not run in the tests. The computer tests use a software key against
// samples/device_registry.py.

enum DeviceKeyError: Error {
    case secureEnclaveUnavailable
    case publicKeyUnavailable
    case signatureFailed
    case attestUnsupported
    case attestFailed
}

enum DeviceCanonical {
    // Same bytes as the backend: three lines joined by a newline, no extra
    // newline after the body. An empty body ends with the newline after the nonce.
    static func message(timestamp: String, nonce: String, body: String) -> Data {
        let text = [timestamp, nonce, body].joined(separator: "\n")
        return Data(text.utf8)
    }

    // Binds the public key to the one-time challenge. The server recomputes
    // this hash when it checks the App Attest attestation.
    static func registrationHash(challenge: String, publicKey: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: Data(challenge.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: publicKey)
        return Data(hasher.finalize())
    }
}

struct SecureEnclaveDeviceKey {
    let installId: String

    private var tag: Data {
        Data("device-key.\(installId)".utf8)
    }

    func createOrLoad() throws -> SecKey {
        if let existing = load() {
            return existing
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &error
        ) else {
            throw error?.takeRetainedValue() ?? DeviceKeyError.secureEnclaveUnavailable
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error?.takeRetainedValue() ?? DeviceKeyError.secureEnclaveUnavailable
        }
        return key
    }

    // Uncompressed point, 0x04 || X || Y. The backend accepts this as base64.
    func publicKeyBytes() throws -> Data {
        let privateKey = try createOrLoad()
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw DeviceKeyError.publicKeyUnavailable
        }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw error?.takeRetainedValue() ?? DeviceKeyError.publicKeyUnavailable
        }
        return data
    }

    // DER ECDSA-Sig-Value, base64. Header X-Device-Signature.
    func sign(timestamp: String, nonce: String, body: String) throws -> String {
        let privateKey = try createOrLoad()
        let message = DeviceCanonical.message(timestamp: timestamp, nonce: nonce, body: body)
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &error
        ) as Data? else {
            throw error?.takeRetainedValue() ?? DeviceKeyError.signatureFailed
        }
        return signature.base64EncodedString()
    }

    // Call once. Send the returned attestation with the public key to
    // POST /api/v1/devices/register. Do not call this on later API requests.
    func attest(challenge: String, completion: @escaping (Result<Data, Error>) -> Void) {
        let service = DCAppAttestService.shared
        guard service.isSupported else {
            completion(.failure(DeviceKeyError.attestUnsupported))
            return
        }
        do {
            let publicKey = try publicKeyBytes()
            let hash = DeviceCanonical.registrationHash(challenge: challenge, publicKey: publicKey)
            service.generateKey { keyId, error in
                if let error {
                    completion(.failure(error))
                    return
                }
                guard let keyId else {
                    completion(.failure(DeviceKeyError.attestFailed))
                    return
                }
                service.attestKey(keyId, clientDataHash: hash) { attestation, attestError in
                    if let attestError {
                        completion(.failure(attestError))
                        return
                    }
                    guard let attestation else {
                        completion(.failure(DeviceKeyError.attestFailed))
                        return
                    }
                    completion(.success(attestation))
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    private func load() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            return nil
        }
        return (item as! SecKey)
    }
}
