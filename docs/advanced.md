# Advanced: one hardware key per install

The simple HMAC in the README uses one shared secret. Anyone who copies that secret can sign. A hardware private key is harder to copy out. It does not make a compromised phone safe. A jailbroken or rooted phone can still ask the chip to sign.

Sample code:

| Piece | File |
|---|---|
| iOS Secure Enclave key, request signature, and App Attest at registration | `samples/ios/DeviceKey.swift` |
| Android Keystore key, request signature, and Play Integrity | `samples/android/DeviceKey.kt` |
| Registration, stored public key, signature check, nonce replay, integrity timer | `samples/device_registry.py` |

`samples/ios/DeviceKey.swift` is source for an app target. It uses the iOS SDK. `samples/android/DeviceKey.kt` is source for an Android module. Neither file runs in the computer tests.

`python3 samples/run_advanced_tests.py` generates a software P-256 key with openssl and checks the backend. That key is not a Secure Enclave key and not an Android Keystore key.

## What the phone sends

Registration is once.

1. The app asks the server for a challenge.
2. iOS creates a non-exportable P-256 key in the Secure Enclave and calls App Attest. The attestation hash is SHA-256 of the challenge, a zero byte, and the public key. Android creates a Keystore key and requests a Play Integrity token. The token's nonce is the challenge.
3. The app sends the public key and the attestation to `POST /api/v1/devices/register`.

A later request sends:

| Header | Value |
|---|---|
| `X-Install-Id` | The install id from registration |
| `X-Timestamp` | Unix time in milliseconds |
| `X-Nonce` | A new nonce, 16 to 128 characters |
| `X-Device-Signature` | Base64 DER ECDSA P-256 signature of the three lines below |

```text
TIMESTAMP
NONCE
BODY
```

The lines are joined the same way as the HMAC sample. There is no extra newline after the body. The signature is SHA-256 with ECDSA, not HMAC. There is no shared secret on this path.

The server loads the public key stored for that install. It rejects a nonce it has already accepted until that nonce expires. The window is 300 seconds, the same as the timestamp window.

Play Integrity is checked at registration and again on a 24 hour timer (`record_integrity_check`). It is not called from `verify_request`, and it is not the signature of the body.

## What the computer test does not do

`AppleAppAttest` and `PlayIntegrity` do not return `ok`. This sample does not bundle an App Attest root or a Google credential. With those unset, registration in production returns `ATTESTATION_NOT_CONFIGURED` and stores nothing.

The tests open the registry in development. `DevelopmentAttestation` accepts only the literal token `dev-ok`. That token is not an Apple or Google verdict. Do not use that checker in production. `registry_for_environment("production")` does not use it.

## The five steps

1. On first launch the app creates a non-exportable P-256 key in the iOS Secure Enclave, or in the Android Keystore when that device has a hardware-backed keystore. Many Android phones fall back to a software key, and a software key can be copied off a rooted phone.
2. The app registers the public key once, with an Apple App Attest attestation or a Google Play Integrity token, at `POST /api/v1/devices/register`.
3. The server checks that attestation with Apple or Google and stores the public key under the install id. Play Integrity is checked at registration and again on a timer. It is not called on every API request, and it is not the signature of the body.
4. An advanced request signs timestamp + nonce + body with the hardware private key. The server loads that install's public key. The nonce is stored until it expires so the same request cannot be replayed.
5. Older apps keep HMAC until they update. A worker process has no device key, so it keeps HMAC with no version header.

| Level | Caller has | Server checks |
|---|---|---|
| Simple | One shared secret | HMAC, four lines |
| Simple, during rotation | Secret chosen by `X-App-Version` | HMAC, five lines, or four lines when the version header is absent |
| Advanced | Hardware private key that stays on the device | Stored public key, after one registration |

Step 3 is the live call to Apple or Google. This sample does not make that call and does not invent a passing verdict. The signature check, the nonce store, and the timer are implemented and covered by the tests.
