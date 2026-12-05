# Advanced: one hardware key per install

This note is not implemented in this repository. There is no Secure Enclave sample, no Android Keystore sample, no App Attest sample, and no Play Integrity sample.

The simple HMAC in the README uses one shared secret. Anyone who copies that secret can sign. A hardware private key is harder to copy out. It does not make a compromised phone safe. A jailbroken or rooted phone can still ask the chip to sign.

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
