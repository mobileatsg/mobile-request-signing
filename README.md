# mobile-request-signing

A teaching sample for signing mobile API requests. It is not an app.

Two levels:

- **Simple.** A shared HMAC secret, a four-line signed string, and an optional fifth line when the caller sends a version. The code in this repository implements this level.
- **Advanced.** Each install has its own P-256 key. iOS keeps it in the Secure Enclave. Android keeps it in the Keystore. The server stores the public key after registration and checks a signature of the timestamp, the nonce, and the body. Read [docs/advanced.md](docs/advanced.md).

The sample host is `https://api.example.com`. One host is left unsigned: `legacy.example.com`.

## Headers

Send these on a request that must be signed:

| Header | Value |
|---|---|
| `X-Timestamp` | Unix time in milliseconds, as a decimal integer |
| `X-Signature` | Lowercase hex HMAC-SHA256, 64 characters |
| `X-App-Version` | Optional. Absent, `1.0.0`, or `1.0.1` |

The HMAC key is the UTF-8 bytes of the secret string. Do not hex-decode the secret.

## Canonical string

Four lines joined by a newline. This is the same byte string as the bash `printf` below. There is no extra newline after the last line.

```text
METHOD
PATH_AND_QUERY
TIMESTAMP
BODY
```

- `METHOD` is uppercase.
- `PATH_AND_QUERY` is the path, then `?` and the query only when the query is non-empty.
- `TIMESTAMP` is the same digits as `X-Timestamp`. The sample does not treat a 10-digit seconds value as milliseconds.
- `BODY` is the raw UTF-8 body. It is an empty string when there is no body. Send JSON only. Do not send multipart.

An empty body is still the fourth line, so the signed bytes end with the newline that separates the timestamp from that empty line.

A newer build adds a fifth line. That line is the same text as `X-App-Version`:

```text
METHOD
PATH_AND_QUERY
TIMESTAMP
BODY
1.0.1
```

Changing the version header after signing fails `BAD_SIGNATURE`.

## Query order

The client sorts query pairs by the raw key, the text before the first `=`, joins them with `&`, and sends that sorted URL.

`/api/v1/items?b=2&a=1` is sent as `/api/v1/items?a=1&b=2`.

The server signs the query exactly as received. It does not decode the query, and it does not sort or re-encode it.

## When a signature is required

Require the signature only when both are true:

- the path starts with `/api/`
- the caller is using the signed host, `api.example.com`

Do not require it for:

- `GET /api/v1/health`
- a host explicitly left unsigned. In this sample that host is `legacy.example.com`

Any other host is also unsigned here, because it is not `api.example.com`.

## Rejected requests

The body is JSON. Compare the signature in constant time.

| Condition | HTTP | `error` |
|---|---|---|
| `X-Timestamp` is missing or is not a decimal integer | 401 | `MISSING_TIMESTAMP` |
| Timestamp is more than 300 seconds from the server clock, ahead or behind | 401 | `TIMESTAMP_SKEW` |
| `X-Signature` is missing | 401 | `MISSING_SIGNATURE` |
| Signature is not 64 lowercase hex characters, or it does not match | 401 | `BAD_SIGNATURE` |
| `X-App-Version` is not `1.0.0` or `1.0.1` | 401 | `UNKNOWN_VERSION` |
| No signing secret is configured, and the process is in production | 503 | `HMAC_NOT_CONFIGURED` |

```json
{"error":"BAD_SIGNATURE","message":"X-Signature does not match."}
```

Check the version before the timestamp and the signature. `9.9.9` is `UNKNOWN_VERSION` even when the signature header is empty. Do not fall back to the newest secret.

A difference of 300 seconds is still accepted. 301 seconds is `TIMESTAMP_SKEW`.

If the selected secret is empty and the process is in development, allow the request unsigned. If that secret is empty in production and another secret is still configured, the request fails with `401 BAD_SIGNATURE`. The server does not try the other secret.

## Secrets

These values are fake. They are here so the samples and the tests can run. A real deployment generates its own secret and never commits it:

```bash
openssl rand -hex 32
```

Original secret. Used when `X-App-Version` is absent, and for version `1.0.0`:

```text
00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

Second secret. Used only for version `1.0.1`:

```text
ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100
```

| Request | Secret | Signed lines |
|---|---|---|
| No `X-App-Version` | Original secret | 4 |
| `X-App-Version: 1.0.0` | Original secret | 5, last line `1.0.0` |
| `X-App-Version: 1.0.1` | The `1.0.1` secret | 5, last line `1.0.1` |
| Any other version | `401 UNKNOWN_VERSION` | Do not fall back to the newest secret |

A caller that is not an app, such as a server worker, sends no `X-App-Version` and keeps the original secret.

## Rotation

A current build signs four lines and sends no version. A newer build sends `X-App-Version` and signs five lines. The server accepts both until the old version is retired.

1. Put the new secret on the server under version `1.0.1`. Leave the original secret in place.
2. Ship the app that sends `X-App-Version: 1.0.1` and signs with the new secret.
3. When it is acceptable for `1.0.0` installs to stop working, delete the original secret. Those installs then get `401` until they update.

A request with no version header also selects the original secret, so it gets the same `401` after that secret is removed.

`HMAC_NOT_CONFIGURED` is only for a server that has no secrets at all. Deleting the original secret during rotation is not that case.

## Bash

`PATHQ` below is already sorted. `samples/sign.sh` sorts for you.

```bash
SECRET='00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
HOST='https://api.example.com'
PATHQ='/api/v1/items?a=1&b=2'
BODY=''
METHOD='GET'
TS=$(($(date +%s) * 1000))
SIG=$(printf '%s\n%s\n%s\n%s' "$METHOD" "$PATHQ" "$TS" "$BODY" \
  | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')
```

```bash
curl -sS -X "$METHOD" "$HOST$PATHQ" \
  -H "X-Timestamp: $TS" \
  -H "X-Signature: $SIG"
```

Five lines, version `1.0.1`, using the second secret:

```bash
SECRET='ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100'
VERSION='1.0.1'
SIG=$(printf '%s\n%s\n%s\n%s\n%s' "$METHOD" "$PATHQ" "$TS" "$BODY" "$VERSION" \
  | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')
```

## Samples

| File | What it does |
|---|---|
| `samples/sign.sh` | Bash signer for four lines and five lines |
| `samples/Sign.swift` | A Swift function. No app target and no third-party SDK |
| `samples/Sign.kt` | A Kotlin function. Sorts with `substringBefore("=")` and does not decode the query |
| `samples/verify.py` | Reads method, path, timestamp, body, optional version, and signature. Prints `ok` or an error code |
| `samples/test_vectors.txt` | The ten cases below |
| `samples/run_tests.py` | Checks those cases |
| `samples/ios/DeviceKey.swift` | Secure Enclave key, request signature, App Attest at registration |
| `samples/android/DeviceKey.kt` | Android Keystore key, request signature, Play Integrity |
| `samples/device_registry.py` | Stores the public key, checks the signature, remembers nonces |
| `samples/run_advanced_tests.py` | Checks that backend with a software test key |

```bash
python3 samples/run_tests.py
```

`verify.py` signs the path it is given. Pass the sorted path, which is what the server received.

```bash
python3 samples/verify.py \
  --method GET \
  --host api.example.com \
  --path '/api/v1/items?a=1&b=2' \
  --timestamp "$TS" \
  --now "$TS" \
  --signature "$SIG"
```

The fixed clock in the vectors is `1700000000000` milliseconds. Case 4 sets the server clock 301 seconds later.

## Advanced

The phone signs three lines with its P-256 private key:

```text
TIMESTAMP
NONCE
BODY
```

Send `X-Install-Id`, `X-Timestamp`, `X-Nonce`, and `X-Device-Signature`. Do not send the HMAC headers for that request. A caller with no device key, such as a worker, sends no install id and keeps using HMAC.

App Attest and Play Integrity are used to register the public key. They are not the signature of each request. The details and the limits of the sample are in [docs/advanced.md](docs/advanced.md).

```bash
python3 samples/run_advanced_tests.py
```

## License

[MIT](LICENSE).
