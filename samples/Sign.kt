import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// Small HMAC signer. Not an app target. No third-party SDK.
// Sort the query with substringBefore("="). Do not call URLDecoder.decode.
// decode(String, Charset) exists only on API 33+ and crashes a release build
// on Android 12 and older.

const val sampleOriginalSecret =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
const val sampleVersion101Secret =
    "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

class UnknownVersionException(version: String) :
    IllegalArgumentException("UNKNOWN_VERSION:$version")

fun canonicalPathAndQuery(raw: String): String {
    val mark = raw.indexOf('?')
    if (mark < 0) {
        return raw
    }
    val base = raw.substring(0, mark)
    val query = raw.substring(mark + 1)
    if (query.isEmpty()) {
        return base
    }
    val sorted = query.split("&").sortedBy { it.substringBefore("=") }
    return base + "?" + sorted.joinToString("&")
}

fun canonicalString(
    method: String,
    pathAndQuery: String,
    timestamp: String,
    body: String,
    appVersion: String?,
): String {
    val parts = mutableListOf(
        method.uppercase(Locale.ROOT),
        canonicalPathAndQuery(pathAndQuery),
        timestamp,
        body,
    )
    if (appVersion != null) {
        parts.add(appVersion)
    }
    return parts.joinToString("\n")
}

fun signRequest(
    method: String,
    pathAndQuery: String,
    timestamp: String,
    body: String,
    appVersion: String? = null,
    originalSecret: String = sampleOriginalSecret,
    version101Secret: String = sampleVersion101Secret,
): String {
    val secret = when (appVersion) {
        null -> originalSecret
        "1.0.0" -> originalSecret
        "1.0.1" -> version101Secret
        else -> throw UnknownVersionException(appVersion)
    }
    if (secret.isEmpty()) {
        throw IllegalStateException("HMAC_NOT_CONFIGURED")
    }
    val message = canonicalString(method, pathAndQuery, timestamp, body, appVersion)
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    return mac.doFinal(message.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
}
