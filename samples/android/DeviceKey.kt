package example.devicesign

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.IntegrityTokenResponse
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec

// One P-256 key in the Android Keystore for this install.
// A hardware-backed key is harder to copy out. Many phones fall back to a
// software key, and a software key can be copied off a rooted phone. A rooted
// phone can also ask a hardware key to sign. This sample does not claim otherwise.
//
// Play Integrity runs at registration and again on a timer. It is not called
// from sign(), and it is not the signature of the body.
//
// This file belongs in an Android module. Plain kotlinc cannot compile it.
// The computer tests use a software key against samples/device_registry.py.

class DeviceKey(private val installId: String) {
    private val alias = "device-key.$installId"

    fun createIfNeeded() {
        val store = keyStore()
        if (store.containsAlias(alias)) {
            return
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        generator.initialize(spec)
        generator.generateKeyPair()
    }

    // Trusted environment or StrongBox. False means the keystore used software.
    fun hardwareBacked(): Boolean {
        val privateKey = keyStore().getKey(alias, null) ?: return false
        val factory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
        val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            info.isInsideSecureHardware
        }
    }

    // X.509 SubjectPublicKeyInfo. The backend accepts this as base64.
    fun publicKeyBytes(): ByteArray {
        createIfNeeded()
        val publicKey = keyStore().getCertificate(alias).publicKey
        return publicKey.encoded
    }

    // DER ECDSA-Sig-Value, base64. Header X-Device-Signature.
    // Same three lines as the iOS sample and the backend. No extra newline
    // after the body.
    fun sign(timestamp: String, nonce: String, body: String): String {
        createIfNeeded()
        val message = listOf(timestamp, nonce, body).joinToString("\n")
        val entry = keyStore().getEntry(alias, null) as KeyStore.PrivateKeyEntry
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(entry.privateKey)
        signature.update(message.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(signature.sign(), Base64.NO_WRAP)
    }

    // Call at registration, and later when the server says the timer is due.
    // Do not call this while signing an ordinary request.
    // cloudProjectNumber comes from the Play Console. Do not commit a real one.
    fun requestIntegrityToken(
        context: Context,
        cloudProjectNumber: Long,
        challenge: String,
    ): Task<IntegrityTokenResponse> {
        val manager = IntegrityManagerFactory.create(context)
        val nonce = Base64.encodeToString(
            challenge.toByteArray(Charsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
        )
        val request = IntegrityTokenRequest.builder()
            .setCloudProjectNumber(cloudProjectNumber)
            .setNonce(nonce)
            .build()
        return manager.requestIntegrityToken(request)
    }

    private fun keyStore(): KeyStore {
        return KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    }
}
