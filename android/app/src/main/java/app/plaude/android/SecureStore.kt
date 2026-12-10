package app.plaude.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Everything the app keeps. Persisted by [SecureStore]. */
class Settings {
    var userToken: String? = null                         // pld_ut cookie; only needed to fetch keys
    var apiHost: String = "https://api.plaud.ai"
    var privatePem: String? = null                        // RSA private key from gen_key
    var publicPem: String? = null
    val signatures = mutableMapOf<String, String>()       // serial -> base64 signature
    var lastSerial: String? = null
    var knownAddress: String? = null                      // last device that completed a handshake
    var deleteAfter: Boolean = false
    val downloaded = mutableMapOf<Long, String>()         // session id -> MediaStore uri

    fun toJson(): JSONObject = JSONObject().apply {
        put("userToken", userToken); put("apiHost", apiHost)
        put("privatePem", privatePem); put("publicPem", publicPem)
        put("signatures", JSONObject(signatures as Map<*, *>))
        put("lastSerial", lastSerial); put("knownAddress", knownAddress)
        put("deleteAfter", deleteAfter)
        put("downloaded", JSONObject(downloaded.mapKeys { it.key.toString() } as Map<*, *>))
    }

    companion object {
        fun fromJson(o: JSONObject): Settings = Settings().apply {
            userToken = o.optStringOrNull("userToken")
            apiHost = o.optStringOrNull("apiHost") ?: apiHost
            privatePem = o.optStringOrNull("privatePem")
            publicPem = o.optStringOrNull("publicPem")
            o.optJSONObject("signatures")?.let { s -> s.keys().forEach { k -> signatures[k] = s.getString(k) } }
            lastSerial = o.optStringOrNull("lastSerial")
            knownAddress = o.optStringOrNull("knownAddress")
            deleteAfter = o.optBoolean("deleteAfter", false)
            o.optJSONObject("downloaded")?.let { d -> d.keys().forEach { k -> k.toLongOrNull()?.let { downloaded[it] = d.getString(k) } } }
        }

        private fun JSONObject.optStringOrNull(key: String): String? =
            if (has(key) && !isNull(key)) getString(key) else null
    }
}

/**
 * Keeps [Settings] in the app's private files, encrypted with an AES-GCM key held by the Android
 * Keystore (hardware-backed where the phone has it). The RSA private key is the secret that matters.
 */
class SecureStore(context: Context, private val log: AppLog) {
    private val file = File(context.filesDir, "state.bin")
    private val alias = "plaude_state_key"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    fun load(): Settings {
        if (!file.exists()) return Settings()
        return try {
            val b = file.readBytes()
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b.copyOfRange(0, 12)))
            Settings.fromJson(JSONObject(String(c.doFinal(b, 12, b.size - 12), Charsets.UTF_8)))
        } catch (e: Exception) {
            log.write("state could not be read (${e.message}); starting fresh")
            Settings()
        }
    }

    @Synchronized
    fun save(s: Settings) {
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key())
            val iv = c.iv
            val ct = c.doFinal(s.toJson().toString().toByteArray(Charsets.UTF_8))
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeBytes(iv + ct)
            if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
        } catch (e: Exception) {
            log.write("state could not be saved: ${e.message}")
        }
    }
}
