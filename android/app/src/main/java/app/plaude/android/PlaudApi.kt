package app.plaude.android

import app.plaude.core.Crypto
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64

class ApiException(message: String) : Exception(message)

/**
 * Talks to the Plaud device endpoints with the UT token. Mirrors the app: X-Encrypt-Response: 1,
 * Fernet-decrypt replies, follow the -302 region redirect (only to https *.plaud.ai).
 * Blocking: call it from a worker thread.
 */
class PlaudApi(private val userToken: String, var host: String) {

    private fun call(path: String, body: JSONObject): JSONObject {
        var current = host
        repeat(2) {
            val url = URL(current + path)
            if (url.protocol != "https") throw ApiException("bad API host: $current")
            val conn = url.openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "POST"
                conn.connectTimeout = 20_000
                conn.readTimeout = 30_000
                conn.doOutput = true
                conn.setRequestProperty("Authorization", "Bearer $userToken")
                conn.setRequestProperty("app-platform", "web")
                conn.setRequestProperty("edit-from", "web")
                conn.setRequestProperty("X-Encrypt-Response", "1")
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val stream = if (conn.responseCode >= 400) conn.errorStream else conn.inputStream
                var text = stream?.bufferedReader()?.use { it.readText() } ?: ""
                if (conn.getHeaderField("x-encrypt-response") == "1") text = String(Crypto.fernetDecrypt(text), Charsets.UTF_8)
                val json = try { JSONObject(text) } catch (_: Exception) { throw ApiException("bad reply from $path (HTTP ${conn.responseCode})") }
                val status = if (json.has("status")) json.optInt("status") else json.optInt("code")
                val api = json.optJSONObject("data")?.optJSONObject("domains")?.optString("api", "") ?: ""
                if (status == -302 && api.isNotEmpty()) {
                    val u = URL(api)
                    if (u.protocol != "https" || !(u.host == "plaud.ai" || u.host.endsWith(".plaud.ai")))
                        throw ApiException("unexpected region redirect: $api")
                    current = api.trimEnd('/')
                    return@repeat
                }
                host = current
                return json
            } finally {
                conn.disconnect()
            }
        }
        throw ApiException("region redirect loop")
    }

    // Never the whole reply: a gen_key reply carries the private key, and this text reaches the UI and the log.
    private fun msg(json: JSONObject): String =
        json.optString("msg", "").ifEmpty { "status ${json.optInt("status")}" }

    /** POST /device-app/device/sn-sign -> base64 signature for the serial. */
    fun snSign(serial: String): String {
        val json = call("/device-app/device/sn-sign", JSONObject().put("sns", JSONArray().put(serial)))
        val sig = json.optJSONObject("data")?.optJSONObject("signature")?.optString(serial, "") ?: ""
        if (json.optInt("status") == 0 && sig.isNotEmpty()) return sig
        throw ApiException("sn-sign: ${msg(json)}")
    }

    /** POST /device-app/e2ee/gen_key -> (private PEM, public PEM). */
    fun genKey(): Pair<String, String> {
        val json = call("/device-app/e2ee/gen_key", JSONObject())
        val data = json.optJSONObject("data")
        val priv = data?.optString("private_key_base64", "") ?: ""
        val pub = data?.optString("public_key_base64", "") ?: ""
        if (json.optInt("status") == 0 && priv.isNotEmpty() && pub.isNotEmpty()) {
            try {
                return String(Base64.getDecoder().decode(priv), Charsets.UTF_8) to String(Base64.getDecoder().decode(pub), Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
            }
        }
        throw ApiException("gen_key: ${msg(json)}")
    }

    companion object {
        private fun jwtPayload(token: String): JSONObject? {
            val parts = token.split('.')
            if (parts.size < 2) return null
            val raw = Crypto.base64UrlDecode(parts[1]) ?: return null
            return try { JSONObject(String(raw, Charsets.UTF_8)) } catch (_: Exception) { null }
        }

        /** Region from the token's `region` claim, e.g. aws:ap-southeast-1 -> api-apse1.plaud.ai. */
        fun hostFromToken(token: String): String {
            val map = mapOf("aws:ap-southeast-1" to "apse1", "aws:us-east-1" to "use1", "aws:eu-central-1" to "euc1", "aws:us-west-2" to "usw2")
            val sub = map[jwtPayload(token)?.optString("region", "")]
            return if (sub != null) "https://api-$sub.plaud.ai" else "https://api.plaud.ai"
        }

        /** The `sub` claim is the user id, which is also the Bluetooth bind token. */
        fun subject(token: String): String? = jwtPayload(token)?.optString("sub", "")?.ifEmpty { null }
    }
}
