package app.plaude.android

import android.annotation.SuppressLint
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.ComponentActivity

/**
 * Shows web.plaud.ai and watches the cookie jar for the `pld_ut` (UT) token. Nothing is scraped from
 * the page; we only read the cookie the site sets after you log in. A saved web session signs in
 * without showing the page.
 */
class LoginActivity : ComponentActivity() {
    private var web: WebView? = null
    private val handler = Handler(Looper.getMainLooper())
    private var done = false
    private val poll = object : Runnable {
        override fun run() { if (!check()) handler.postDelayed(this, 1500) }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CookieManager.getInstance().setAcceptCookie(true)
        if (check()) return
        val w = WebView(this).apply {
            settings.javaScriptEnabled = true      // web.plaud.ai is a script-driven site
            settings.domStorageEnabled = true
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) { check() }
            }
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(w, true)
        web = w
        val frame = FrameLayout(this).apply { fitsSystemWindows = true; addView(w) }
        setContentView(frame)
        w.loadUrl("https://web.plaud.ai/")
        handler.postDelayed(poll, 1500)
    }

    private fun check(): Boolean {
        if (done) return true
        val cookies = CookieManager.getInstance().getCookie("https://web.plaud.ai") ?: return false
        val token = cookies.split(';').map { it.trim() }
            .firstOrNull { it.startsWith("pld_ut=") }
            ?.substringAfter('=')?.trim('"')
            ?.takeIf { it.isNotEmpty() } ?: return false
        done = true
        handler.removeCallbacks(poll)
        setResult(RESULT_OK, Intent().putExtra(EXTRA_TOKEN, token))
        finish()
        return true
    }

    override fun onDestroy() {
        handler.removeCallbacks(poll)
        web?.destroy()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_TOKEN = "token"

        /** Sign out: forget the Plaud web session too, so the next sign-in asks for the account. */
        fun forgetWebSession() {
            CookieManager.getInstance().removeAllCookies(null)
            CookieManager.getInstance().flush()
            WebStorage.getInstance().deleteAllData()
        }
    }
}
