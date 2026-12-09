using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace PlaudeArchiver;

// Shows web.plaud.ai in a window and watches the cookie jar for the `pld_ut` (UT) token.
// Nothing is scraped from the page; we only read the cookie the site sets after you log in.
// The browser profile lives in %LOCALAPPDATA%\PlaudeArchiver\WebView2, apart from Edge's own.
sealed class LoginForm : Form
{
    readonly WebView2 web = new() { Dock = DockStyle.Fill };
    readonly System.Windows.Forms.Timer poll = new() { Interval = 1500 };
    bool done;

    public event Action<string>? TokenReceived;

    public LoginForm()
    {
        Text = "Sign in to Plaud";
        Icon = AppIcon.Get();
        ClientSize = new Size(960, 720);
        StartPosition = FormStartPosition.CenterScreen;
        Controls.Add(web);
        // Invisible until we know a sign-in is needed: a prior login's cookie signs in silently.
        Opacity = 0;
        poll.Tick += async (_, _) => await CheckCookiesAsync();
        Load += async (_, _) => await InitAsync();
        FormClosed += (_, _) => { poll.Stop(); poll.Dispose(); };
    }

    async Task InitAsync()
    {
        try
        {
            Directory.CreateDirectory(Store.WebViewDir);
            var env = await CoreWebView2Environment.CreateAsync(null, Store.WebViewDir);
            await web.EnsureCoreWebView2Async(env);
        }
        catch (Exception e)
        {
            Opacity = 1;
            Store.Log($"WebView2 failed to start: {e}");
            MessageBox.Show(this,
                "The sign-in window needs the Microsoft Edge WebView2 Runtime, which Windows 11 includes.\n\n" +
                "If it was removed, install the Evergreen runtime from Microsoft and try again.\n\n" + e.Message,
                "Plaude Archiver", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
            return;
        }
        if (await CheckCookiesAsync()) return;
        Opacity = 1;
        Activate();
        web.CoreWebView2.NavigationCompleted += async (_, _) => await CheckCookiesAsync();
        web.CoreWebView2.Navigate("https://web.plaud.ai/");
        poll.Start();
    }

    async Task<bool> CheckCookiesAsync()
    {
        if (done) return true;
        if (web.CoreWebView2 == null) return false;
        List<CoreWebView2Cookie> cookies;
        // An empty URI returns every cookie in this profile, like WKHTTPCookieStore.getAllCookies.
        try { cookies = await web.CoreWebView2.CookieManager.GetCookiesAsync(""); }
        catch (Exception e) { Store.Log($"cookie read failed: {e.Message}"); return false; }
        var ut = cookies.FirstOrDefault(c => c.Name == "pld_ut" && !string.IsNullOrEmpty(c.Value)
                                             && c.Domain.TrimStart('.').EndsWith("plaud.ai", StringComparison.OrdinalIgnoreCase));
        if (ut == null || done) return done;
        done = true;
        poll.Stop();
        TokenReceived?.Invoke(ut.Value);
        Close();
        return true;
    }

    // Sign out: forget the Plaud web session too, so the next sign-in asks for the account.
    // Best effort: WebView2 helper processes can hold files for a moment after the window closes.
    public static void ForgetWebSession()
    {
        try { if (Directory.Exists(Store.WebViewDir)) Directory.Delete(Store.WebViewDir, recursive: true); }
        catch (Exception e) { Store.Log($"could not clear the sign-in profile: {e.Message}"); }
    }
}

static class AppIcon
{
    static Icon? icon;

    public static Icon Get()
    {
        if (icon != null) return icon;
        using var s = typeof(AppIcon).Assembly.GetManifestResourceStream("PlaudeArchiver.app.ico");
        icon = s != null ? new Icon(s) : SystemIcons.Application;
        return icon;
    }

    public static Bitmap Image(int size) => new Icon(Get(), size, size).ToBitmap();
}
