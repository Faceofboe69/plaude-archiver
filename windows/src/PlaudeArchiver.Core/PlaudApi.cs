using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PlaudeArchiver.Core;

public sealed class ApiException(string message) : Exception(message);

// Talks to the Plaud device endpoints with the UT token.
// Mirrors the app: X-Encrypt-Response: 1, Fernet-decrypt replies, follow the -302 region redirect.
public sealed class PlaudApi(string userToken, string host)
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    public string UserToken { get; } = userToken;
    public string Host { get; set; } = host;

    static JsonObject DecodeEnvelope(HttpResponseMessage resp, string text)
    {
        if (resp.Headers.TryGetValues("x-encrypt-response", out var v) && v.FirstOrDefault() == "1")
            text = Encoding.UTF8.GetString(Crypto.FernetDecrypt(text));
        try
        {
            return JsonNode.Parse(text) as JsonObject
                ?? throw new ApiException($"bad JSON from {resp.RequestMessage?.RequestUri?.AbsolutePath}");
        }
        catch (JsonException) { throw new ApiException($"bad JSON from {resp.RequestMessage?.RequestUri?.AbsolutePath}"); }
    }

    public static int? IntOf(JsonNode? n)
    {
        if (n is JsonValue v)
        {
            if (v.TryGetValue<int>(out var i)) return i;
            if (v.TryGetValue<long>(out var l)) return (int)l;
            if (v.TryGetValue<double>(out var d)) return (int)d;
        }
        return null;
    }

    static string? StringOf(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    // The parsed envelope, following a one-shot region redirect and updating Host.
    async Task<JsonObject> CallAsync(HttpMethod method, string path, JsonNode? body)
    {
        var currentHost = Host;
        for (int i = 0; i < 2; i++)
        {
            if (!Uri.TryCreate(currentHost + path, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new ApiException("bad API host: " + currentHost);
            using var req = new HttpRequestMessage(method, uri);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", UserToken);
            req.Headers.Add("app-platform", "web");
            req.Headers.Add("edit-from", "web");
            req.Headers.Add("X-Encrypt-Response", "1");
            if (body != null) req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
            using var resp = await Http.SendAsync(req).ConfigureAwait(true);
            var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(true);
            var json = DecodeEnvelope(resp, text);
            var status = IntOf(json["status"]) ?? IntOf(json["code"]);
            if (status == -302 && StringOf(json["data"]?["domains"]?["api"]) is { } api)
            {
                // Only follow redirects to Plaud's own API hosts over HTTPS.
                if (!Uri.TryCreate(api, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps
                    || !(u.Host == "plaud.ai" || u.Host.EndsWith(".plaud.ai", StringComparison.OrdinalIgnoreCase)))
                    throw new ApiException("unexpected region redirect: " + api);
                currentHost = api.TrimEnd('/');
                continue;
            }
            Host = currentHost;
            return json;
        }
        throw new ApiException("region redirect loop");
    }

    // Never the whole reply: a gen_key reply carries the private key, and this text reaches the UI and the log.
    static string Msg(JsonObject json) => StringOf(json["msg"]) ?? $"status {IntOf(json["status"])?.ToString() ?? "?"}";

    // POST /device-app/device/sn-sign -> base64 signature for the serial.
    public async Task<string> SnSignAsync(string serial)
    {
        var json = await CallAsync(HttpMethod.Post, "/device-app/device/sn-sign", new JsonObject { ["sns"] = new JsonArray(serial) });
        if (IntOf(json["status"]) == 0 && StringOf(json["data"]?["signature"]?[serial]) is { } sig) return sig;
        throw new ApiException("sn-sign: " + Msg(json));
    }

    // POST /device-app/e2ee/gen_key -> (privatePEM, publicPEM).
    public async Task<(string Priv, string Pub)> GenKeyAsync()
    {
        var json = await CallAsync(HttpMethod.Post, "/device-app/e2ee/gen_key", new JsonObject());
        if (IntOf(json["status"]) == 0
            && StringOf(json["data"]?["private_key_base64"]) is { } privB64
            && StringOf(json["data"]?["public_key_base64"]) is { } pubB64)
        {
            try
            {
                return (Encoding.UTF8.GetString(Convert.FromBase64String(privB64)),
                        Encoding.UTF8.GetString(Convert.FromBase64String(pubB64)));
            }
            catch (FormatException) { }
        }
        throw new ApiException("gen_key: " + Msg(json));
    }

    static JsonObject? JwtPayload(string token)
    {
        var parts = token.Split('.');
        if (parts.Length < 2 || Crypto.Base64UrlDecode(parts[1]) is not { } payload) return null;
        try { return JsonNode.Parse(payload) as JsonObject; } catch (JsonException) { return null; }
    }

    // Region from the UT token's JWT `region` claim, e.g. aws:ap-southeast-1 -> api-apse1.plaud.ai.
    public static string HostFromToken(string token)
    {
        var region = StringOf(JwtPayload(token)?["region"]);
        var map = new Dictionary<string, string>
        {
            ["aws:ap-southeast-1"] = "apse1", ["aws:us-east-1"] = "use1",
            ["aws:eu-central-1"] = "euc1", ["aws:us-west-2"] = "usw2",
        };
        return region != null && map.TryGetValue(region, out var sub) ? $"https://api-{sub}.plaud.ai" : "https://api.plaud.ai";
    }

    // The `sub` claim is the user_id, which is also the BLE bind token.
    public static string? Subject(string token) => StringOf(JwtPayload(token)?["sub"]);
}
