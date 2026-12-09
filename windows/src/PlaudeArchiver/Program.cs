using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PlaudeArchiver.Core;

namespace PlaudeArchiver;

static class Program
{
    static readonly string[] HeadlessModes = ["--probe-device", "--selftest", "--probe-settings", "--probe-features", "--test-recording"];

    [STAThread]
    static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        // Async work and WinRT callbacks come back to this thread through this context.
        SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());

        // Hidden check: decrypt a downloaded .plaud file with an RSA PEM, write .ogg next to it.
        if (args.Length >= 3 && args[0] == "--decrypt") return Decrypt(args[1], args[2], OutFile(args));

        // Hidden headless device checks. --probe-device and --probe-settings only read;
        // --probe-features changes settings and restores them; --test-recording makes a short
        // recording; --selftest downloads and then DELETES one recording.
        if (HeadlessModes.FirstOrDefault(args.Contains) is { } mode) return RunHeadless(mode, args);

        // One instance at a time: two would fight over the Bluetooth link.
        using var single = new Mutex(true, @"Local\PlaudeArchiver.Single", out bool first);
        using var show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\PlaudeArchiver.Show");
        if (!first)
        {
            show.Set();   // bring the running one forward
            return 0;
        }
        Application.Run(new TrayContext(startHidden: args.Contains("--tray"), show));
        return 0;
    }

    static string? OutFile(string[] args)
    {
        int i = Array.IndexOf(args, "--out");
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    static int Decrypt(string file, string pemPath, string? outFile)
    {
        try
        {
            var data = File.ReadAllBytes(file);
            using RSA key = Crypto.ImportRsaPrivateKey(File.ReadAllText(pemPath));
            var ogg = Crypto.DecryptRecordingFile(data, key);
            var dst = Path.ChangeExtension(file, ".ogg");
            File.WriteAllBytes(dst, ogg);
            Emit($"decrypted {ogg.Length} bytes -> {dst} (complete Ogg: {Crypto.IsCompleteOgg(ogg)})", outFile);
            return 0;
        }
        catch (Exception e)
        {
            Emit("decrypt error: " + e.Message, outFile);
            return 1;
        }
    }

    static int RunHeadless(string mode, string[] args)
    {
        string? outFile = OutFile(args);
        int code = 1;
        var ctx = new HeadlessContext(async () =>
        {
            var model = new DeviceModel { PollingEnabled = false };
            try
            {
                string report = mode switch
                {
                    "--selftest" => await model.SelfTestAsync(),
                    "--probe-settings" => await model.ProbeSettingsAsync(),
                    "--test-recording" => await model.TestRecordingAsync(),
                    // Optional: --resume-from <earlier .plaud copy of the smallest recording>
                    "--probe-features" => await model.ProbeFeaturesAsync(ArgAfter(args, "--resume-from")),
                    _ => await model.ProbeAsync(),
                };
                Emit(report, outFile);
                code = 0;
            }
            catch (Exception e)
            {
                Store.Log($"{mode} failed: {e}");
                Emit("probe error: " + e.Message, outFile);
            }
        });
        Application.Run(ctx);
        return code;
    }

    static string? ArgAfter(string[] args, string flag)
    {
        int i = Array.IndexOf(args, flag);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    [DllImport("kernel32.dll")]
    static extern bool AttachConsole(int processId);

    static bool consoleTried;

    // A GUI program has no console of its own. Write to the console that started it (if any),
    // and to --out <file> when given, which works from anywhere.
    static void Emit(string text, string? outFile)
    {
        if (outFile != null)
        {
            try { File.WriteAllText(outFile, text + Environment.NewLine); }
            catch (Exception e) { Store.Log($"could not write {outFile}: {e.Message}"); }
        }
        if (!consoleTried) { consoleTried = true; AttachConsole(-1); }
        try { Console.WriteLine(); Console.WriteLine(text); } catch (IOException) { }
        Store.Log("report:\n" + text);
    }

    // Runs one async job inside a message loop (WinRT Bluetooth callbacks need one), then exits.
    sealed class HeadlessContext : ApplicationContext
    {
        public HeadlessContext(Func<Task> work)
        {
            var kick = new System.Windows.Forms.Timer { Interval = 1 };
            kick.Tick += async (_, _) =>
            {
                kick.Stop();
                kick.Dispose();
                try { await work(); }
                finally { ExitThread(); }
            };
            kick.Start();
        }
    }
}
