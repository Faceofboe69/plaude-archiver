namespace PlaudeArchiver;

// The tray icon and its menu: the Windows counterpart of the macOS menu-bar item.
// Closing the dashboard keeps the app here; Quit ends it.
sealed class TrayContext : ApplicationContext
{
    readonly NotifyIcon tray;
    readonly DeviceModel model = new();
    readonly RegisteredWaitHandle showWait;
    MainForm? form;
    bool toldAboutTray;

    public TrayContext(bool startHidden, EventWaitHandle showSignal)
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Plaude Archiver…", null, (_, _) => OpenWindow());
        menu.Items.Add("Open recordings folder", null, (_, _) => model.OpenDownloadFolder());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => Quit());
        tray = new NotifyIcon
        {
            Icon = AppIcon.Get(),
            Text = "Plaude Archiver",
            ContextMenuStrip = menu,
            Visible = true,
        };
        tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) OpenWindow(); };

        // A second launch signals this instance to show its window.
        var ui = SynchronizationContext.Current ?? new SynchronizationContext();
        showWait = ThreadPool.RegisterWaitForSingleObject(showSignal, (_, _) => ui.Post(_ => OpenWindow(), null),
                                                          null, Timeout.Infinite, executeOnlyOnce: false);
        // Windows 11 tucks new tray icons into the overflow menu, so open the window on launch.
        if (!startHidden) OpenWindow();
    }

    void OpenWindow()
    {
        if (form == null || form.IsDisposed)
        {
            form = new MainForm(model);
            form.HiddenToTray += () =>
            {
                if (toldAboutTray) return;
                toldAboutTray = true;
                tray.ShowBalloonTip(4000, "Plaude Archiver is still running",
                    "It is in the notification area. Right-click its icon to quit.", ToolTipIcon.Info);
            };
        }
        if (!form.Visible) form.Show();
        if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
        form.Activate();
        if (model.SignedIn) model.Refresh();
    }

    void Quit()
    {
        model.Disconnect();
        if (form != null) { form.AllowClose = true; form.Close(); }
        tray.Visible = false;
        ExitThread();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            showWait.Unregister(null);
            tray.Dispose();
            form?.Dispose();
        }
        base.Dispose(disposing);
    }
}
