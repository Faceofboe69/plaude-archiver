using PlaudeArchiver.Core;

namespace PlaudeArchiver;

// The dashboard: Recordings, Device and Settings tabs, a header and a status bar.
// Port of DashboardView.swift. It only reads the model and calls its actions.
sealed class MainForm : Form
{
    readonly DeviceModel model;
    readonly ToolTip tips = new();
    readonly System.Windows.Forms.Timer clock = new() { Interval = 1000 };
    bool rendering;          // true while Render sets control values; their change events are ignored
    int shownVersion = -1;   // the recordings list version the ListView shows

    public bool AllowClose { get; set; }
    public event Action? HiddenToTray;

    // Header and status bar.
    readonly Label nameLabel = new() { AutoSize = true, Font = new Font("Segoe UI", 11f, FontStyle.Bold) };
    readonly Label subLabel = new() { AutoSize = true, ForeColor = SystemColors.GrayText };
    readonly Label batteryLabel = new() { AutoSize = true, ForeColor = SystemColors.GrayText, Anchor = AnchorStyles.Right };
    readonly Button refreshButton = new() { Text = "Refresh", AutoSize = true, Anchor = AnchorStyles.Right };
    readonly ToolStripStatusLabel statusLabel = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    readonly ToolStripProgressBar busyBar = new() { Style = ProgressBarStyle.Marquee, Size = new Size(70, 14), Visible = false };

    readonly Panel signedOutPanel = new() { Dock = DockStyle.Fill };
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    readonly TabPage recordingsPage = new("Recordings") { Padding = new Padding(8) };
    readonly TabPage devicePage = new("Device") { Padding = new Padding(8) };
    readonly TabPage settingsPage = new("Settings") { Padding = new Padding(8) };

    // Recordings tab.
    readonly TableLayoutPanel storagePanel = new() { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(0, 0, 0, 6) };
    readonly Label storageText = new() { AutoSize = true, ForeColor = SystemColors.GrayText, Anchor = AnchorStyles.Right };
    readonly ProgressBar storageBar = new() { Dock = DockStyle.Fill, Height = 8, Maximum = 1000, Style = ProgressBarStyle.Continuous };
    readonly Label recDot = new() { AutoSize = true, Text = "●", ForeColor = Color.Red, Anchor = AnchorStyles.Left };
    readonly Label recTime = new() { AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font("Consolas", 9.5f) };
    readonly Button recordButton = new() { Text = "● Record", AutoSize = true };
    readonly Button pauseButton = new() { Text = "Pause", AutoSize = true };
    readonly Button stopButton = new() { Text = "Stop", AutoSize = true };
    readonly Button deleteAllButton = new() { Text = "Delete all…", AutoSize = true };
    readonly Button downloadAllButton = new() { Text = "Download all", AutoSize = true };
    readonly Button cancelButton = new() { Text = "Cancel download", AutoSize = true };
    readonly ListView list = new()
    {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false,
        HideSelection = false, GridLines = false,
    };
    readonly Panel emptyPanel = new() { Dock = DockStyle.Fill };
    readonly Label emptyLabel = new() { AutoSize = true, ForeColor = SystemColors.GrayText, Anchor = AnchorStyles.None };
    readonly Button connectButton = new() { Text = "Connect and refresh", AutoSize = true, Anchor = AnchorStyles.None };
    readonly Button downloadButton = new() { Text = "Download", AutoSize = true };
    readonly Button revealButton = new() { Text = "Show in Explorer", AutoSize = true };
    readonly Button playButton = new() { Text = "Play", AutoSize = true };
    readonly Button deleteButton = new() { Text = "Delete from device…", AutoSize = true };

    // Device tab.
    readonly Dictionary<string, (Label Key, Label Value)> statusRows = [];
    readonly GroupBox renameGroup = new() { Text = "Device", Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(10) };
    readonly TextBox renameBox = new() { Width = 240, MaxLength = 32 };
    readonly Button renameButton = new() { Text = "Rename", AutoSize = true };
    readonly GroupBox settingsGroup = new() { Text = "Device settings", Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(10) };
    readonly Button readSettingsButton = new() { Text = "Read device settings", AutoSize = true };
    readonly TableLayoutPanel settingsTable = new() { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
    readonly Label settingsNote = new()
    {
        AutoSize = true, MaximumSize = new Size(520, 0), ForeColor = SystemColors.GrayText,
        Text = "Read from the device. Some settings are shown only: their allowed values are not known, or the device does not accept changes.",
    };
    readonly Dictionary<ushort, Control> settingControls = [];
    string builtSettingsKey = "";

    // Settings tab.
    readonly Label savePathLabel = new() { AutoSize = false, AutoEllipsis = true, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
    readonly CheckBox deleteAfterBox = new() { Text = "Delete from device after download", AutoSize = true };

    public MainForm(DeviceModel model)
    {
        this.model = model;
        Text = "Plaude Archiver";
        Icon = AppIcon.Get();
        Font = new Font("Segoe UI", 9f);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96f, 96f);
        ClientSize = new Size(640, 560);
        MinimumSize = new Size(560, 480);
        StartPosition = FormStartPosition.CenterScreen;

        BuildSignedOut();
        BuildRecordingsTab();
        BuildDeviceTab();
        BuildSettingsTab();
        tabs.TabPages.AddRange([recordingsPage, devicePage, settingsPage]);
        tabs.SelectedIndexChanged += (_, _) =>
        {
            if (tabs.SelectedTab == devicePage && model.Connected && !model.SettingsLoaded && !model.Busy) model.LoadDeviceInfo();
        };

        // Docking runs from the last control added to the first, so the fill controls go in first.
        Controls.Add(tabs);
        Controls.Add(signedOutPanel);
        Controls.Add(BuildHeader());
        var strip = new StatusStrip { SizingGrip = true };
        strip.Items.Add(busyBar);
        strip.Items.Add(statusLabel);
        Controls.Add(strip);

        model.Changed += Render;
        clock.Tick += (_, _) => UpdateRecordingTime();
        clock.Start();
        Render();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { model.Changed -= Render; clock.Dispose(); tips.Dispose(); }
        base.Dispose(disposing);
    }

    // Closing the window keeps the app in the tray and drops the Bluetooth link.
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!AllowClose && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            model.Disconnect();
            HiddenToTray?.Invoke();
        }
        base.OnFormClosing(e);
    }

    // ---- building ----

    Control BuildHeader()
    {
        var t = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 4, RowCount = 1, Padding = new Padding(10, 8, 10, 6) };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var pic = new PictureBox { Image = AppIcon.Image(64), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(32, 32), Margin = new Padding(0, 2, 10, 0) };
        var text = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = Padding.Empty };
        text.Controls.Add(nameLabel);
        text.Controls.Add(subLabel);
        t.Controls.Add(pic, 0, 0);
        t.Controls.Add(text, 1, 0);
        t.Controls.Add(batteryLabel, 2, 0);
        t.Controls.Add(refreshButton, 3, 0);
        refreshButton.Click += (_, _) => model.Refresh();
        tips.SetToolTip(refreshButton, "Connect to the device and read the recording list");
        return t;
    }

    void BuildSignedOut()
    {
        var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        t.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        t.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        var msg = new Label
        {
            AutoSize = true, Anchor = AnchorStyles.None, ForeColor = SystemColors.GrayText, Margin = new Padding(8),
            Text = "Sign in to Plaud once to fetch your device keys.\nAfter that, recordings come straight off the device over Bluetooth.",
            TextAlign = ContentAlignment.MiddleCenter,
        };
        var btn = new Button { Text = "Sign in to Plaud…", AutoSize = true, Anchor = AnchorStyles.None, Padding = new Padding(12, 4, 12, 4) };
        btn.Click += (_, _) => model.SignIn(this);
        t.Controls.Add(msg, 0, 1);
        t.Controls.Add(btn, 0, 2);
        signedOutPanel.Controls.Add(t);
    }

    void BuildRecordingsTab()
    {
        storagePanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        storagePanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        storagePanel.Controls.Add(new Label { Text = "Storage", AutoSize = true, ForeColor = SystemColors.GrayText }, 0, 0);
        storagePanel.Controls.Add(storageText, 1, 0);
        storagePanel.Controls.Add(storageBar, 0, 1);
        storagePanel.SetColumnSpan(storageBar, 2);

        var toolbar = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(0, 0, 0, 6) };
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        var left = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Dock = DockStyle.Fill, Margin = Padding.Empty };
        left.Controls.AddRange([recordButton, recDot, recTime, pauseButton, stopButton]);
        var right = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, Margin = Padding.Empty };
        right.Controls.AddRange([downloadAllButton, cancelButton, deleteAllButton]);
        toolbar.Controls.Add(left, 0, 0);
        toolbar.Controls.Add(right, 1, 0);
        tips.SetToolTip(recordButton, "Start a recording on the device");
        tips.SetToolTip(stopButton, "Stop the recording");

        recordButton.Click += (_, _) => model.StartRecording();
        pauseButton.Click += (_, _) => model.TogglePause();
        stopButton.Click += (_, _) => model.StopRecording();
        downloadAllButton.Click += (_, _) => model.DownloadAll();
        cancelButton.Click += (_, _) => model.CancelDownload();
        deleteAllButton.Click += (_, _) => ConfirmDeleteAll();

        // Column widths are not scaled with the rest of the form, so convert them for this DPI.
        list.Columns.Add("Recorded", LogicalToDeviceUnits(200));
        list.Columns.Add("Size", LogicalToDeviceUnits(100), HorizontalAlignment.Right);
        list.Columns.Add("Status", LogicalToDeviceUnits(160));
        list.SelectedIndexChanged += (_, _) => UpdateRowActions();
        list.DoubleClick += (_, _) =>
        {
            if (Selected() is not { } r) return;
            if (r.State == RecState.Downloaded && r.LocalPath != null) DeviceModel.RevealInExplorer(r.LocalPath);
            else if (r.State == RecState.OnDevice && !model.Busy) model.Download(r.SessionId);
        };
        var menu = new ContextMenuStrip();
        var mDownload = menu.Items.Add("Download", null, (_, _) => DownloadSelected());
        var mReveal = menu.Items.Add("Show in Explorer", null, (_, _) => RevealSelected());
        var mPlay = menu.Items.Add("Play", null, (_, _) => PlaySelected());
        menu.Items.Add(new ToolStripSeparator());
        var mDelete = menu.Items.Add("Delete from device…", null, (_, _) => ConfirmDelete());
        menu.Opening += (_, e) =>
        {
            if (Selected() == null) { e.Cancel = true; return; }
            mDownload.Enabled = downloadButton.Enabled;
            mReveal.Enabled = revealButton.Enabled;
            mPlay.Enabled = playButton.Enabled;
            mDelete.Enabled = deleteButton.Enabled;
        };
        list.ContextMenuStrip = menu;

        var et = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        et.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        et.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        et.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        et.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        et.Controls.Add(emptyLabel, 0, 1);
        et.Controls.Add(connectButton, 0, 2);
        emptyPanel.Controls.Add(et);
        connectButton.Click += (_, _) => model.Refresh();

        var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = false, Padding = new Padding(0, 6, 0, 0) };
        actions.Controls.AddRange([downloadButton, revealButton, playButton, deleteButton]);
        downloadButton.Click += (_, _) => DownloadSelected();
        revealButton.Click += (_, _) => RevealSelected();
        playButton.Click += (_, _) => PlaySelected();
        deleteButton.Click += (_, _) => ConfirmDelete();
        tips.SetToolTip(playButton, "Open with your default player (Windows Media Player plays Ogg Opus)");

        recordingsPage.Controls.Add(list);
        recordingsPage.Controls.Add(emptyPanel);
        recordingsPage.Controls.Add(actions);
        recordingsPage.Controls.Add(toolbar);
        recordingsPage.Controls.Add(storagePanel);
    }

    void BuildDeviceTab()
    {
        var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true };
        var stack = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 1 };
        stack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var statusGroup = new GroupBox { Text = "Status", Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(10) };
        var st = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        st.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 140));
        st.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var key in new[] { "Name", "Serial", "Connection", "Battery", "Free space", "State", "Firmware update" })
        {
            var k = new Label { Text = key, AutoSize = true, Margin = new Padding(3, 4, 3, 4) };
            var v = new Label { AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new Padding(3, 4, 3, 4) };
            st.Controls.Add(k);
            st.Controls.Add(v);
            statusRows[key] = (k, v);
        }
        statusGroup.Controls.Add(st);

        var rn = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false };
        rn.Controls.Add(renameBox);
        rn.Controls.Add(renameButton);
        renameGroup.Controls.Add(rn);
        renameBox.TextChanged += (_, _) => UpdateRenameButton();
        renameButton.Click += (_, _) =>
        {
            var name = renameBox.Text.Trim();
            if (name.Length == 0) return;
            model.Rename(name);
            renameBox.Text = "";
        };

        var sp = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        settingsTable.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 220));
        settingsTable.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        sp.Controls.Add(readSettingsButton);
        sp.Controls.Add(settingsTable);
        sp.Controls.Add(settingsNote);
        settingsGroup.Controls.Add(sp);
        readSettingsButton.Click += (_, _) => model.LoadDeviceInfo();

        stack.Controls.Add(statusGroup);
        stack.Controls.Add(renameGroup);
        stack.Controls.Add(settingsGroup);
        scroll.Controls.Add(stack);
        devicePage.Controls.Add(scroll);
    }

    void BuildSettingsTab()
    {
        var stack = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 1 };
        stack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var dl = new GroupBox { Text = "Downloads", Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(10) };
        var dt = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 4 };
        dt.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        dt.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        dt.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        dt.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var change = new Button { Text = "Change…", AutoSize = true };
        var open = new Button { Text = "Open", AutoSize = true };
        dt.Controls.Add(new Label { Text = "Save to", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        dt.Controls.Add(savePathLabel, 1, 0);
        dt.Controls.Add(change, 2, 0);
        dt.Controls.Add(open, 3, 0);
        dt.Controls.Add(deleteAfterBox, 0, 1);
        dt.SetColumnSpan(deleteAfterBox, 4);
        dl.Controls.Add(dt);
        change.Click += (_, _) => ChooseFolder();
        open.Click += (_, _) => model.OpenDownloadFolder();
        deleteAfterBox.CheckedChanged += (_, _) => { if (!rendering) model.DeleteAfterDownload = deleteAfterBox.Checked; };

        var acct = new GroupBox { Text = "Account", Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(10) };
        var signOut = new Button { Text = "Sign out", AutoSize = true, Dock = DockStyle.Left };
        signOut.Click += (_, _) =>
        {
            var answer = MessageBox.Show(this,
                "Sign out and forget the device keys on this PC?\n\nRecordings you already downloaded stay where they are.",
                "Plaude Archiver", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
            if (answer == DialogResult.Yes) model.SignOut();
        };
        acct.Controls.Add(signOut);

        var note = new Label
        {
            AutoSize = true, MaximumSize = new Size(560, 0), ForeColor = SystemColors.GrayText, Margin = new Padding(6, 10, 6, 6),
            Text = "Fully loaded devices fill up fast. Turning on “delete after download” frees space as you go: each recording " +
                   "is only deleted after it has downloaded and decrypted cleanly.\n\nKeys and settings are stored in " +
                   Store.Dir + ", encrypted for your Windows account. The log is log.txt in the same folder.",
        };

        stack.Controls.Add(dl);
        stack.Controls.Add(acct);
        stack.Controls.Add(note);
        settingsPage.Controls.Add(stack);
    }

    // ---- rendering ----

    void Render()
    {
        if (IsDisposed) return;
        rendering = true;
        try
        {
            nameLabel.Text = model.DeviceName ?? "Plaude Archiver";
            subLabel.Text = model.Connected ? (model.Serial ?? "connected") : "not connected";
            batteryLabel.Text = model.Battery is { } b ? $"Battery {b.Level}%{(b.Charging ? " (charging)" : "")}" : "";
            batteryLabel.ForeColor = model.Battery is { Level: < 20 } ? Color.Firebrick : SystemColors.GrayText;
            refreshButton.Enabled = model.SignedIn && !model.Busy;
            statusLabel.Text = model.Status;
            busyBar.Visible = model.Busy;
            signedOutPanel.Visible = !model.SignedIn;
            tabs.Visible = model.SignedIn;
            RenderRecordings();
            RenderDevice();
            RenderSettings();
        }
        finally { rendering = false; }
    }

    bool DeviceRecording => model.RecordingState?.Recording == true;

    void RenderRecordings()
    {
        if (model.Storage is { Total: > 0 } s)
        {
            storagePanel.Visible = true;
            double used = (double)(s.Total - Math.Min(s.Free, s.Total)) / s.Total;   // guard free > total
            storageBar.Value = (int)Math.Clamp(used * 1000, 0, 1000);
            storageText.Text = $"{Bytes(s.Free)} free of {Bytes(s.Total)}";
        }
        else storagePanel.Visible = false;

        bool busy = model.Busy, rec = DeviceRecording;
        recordButton.Visible = model.Connected && !rec;
        recDot.Visible = recTime.Visible = pauseButton.Visible = stopButton.Visible = model.Connected && rec;
        recDot.ForeColor = model.RecordingPaused ? Color.DarkOrange : Color.Red;
        pauseButton.Text = model.RecordingPaused ? "Resume" : "Pause";
        recordButton.Enabled = pauseButton.Enabled = stopButton.Enabled = !busy;
        UpdateRecordingTime();

        deleteAllButton.Enabled = !busy && !rec && model.Recordings.Any(r => r.State != RecState.Deleted);
        downloadAllButton.Visible = !model.Downloading;
        cancelButton.Visible = model.Downloading;
        downloadAllButton.Enabled = !busy && !rec && model.Recordings.Any(r => r.State == RecState.OnDevice);

        if (shownVersion != model.RecordingsVersion)
        {
            shownVersion = model.RecordingsVersion;
            uint? keep = Selected()?.SessionId;
            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in model.Recordings)
            {
                var item = new ListViewItem(DeviceModel.DateText(r.SessionId)) { Tag = r.SessionId };
                item.SubItems.Add(Bytes((ulong)r.SizeBytes));
                item.SubItems.Add(r.State switch
                {
                    RecState.Downloaded => "Downloaded",
                    RecState.Deleted => "Deleted from device",
                    _ => "On device",
                });
                item.ForeColor = r.State switch
                {
                    RecState.Downloaded => Color.SeaGreen,
                    RecState.Deleted => SystemColors.GrayText,
                    _ => SystemColors.WindowText,
                };
                if (r.SessionId == keep) item.Selected = true;
                list.Items.Add(item);
            }
            list.EndUpdate();
        }
        bool empty = model.Recordings.Count == 0;
        emptyPanel.Visible = empty;
        list.Visible = !empty;
        emptyLabel.Text = model.Connected ? "No recordings on the device." : "Refresh to connect and list recordings.";
        connectButton.Visible = !model.Connected;
        connectButton.Enabled = !busy;
        UpdateRowActions();
    }

    Recording? Selected()
    {
        if (list.SelectedItems.Count == 0 || list.SelectedItems[0].Tag is not uint sid) return null;
        return model.Recordings.FirstOrDefault(r => r.SessionId == sid);
    }

    void UpdateRowActions()
    {
        var r = Selected();
        bool busy = model.Busy;
        bool local = r is { State: RecState.Downloaded, LocalPath: { } p } && File.Exists(p);
        downloadButton.Enabled = r != null && r.State != RecState.Deleted && !busy && !DeviceRecording;
        downloadButton.Text = r?.State == RecState.Downloaded ? "Download again" : "Download";
        revealButton.Enabled = local;
        playButton.Enabled = local;
        deleteButton.Enabled = r != null && r.State != RecState.Deleted && !busy;
    }

    // The device's own duration when it sends one, else the local clock for a recording started
    // here. A recording started on the device itself shows no time.
    void UpdateRecordingTime()
    {
        if (!recTime.Visible) return;
        if (model.RecordingPaused) { recTime.Text = "Paused"; return; }
        int seconds;
        if (model.RecordingMillis is { } ms) seconds = (int)(ms / 1000);
        else if (model.RecordingClock is { } c) seconds = (int)c.Elapsed().TotalSeconds;
        else { recTime.Text = "Recording"; return; }
        recTime.Text = $"{seconds / 3600}:{seconds / 60 % 60:00}:{seconds % 60:00}";
    }

    void RenderDevice()
    {
        SetRow("Name", model.DeviceName ?? "-");
        SetRow("Serial", model.Serial ?? "-");
        SetRow("Connection", model.Connected ? "connected" : "not connected");
        SetRow("Battery", model.Battery is { } b ? $"{b.Level}%{(b.Charging ? " (charging)" : "")}" : null);
        SetRow("Free space", model.Storage is { Total: > 0 } s ? Bytes(s.Free) : null);
        SetRow("State", model.RecordingState is { } r ? StateText(r) : null);
        SetRow("Firmware update", model.FirmwareUpdate is { } f
            ? (f.ToVersion == 0 ? "none pending" : $"{f.ToVersionType}{f.ToVersion} pending") : null);

        renameGroup.Visible = model.Connected;
        settingsGroup.Visible = model.Connected;
        if (!renameBox.Focused) renameBox.PlaceholderText = model.DeviceName ?? "Device name";
        UpdateRenameButton();

        readSettingsButton.Visible = !model.SettingsLoaded;
        readSettingsButton.Enabled = !model.Busy;
        settingsTable.Visible = settingsNote.Visible = model.SettingsLoaded;
        if (model.SettingsLoaded) RenderSettingRows();
    }

    void SetRow(string key, string? value)
    {
        var (k, v) = statusRows[key];
        k.Visible = v.Visible = value != null;
        v.Text = value ?? "";
    }

    string StateText(RecordingState r) => r.State switch
    {
        RecordingKind.Recording => model.RecordingPaused ? "recording (paused)" : "recording",
        RecordingKind.Transfer => "transferring",
        RecordingKind.SwitchingOn => "switching on",
        RecordingKind.SwitchingOff => "switching off",
        _ => "idle",
    };

    void UpdateRenameButton()
    {
        var name = renameBox.Text.Trim();
        renameButton.Enabled = !model.Busy && name.Length > 0 && System.Text.Encoding.UTF8.GetByteCount(name) <= 32;
    }

    // Build a row for each setting the device reported, once; afterwards only update values.
    void RenderSettingRows()
    {
        var present = DeviceSetting.All.Where(d => model.SettingValues.ContainsKey(d.Id)).ToList();
        var key = string.Join(",", present.Select(d => d.Id));
        if (key != builtSettingsKey)
        {
            builtSettingsKey = key;
            settingsTable.SuspendLayout();
            settingsTable.Controls.Clear();
            settingControls.Clear();
            foreach (var def in present)
            {
                var label = new Label { Text = def.Label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 6, 3, 6) };
                Control editor;
                switch (def.Kind)
                {
                    case SettingKind.Toggle:
                    {
                        var cb = new CheckBox { Text = "On", AutoSize = true, Anchor = AnchorStyles.Left };
                        cb.CheckedChanged += (_, _) => { if (!rendering) model.SetSetting(def, cb.Checked ? 1u : 0u); };
                        editor = cb;
                        break;
                    }
                    case SettingKind.Choice:
                    {
                        var combo = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160, Anchor = AnchorStyles.Left };
                        combo.SelectionChangeCommitted += (_, _) =>
                        {
                            if (!rendering && combo.SelectedItem is ChoiceItem ci) model.SetSetting(def, ci.Value);
                        };
                        editor = combo;
                        break;
                    }
                    default:
                        editor = new Label { AutoSize = true, ForeColor = SystemColors.GrayText, Anchor = AnchorStyles.Left };
                        break;
                }
                if (def.Help != null) { tips.SetToolTip(label, def.Help); tips.SetToolTip(editor, def.Help); }
                settingsTable.Controls.Add(label);
                settingsTable.Controls.Add(editor);
                settingControls[def.Id] = editor;
            }
            settingsTable.ResumeLayout();
        }
        foreach (var def in present)
        {
            uint value = model.SettingValues[def.Id];
            var editor = settingControls[def.Id];
            editor.Enabled = !model.Busy || editor is Label;
            switch (editor)
            {
                case CheckBox cb: cb.Checked = value != 0; break;
                case ComboBox combo:
                {
                    var items = def.Options!.Select(o => new ChoiceItem(o.Value, o.Text)).ToList();
                    if (!items.Any(i => i.Value == value)) items.Add(new ChoiceItem(value, value.ToString()));
                    if (combo.Items.Count != items.Count || !combo.Items.Cast<ChoiceItem>().SequenceEqual(items))
                    {
                        combo.Items.Clear();
                        combo.Items.AddRange(items.Cast<object>().ToArray());
                    }
                    combo.SelectedItem = items.First(i => i.Value == value);
                    break;
                }
                case Label l: l.Text = value.ToString(); break;
            }
        }
    }

    sealed record ChoiceItem(uint Value, string Text)
    {
        public override string ToString() => Text;
    }

    void RenderSettings()
    {
        savePathLabel.Text = model.DownloadDir;
        tips.SetToolTip(savePathLabel, model.DownloadDir);
        deleteAfterBox.Checked = model.DeleteAfterDownload;
    }

    // ---- actions ----

    void DownloadSelected()
    {
        if (Selected() is { } r && !model.Busy) model.Download(r.SessionId);
    }

    void RevealSelected()
    {
        if (Selected() is { LocalPath: { } p }) DeviceModel.RevealInExplorer(p);
    }

    void PlaySelected()
    {
        if (Selected() is { LocalPath: { } p }) DeviceModel.OpenWithDefaultApp(p);
    }

    void ConfirmDelete()
    {
        if (Selected() is not { } r || r.State == RecState.Deleted) return;
        var extra = r.State == RecState.Downloaded
            ? "A copy is in your recordings folder."
            : "It is not downloaded. If you delete it, it is gone for good.";
        var answer = MessageBox.Show(this,
            $"Delete the recording from {DeviceModel.DateText(r.SessionId)} from the device?\n\n{extra}",
            "Delete from device", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer == DialogResult.Yes) model.Delete(r.SessionId);
    }

    void ConfirmDeleteAll()
    {
        int left = model.Recordings.Count(r => r.State == RecState.OnDevice);
        var text = (left == 0
                ? "Every recording in this list is downloaded."
                : $"{left} recording(s) in this list are not downloaded. They will be gone for good.")
            + "\n\nIf the device holds a recording that is not in this list, nothing is deleted.";
        var answer = MessageBox.Show(this, "Delete every recording from the device?\n\n" + text,
            "Delete all from device", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer == DialogResult.Yes) model.DeleteAll(model.Recordings.Select(r => r.SessionId).ToHashSet());
    }

    void ChooseFolder()
    {
        using var dlg = new FolderBrowserDialog
        {
            Description = "Choose where recordings are saved",
            UseDescriptionForTitle = true,
            InitialDirectory = Directory.Exists(model.DownloadDir) ? model.DownloadDir : KnownFolders.Downloads,
            ShowNewFolderButton = true,
        };
        if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(dlg.SelectedPath)) model.SetDownloadDir(dlg.SelectedPath);
    }

    static string Bytes(ulong v)
    {
        string[] units = ["bytes", "KB", "MB", "GB", "TB"];
        double d = v;
        int u = 0;
        while (d >= 1024 && u < units.Length - 1) { d /= 1024; u++; }
        return u == 0 ? $"{v} bytes" : $"{d:0.#} {units[u]}";
    }
}
