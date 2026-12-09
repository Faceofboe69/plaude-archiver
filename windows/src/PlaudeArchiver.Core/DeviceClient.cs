using System.Security.Cryptography;
using System.Text;

namespace PlaudeArchiver.Core;

// The radio side of a connection: whatever moves bytes to and from the device's two
// characteristics. Windows implements it with WinRT GATT; the tests with a simulated device.
public interface IBleLink
{
    bool IsConnected { get; }
    // One raw write to the write characteristic (already encrypted when a session is up).
    Task WriteAsync(byte[] payload);
}

// The Plaud protocol over an IBleLink: the protocol-20 unlock, the encrypted session, the
// handshake and every command the app uses. Port of the protocol half of BLE.swift.
// Thread-safe: notifications may arrive on any thread; replies are matched under a lock.
public sealed class DeviceClient(IBleLink link)
{
    readonly object gate = new();
    readonly SemaphoreSlim sendLock = new(1, 1);
    readonly Queue<byte[]> buffer = new();
    TaskCompletionSource<byte[]>? waiter;
    ProtoSession? session;
    volatile bool handshakeDone;
    int portVersion = 20;
    volatile bool transferCancelled;

    // Unlock state.
    readonly Dictionary<int, byte[]> secretParts = [];
    int? secretTotal;
    bool sawFE11;

    public Action<string> OnLog { get; set; } = _ => { };     // status line for the UI (and the log)
    public Action<string> OnTrace { get; set; } = _ => { };   // log file only
    public Action<DeviceEvent> OnEvent { get; set; } = _ => { };

    public int PortVersion => portVersion;
    // Connected, unlocked and handshaken: ready for commands.
    public bool IsReady { get { lock (gate) return link.IsConnected && session != null && handshakeDone; } }

    // Drop every piece of per-connection state. The transport calls this on teardown.
    public void Reset()
    {
        TaskCompletionSource<byte[]>? w;
        lock (gate)
        {
            session?.Dispose(); session = null;
            handshakeDone = false; portVersion = 20;
            buffer.Clear(); secretParts.Clear(); secretTotal = null; sawFE11 = false;
            w = waiter; waiter = null;
        }
        w?.TrySetException(new BleException("disconnected"));
    }

    // ---- packet plumbing ----

    // Every notification from the device, in arrival order.
    public void OnNotification(byte[] raw)
    {
        TaskCompletionSource<byte[]>? deliver = null;
        byte[]? eventPkt = null;
        byte[] pkt;
        lock (gate)
        {
            if (session != null)
            {
                var inner = session.Open(raw);
                if (inner == null) return;   // replay / undecryptable; drop
                pkt = inner;
            }
            else pkt = raw;

            // The device pushes events (cmd 19) on its own. They are not answers to a request,
            // so keep them out of the reply stream.
            if (Proto.IsCommand(pkt, Proto.CMD_EVENT)) eventPkt = pkt;
            else if (waiter != null) { deliver = waiter; waiter = null; }
            else buffer.Enqueue(pkt);
        }
        if (eventPkt != null) HandleEvent(eventPkt);
        deliver?.TrySetResult(pkt);
    }

    // DeviceEventPushInd: [01][13 00][type u16 @3][seq u16 @5][needAck u8 @7][.. @8-10][payload @11].
    void HandleEvent(byte[] pkt)
    {
        if (pkt.Length < 11) { OnTrace($"short event packet {pkt.Length} bytes"); return; }
        int type = Wire.Le16(pkt, 3);
        ushort seq = Wire.Le16(pkt, 5);
        if (pkt[7] == 1)
        {
            // The app acknowledges with cmd 19: [type u16][seq u16], and expects no reply.
            _ = SendAsync(Proto.Command(Proto.CMD_EVENT, Wire.U16((ushort)type), Wire.U16(seq)))
                .ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        }
        uint sid = pkt.Length >= 15 ? Wire.Le32(pkt, 11) : 0;
        uint value = pkt.Length >= 19 ? Wire.Le32(pkt, 15) : 0;
        DeviceEvent ev = type switch
        {
            1 => new DeviceEvent.RecordingDuration(sid, value),
            2 => new DeviceEvent.Bookmark(sid),
            3 => new DeviceEvent.NewFile(sid, value),
            _ => new DeviceEvent.Other(type),
        };
        OnTrace($"event {ev}");
        OnEvent(ev);
    }

    void FailWaiter(Exception e)
    {
        TaskCompletionSource<byte[]>? w;
        lock (gate) { w = waiter; waiter = null; }
        w?.TrySetException(e);
    }

    void ClearBuffer() { lock (gate) buffer.Clear(); }

    async Task<byte[]> NextPacketAsync(TimeSpan timeout)
    {
        TaskCompletionSource<byte[]> tcs;
        TaskCompletionSource<byte[]>? old;
        lock (gate)
        {
            if (buffer.Count > 0) return buffer.Dequeue();
            if (!link.IsConnected) throw new BleException("not connected");
            // Only one reader at a time. A second one must not silently replace the first:
            // the replaced reader would never finish.
            old = waiter;
            tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            waiter = tcs;
        }
        old?.TrySetException(new BleException("superseded by another device request"));
        if (timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;
        try { return await tcs.Task.WaitAsync(timeout); }
        catch (TimeoutException)
        {
            lock (gate)
            {
                if (waiter == tcs)
                {
                    waiter = null;
                    throw new BleTimeoutException("timed out waiting for the device");
                }
            }
            return await tcs.Task;   // a packet arrived as the time ran out
        }
    }

    // Sends run one at a time. Each encrypted packet carries the next sequence number and the
    // device drops a packet whose number is lower than one it has seen, so the seal and the
    // write happen together under one lock.
    public async Task SendAsync(byte[] data)
    {
        await sendLock.WaitAsync();
        try
        {
            if (!link.IsConnected) throw new BleException("not connected");
            byte[] payload;
            lock (gate) payload = session?.Seal(data) ?? data;
            await link.WriteAsync(payload);
        }
        finally { sendLock.Release(); }
    }

    async Task<byte[]> WaitCommandAsync(ushort[] cmds, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero) throw new BleTimeoutException("timed out waiting for the device");
            var pkt = await NextPacketAsync(remaining);
            if (pkt.Length >= 3 && pkt[0] == 1 && cmds.Contains(Proto.CmdOf(pkt))) return pkt;
        }
    }

    Task<byte[]> WaitCommandAsync(ushort cmd, double seconds) => WaitCommandAsync([cmd], TimeSpan.FromSeconds(seconds));

    // ---- protocol-20 unlock ----

    public async Task UnlockProtocol20Async(string signatureBase64, RSA privateKey, string publicKeyPem)
    {
        byte[] sig;
        try { sig = Convert.FromBase64String(signatureBase64); }
        catch (FormatException) { throw new BleFatalException("bad signature base64"); }
        lock (gate)
        {
            secretParts.Clear(); secretTotal = null; sawFE11 = false;
            session?.Dispose(); session = null; handshakeDone = false;
        }
        OnLog($"Sending the device signature ({sig.Length} bytes)…");

        // After each chunk, wait for a reply. A Note Pro only answers the last chunk, so the
        // wait after the others is short. Only a timeout is expected here; a disconnect or an
        // unsupported-protocol packet must stop the unlock.
        async Task SendChunks(ushort cmd, byte[] blob)
        {
            int n = (blob.Length + 99) / 100;
            for (int i = 0; i < n; i++)
            {
                var slice = blob.AsSpan(i * 100, Math.Min(100, blob.Length - i * 100)).ToArray();
                await SendAsync(Proto.FeChunk(cmd, n, i, slice));
                try { await CollectSecretAsync(TimeSpan.FromSeconds(i < n - 1 ? 0.3 : 10)); }
                catch (BleTimeoutException) { OnTrace($"no reply to chunk {i + 1}/{n} of 0x{cmd:x}"); }
            }
        }

        await SendChunks(Proto.FE10, sig);
        if (sawFE11)
        {
            OnLog("First bind: sending your public key…");
            lock (gate) secretParts.Clear();
            await SendChunks(Proto.FE12, Encoding.UTF8.GetBytes(publicKeyPem));
        }
        OnLog("Waiting for the session key…");
        try
        {
            while (secretTotal == null || secretParts.Count < (secretTotal ?? 1))
                await CollectSecretAsync(TimeSpan.FromSeconds(10));
        }
        catch (BleTimeoutException)
        {
            // The app has no "signature rejected" reply either: a device that refuses just goes quiet.
            throw new BleTimeoutException(
                $"The device did not send the session key (got {secretParts.Count} of {secretTotal?.ToString() ?? "?"} parts).");
        }
        OnTrace($"session secret: {secretParts.Count} parts");

        var blob = secretParts.OrderBy(kv => kv.Key).SelectMany(kv => kv.Value.Skip(4)).ToArray();
        byte[] plain;
        try { plain = Crypto.RsaDecryptPkcs1(blob, privateKey); }
        catch (CryptoException e)
        {
            throw new BleFatalException($"Could not decrypt the session key: the device may hold a different account's key. ({e.Message})");
        }
        if (plain.Length < 56) throw new BleException($"session secret too short ({plain.Length})");
        var key = plain[..32];
        var nonce = plain[32..44];
        var aad = plain[44..56];
        if (!ProtoSession.VerifyTail(key, nonce, aad, plain.AsSpan(56))) throw new BleException("session check failed");
        lock (gate) session = new ProtoSession(key, nonce, aad);
        OnLog("Encrypted session established.");
    }

    async Task<byte[]> CollectSecretAsync(TimeSpan timeout)
    {
        var pkt = await NextPacketAsync(timeout);
        if (pkt.Length < 2) return pkt;
        ushort cmd = Wire.Le16(pkt, 0);
        if (cmd == Proto.FE30)
            throw new BleFatalException("device started an ECC session (0xFE30); this build only supports protocol 20");
        if (cmd == Proto.FE11) sawFE11 = true;
        if (cmd == Proto.FE12 && pkt.Length >= 4)
        {
            sawFE11 = false;
            lock (gate)
            {
                secretTotal = pkt[2];
                secretParts[pkt[3]] = pkt;
            }
        }
        return pkt;
    }

    // ---- handshake / list / pull ----

    public async Task HandshakeAsync(string token)
    {
        await SendAsync(Proto.Handshake(token, portVersion, second: false));
        var rsp = await WaitCommandAsync([Proto.CMD_HANDSHAKE, Proto.CMD_GET_SSN], TimeSpan.FromSeconds(10));
        if (Proto.CmdOf(rsp) == Proto.CMD_GET_SSN)
        {
            OnLog("Second handshake…");
            await SendAsync(Proto.Handshake(token, portVersion, second: true));
            rsp = await WaitCommandAsync(Proto.CMD_HANDSHAKE, 10);
        }
        int status = rsp.Length > 3 ? rsp[3] : -1;
        if (status != 0)
            throw new BleFatalException($"The device refused the handshake (status {status}). It may be bound to another account.");
        if (rsp.Length >= 6) portVersion = Wire.Le16(rsp, 4);
        handshakeDone = true;
        OnLog($"Handshake OK (protocol {portVersion}).");
    }

    public async Task<List<RecordingInfo>> ListSessionsAsync()
    {
        await SendAsync(Proto.SessionList());
        var files = new List<RecordingInfo>();
        var seen = new HashSet<uint>();
        int? total = null;
        while (total == null || files.Count < total)
        {
            var b = await WaitCommandAsync(Proto.CMD_GET_REC_SESSIONS, 15);
            // The raw reply in the log: session ids and sizes only, nothing secret.
            OnTrace($"session list packet ({b.Length} bytes): {Wire.Hex(b)}");
            if (total == null && b.Length >= 9) total = Wire.Le16(b, 7);
            if (b.Length < 11) continue;
            int idx = Wire.Le16(b, 9);
            if (idx != files.Count) continue;
            int entry = portVersion == 1 ? 8 : (portVersion <= 6 ? 9 : 10);
            for (int off = 11; off + entry <= b.Length; off += entry)
            {
                uint sid = Wire.Le32(b, off), size = Wire.Le32(b, off + 4);
                if (seen.Add(sid)) files.Add(new RecordingInfo(sid, size));
            }
        }
        OnTrace($"session list: {files.Count} recording(s), protocol {portVersion}");
        return files;
    }

    // Download one recording. `existing` holds bytes saved by an earlier, broken download; the
    // transfer starts after them. Inside one connection, a gap or a stall restarts the transfer
    // from the last good byte (the official app does the same). `onChunk` gets each new chunk,
    // so the caller can save progress and resume after a disconnect.
    public async Task<PulledFile> PullFileAsync(RecordingInfo rec, byte[]? existing = null,
                                                Action<byte[]>? onChunk = null, Action<int, int>? onProgress = null)
    {
        var data = new MemoryStream();
        if (existing is { Length: > 0 }) data.Write(existing);
        int total = (int)rec.Size;
        int restarts = 0;
        long progressAtRestart = data.Length;
        transferCancelled = false;
        while (true)
        {
            (bool Finished, ushort? Crc) outcome = (false, null);
            try
            {
                outcome = await PullRangeAsync(rec, (int)data.Length, chunk =>
                {
                    data.Write(chunk);
                    onChunk?.Invoke(chunk);
                    onProgress?.Invoke((int)data.Length, total);
                });
            }
            catch (BleTimeoutException)
            {
                OnTrace($"transfer of {rec.SessionId} stalled at {data.Length} of {total}");
            }
            catch (BleCancelledException)
            {
                try { await StopTransferAsync(); } catch (BleException) { }   // the device would otherwise keep streaming
                throw;
            }
            if (transferCancelled)
            {
                try { await StopTransferAsync(); } catch (BleException) { }
                throw new BleCancelledException();
            }
            if (outcome.Finished && (total == 0 || data.Length == total)) return new PulledFile(data.ToArray(), outcome.Crc);
            if (total > 0 && data.Length > total) throw new BleException($"download overran: got {data.Length} of {total} bytes");
            if (outcome.Finished) OnTrace($"transfer of {rec.SessionId} ended early at {data.Length} of {total}");
            // The budget is for restarts that make no progress; a long download over a noisy
            // link may need many restarts, each one moving forward.
            if (data.Length > progressAtRestart) { restarts = 0; progressAtRestart = data.Length; }
            restarts++;
            if (restarts > 3 || !link.IsConnected)
                // A dropped packet ends the transfer early; never present a short file as complete.
                throw new BleException($"incomplete download: got {data.Length} of {total} bytes");
            OnLog($"Resuming the download at {data.Length * 100 / Math.Max(total, 1)}%…");
            try { await StopTransferAsync(); } catch (BleException) { }
        }
    }

    // One sync request from `from` to the end. Returns at the tail packet, or at the first gap.
    async Task<(bool Finished, ushort? Crc)> PullRangeAsync(RecordingInfo rec, int from, Action<byte[]> append)
    {
        ClearBuffer();   // drop stray packets from an earlier, interrupted transfer
        await SendAsync(Proto.SyncStart(rec.SessionId, (uint)from, rec.Size));
        var head = await WaitCommandAsync(Proto.CMD_SYNC_FILE_START, 15);
        if (head.Length > 7 && head[7] > 0) throw new BleException($"device refused sync, status={head[7]}");
        int pos = from;
        while (true)
        {
            if (transferCancelled) throw new BleCancelledException();
            var pkt = await NextPacketAsync(TimeSpan.FromSeconds(20));
            // Tail: [01][1d 00][session u32][crc u16].
            if (Proto.IsCommand(pkt, Proto.CMD_SYNC_FILE_TAIL))
                return (true, pkt.Length >= 9 ? Wire.Le16(pkt, 7) : null);
            if (pkt.Length < 1 || pkt[0] != 2) continue;
            int i = 1;
            if (portVersion >= 7)
            {
                if (pkt.Length < 5 || Wire.Le32(pkt, 1) != rec.SessionId) continue;
                i = 5;
            }
            if (pkt.Length < i + 5) continue;
            uint offset = Wire.Le32(pkt, i);
            if (offset == 0xFFFF_FFFF) return (true, null);
            int n = pkt[i + 4];
            int start = i + 5;
            var chunk = pkt.AsSpan(start, Math.Min(n, pkt.Length - start)).ToArray();
            if (offset < pos) continue;            // a repeat of data we already have
            if (offset > pos) return (false, null); // a packet went missing
            append(chunk);
            pos += chunk.Length;
        }
    }

    // Stop the running download at the user's request. The transfer loop throws BleCancelledException.
    public void CancelTransfer()
    {
        transferCancelled = true;
        FailWaiter(new BleCancelledException());
    }

    // syncFileStop: cmd 29, no payload; the device answers with cmd 30.
    public async Task StopTransferAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_SYNC_FILE_STOP));
        await WaitCommandAsync(Proto.CMD_SYNC_FILE_STOP_RSP, 5);
        ClearBuffer();
    }

    // ---- raw requests (probing) ----

    // Send one command and collect every packet that arrives within `window`.
    // For finding out which commands a device answers; callers must only send reads.
    public async Task<List<byte[]>> RawExchangeAsync(ushort cmd, byte[]? parameters = null, double windowSeconds = 1.5)
    {
        ClearBuffer();
        await SendAsync(Proto.Command(cmd, parameters ?? []));
        var got = new List<byte[]>();
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(windowSeconds);
        while (true)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero) break;
            try { got.Add(await NextPacketAsync(remaining)); }
            catch (BleTimeoutException) { break; }
        }
        return got;
    }

    // ---- device status and management (all after the handshake) ----

    // getStorage (cmd 6): free, total, duration in the device's units.
    public async Task<StorageInfo> GetStorageAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_GET_STORAGE));
        var b = await WaitCommandAsync(Proto.CMD_GET_STORAGE, 10);
        if (b.Length < 19) throw new BleException("short storage reply");
        return new StorageInfo(Wire.Le64(b, 3), Wire.Le64(b, 11), b.Length >= 27 ? Wire.Le64(b, 19) : 0);
    }

    // getBattStatus (cmd 9): charging flag + level 0 to 100.
    public async Task<Battery> GetBatteryAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_GET_BATTERY));
        var b = await WaitCommandAsync(Proto.CMD_GET_BATTERY, 10);
        return new Battery(b.Length > 3 && b[3] == 1, b.Length > 4 ? b[4] : 0);
    }

    // getState (cmd 3): [state code u32 @3][privacy u8 @7][key state u8 @8][u8 @9][scene u8 @10]
    // [session u32 @11]. The app's DeviceStatus.find: code 4099 = recording, else the key state
    // (0 idle, 1 recording, 2 transfer, 3 switching on, 4 switching off).
    public async Task<RecordingState> GetRecordingStateAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_GET_STATE));
        var b = await WaitCommandAsync(Proto.CMD_GET_STATE, 10);
        uint code = b.Length >= 7 ? Wire.Le32(b, 3) : 0;
        int key = b.Length >= 9 ? b[8] : 0;
        uint sid = b.Length >= 15 ? Wire.Le32(b, 11) : 0;
        var state = code == 4099 ? RecordingKind.Recording : key switch
        {
            1 => RecordingKind.Recording, 2 => RecordingKind.Transfer,
            3 => RecordingKind.SwitchingOn, 4 => RecordingKind.SwitchingOff, _ => RecordingKind.Idle,
        };
        return new RecordingState(state, sid, code, key);
    }

    // Delete one recording: send cmd 30 with the session id, wait for cmd 31 + status (0 = deleted).
    public async Task DeleteRecordingAsync(uint sessionId)
    {
        await SendAsync(Proto.Command(Proto.CMD_DELETE_FILE, Wire.U32(sessionId)));
        var b = await WaitCommandAsync(Proto.CMD_DELETE_FILE_RSP, 15);
        // status is at byte 7 when the reply echoes the session id (protocol >= 7), else byte 3.
        int status = portVersion >= 7 ? (b.Length > 7 ? b[7] : -1) : (b.Length > 3 ? b[3] : -1);
        if (status != 0) throw new BleException($"device refused delete, status={status}");
    }

    // clearRecordFile (cmd 104): delete every recording. Reply status @3 (0 = done).
    public async Task DeleteAllRecordingsAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_CLEAR_ALL_FILES));
        var b = await WaitCommandAsync(Proto.CMD_CLEAR_ALL_FILES, 30);
        int status = b.Length > 3 ? b[3] : 0;
        if (status != 0) throw new BleException($"device refused to delete all, status={status}");
    }

    // syncTime (cmd 4): [unix seconds u32][timezone hours i8][timezone minutes i8]. The official app
    // sends this on every connect. Recording ids are start times from this clock.
    public async Task SyncClockAsync(DateTimeOffset? now = null)
    {
        var t = now ?? DateTimeOffset.Now;
        int offset = (int)TimeZoneInfo.Local.GetUtcOffset(t).TotalMinutes;
        sbyte hours = (sbyte)(offset / 60), minutes = (sbyte)(offset % 60);
        await SendAsync(Proto.Command(Proto.CMD_TIME_SYNC, Wire.U32((uint)t.ToUnixTimeSeconds()),
                                      [unchecked((byte)hours), unchecked((byte)minutes)]));
        await WaitCommandAsync(Proto.CMD_TIME_SYNC, 5);
    }

    // ---- recording control (the official app always passes 0 as the extra argument) ----

    // startRecord: cmd 20, [1][0]. Reply: session u32 @3, start u32 @7, status u8 @11 (0 = ok).
    public async Task<uint> StartRecordingAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_RECORD_START, [1, 0]));
        var b = await WaitCommandAsync(Proto.CMD_RECORD_START, 10);
        int status = b.Length > 11 ? b[11] : 0;
        if (status != 0) throw new BleException($"device refused to start recording, status={status}");
        return b.Length >= 7 ? Wire.Le32(b, 3) : 0;
    }

    // stopRecord: cmd 23, [1][0]. Reply: session u32 @3, reason u8 @7, file exists u8 @8, size u32 @9.
    public async Task StopRecordingAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_RECORD_STOP, [1, 0]));
        await WaitCommandAsync(Proto.CMD_RECORD_STOP, 10);
    }

    // recordPause / recordResume: cmd 21 / 22, [session u32 (0 below protocol 7)][0].
    public Task PauseRecordingAsync(uint sessionId) => RecordControlAsync(Proto.CMD_RECORD_PAUSE, sessionId);
    public Task ResumeRecordingAsync(uint sessionId) => RecordControlAsync(Proto.CMD_RECORD_RESUME, sessionId);

    async Task RecordControlAsync(ushort cmd, uint sessionId)
    {
        uint sid = portVersion >= 7 ? sessionId : 0;
        await SendAsync(Proto.Command(cmd, Wire.U32(sid), [0]));
        await WaitCommandAsync(cmd, 10);
    }

    // ---- device info ----

    // getBleDeviceName (cmd 108): the name as zero-padded UTF-8 after the 3-byte header.
    public async Task<string> GetDeviceNameAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_GET_NAME));
        return NameFrom(await WaitCommandAsync(Proto.CMD_GET_NAME, 5));
    }

    // setBleDeviceName (cmd 107): the name as UTF-8 in 32 zero-padded bytes; the reply is cmd 108.
    public async Task<string> SetDeviceNameAsync(string name)
    {
        var bytes = Encoding.UTF8.GetBytes(name);
        if (bytes.Length == 0 || bytes.Length > 32) throw new BleException("the name must be 1 to 32 bytes");
        var padded = new byte[32];
        bytes.CopyTo(padded, 0);
        await SendAsync(Proto.Command(Proto.CMD_SET_NAME, padded));
        return NameFrom(await WaitCommandAsync(Proto.CMD_GET_NAME, 5));
    }

    static string NameFrom(byte[] b)
    {
        var raw = b.Skip(3).TakeWhile(x => x != 0).ToArray();
        return Encoding.UTF8.GetString(raw);
    }

    // getDeviceStatus (cmd 141): four raw status bytes. The app only logs them.
    public async Task<byte[]> GetDeviceStatusAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_DEVICE_STATUS));
        var b = await WaitCommandAsync(Proto.CMD_DEVICE_STATUS, 5);
        return b.Skip(3).Take(4).ToArray();
    }

    // getSyncOtaFileInfo (cmd 151): a pending firmware file. [uid u32 @3][start u32 @7][end u32 @11]
    // [version: type char in the low byte, number in the upper 24 bits, u32 @15].
    public async Task<FirmwareUpdateInfo> GetFirmwareUpdateInfoAsync()
    {
        await SendAsync(Proto.Command(Proto.CMD_OTA_INFO));
        var b = await WaitCommandAsync(Proto.CMD_OTA_INFO, 5);
        if (b.Length < 19) throw new BleException("short firmware info reply");
        uint v = Wire.Le32(b, 15);
        return new FirmwareUpdateInfo(Wire.Le32(b, 7), Wire.Le32(b, 11), v >> 8,
                                      (v & 0xFF) == 0 ? "" : ((char)(v & 0xFF)).ToString());
    }

    // ---- settings ----

    // Common settings (cmd 8): read [1][setting u16], write [2][setting u16][value u32].
    // Reply [setting u16 @3][value u32 @5]; 0xFFFFFFFF means the device does not have the setting.
    public async Task<uint?> ReadSettingAsync(ushort id)
    {
        ClearBuffer();   // a late reply to an earlier, timed-out request must not count as this one
        await SendAsync(Proto.Command(Proto.CMD_SETTING, [1], Wire.U16(id)));
        return await SettingReplyAsync(id);
    }

    public async Task<uint?> WriteSettingAsync(ushort id, uint value)
    {
        ClearBuffer();
        await SendAsync(Proto.Command(Proto.CMD_SETTING, [2], Wire.U16(id), Wire.U32(value)));
        return await SettingReplyAsync(id);
    }

    async Task<uint?> SettingReplyAsync(ushort id)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            var left = deadline - DateTime.UtcNow;
            if (left < TimeSpan.FromMilliseconds(100)) left = TimeSpan.FromMilliseconds(100);
            var b = await WaitCommandAsync([Proto.CMD_SETTING], left);
            if (b.Length < 9 || Wire.Le16(b, 3) != id) continue;   // a reply for another setting
            uint v = Wire.Le32(b, 5);
            return v == 0xFFFF_FFFF ? null : v;
        }
    }
}
