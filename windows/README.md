<div align="center">

<img src="../assets/icon-512.png" alt="Plaude Archiver" width="96">

# Plaude Archiver for Windows

**Own your recordings. Pull them off your Plaud Note Pro over Bluetooth, with no cloud sync.**

A Windows 11 port of [Plaude Archiver](https://github.com/AllenChen-Xingan/plaude-archiver) (macOS, Swift), in the `windows` folder of this fork. Same protocol, same safety rules, rewritten in C# / .NET 8 on the Windows Bluetooth LE APIs.

<sub>Plaude Archiver is an independent interoperability tool for personal use. It is not affiliated with, endorsed by, or connected to Plaud. "Plaud" and "Plaud Note Pro" are used only to describe the device it works with.</sub>

</div>

---

## Status: read this first

| Part | State |
|---|---|
| Crypto, wire protocol, unlock, handshake, list, resumable download, delete safety | **Tested here**: 29 tests, against vectors from Python `cryptography` and the original script's own decrypter, plus a simulated Note Pro (encrypted session, paged lists, dropped packets, dropped links, stalls, corruption, cancel). |
| Windows layer (WinRT Bluetooth, WebView2 sign-in, WinForms UI, tray) | **Written, type-checked, not yet built on Windows or run against a device.** The first `build.ps1` run (or the GitHub Actions build) is its first real compile. |
| Protocol-30 (ECC) devices such as the Plaud One | Not supported, same as the original. The app stops with a clear message. |

The first thing to run on a real device is the read-only probe (see [Testing against a real device](#testing-against-a-real-device)).

## What it does

- 🔑 Signs in to Plaud once, in a real browser window (WebView2), to get the two keys the device needs.
- 📡 Talks to the recorder directly over **Bluetooth LE** with the Windows Bluetooth APIs.
- 🔓 Runs the device's encrypted unlock (RSA-wrapped **ChaCha20-Poly1305**) itself.
- 💾 Downloads every recording and decrypts it to a playable **Ogg Opus** file.

After the one-time key fetch, it never talks to Plaud's servers again (unless you add a second device).

## Build

You need the **.NET 8 SDK**:

```powershell
winget install Microsoft.DotNet.SDK.8
```

Then, from the `windows` folder:

```powershell
.\build.ps1                 # one self-contained exe: dist\win-x64\PlaudeArchiver.exe
.\build.ps1 -Arch arm64     # for Windows on ARM (Snapdragon) PCs
```

The self-contained exe runs on any Windows 11 PC without installing .NET. Other options:

| Switch | What you get |
|---|---|
| `-Folder` | A folder of files instead of one exe. Use it if the sign-in window fails to start from the single-file build. |
| `-FrameworkDependent` | A much smaller exe that needs the .NET 8 Desktop Runtime installed. |
| `-SkipTests` | Skip the core tests. They run automatically when Python with `cryptography` is installed (`py -m pip install cryptography`). |

**No local build tools?** The workflow in this fork (`.github/workflows/windows.yml`) runs the core tests on Linux, then builds the x64 and arm64 exes on Windows. Download them from the run's **Artifacts**.

Or open `PlaudeArchiver.sln` in Visual Studio 2022 and build `PlaudeArchiver`.

## Use

1. Run `PlaudeArchiver.exe`. The dashboard opens, and an icon goes into the notification area. (Windows 11 may tuck it into the **^** overflow. Drag it out to keep it visible.)
2. **Sign in to Plaud…** opens `web.plaud.ai`. Log in normally. The app reads the session cookie the site sets. It never scrapes the page or asks you to paste a token.
3. The app fetches your keys, finds the recorder, unlocks it and lists the recordings. Recordings save to `Downloads\Plaude Recordings` unless you pick another folder.

Closing the window keeps the app in the tray and drops the Bluetooth link. **Quit** from the tray icon's menu ends it. Starting the exe again brings the running copy forward. `PlaudeArchiver.exe --tray` starts it in the tray only (handy for Startup).

The dashboard has the same three tabs as the Mac app:

- **Recordings**: date and size of each recording, a storage bar, Download / Download all / Cancel, Show in Explorer, Play, Delete, Delete all, and Record / Pause / Resume / Stop.
- **Device**: serial, battery, free space, recording state, pending firmware update, rename, and the device's settings (iBeacon wake-up, auto power off and battery mode are editable; the rest are shown read-only). "Auto sync" is left out on purpose: it is the Plaud app's "Sync in idle", which uploads to Plaud's cloud over Wi-Fi.
- **Settings**: download folder, **delete from device after download**, sign out.

### Downloads never lose a recording

- A broken download resumes where it stopped: after a gap, a dropped link, or an app restart. Progress is kept in a `.part` file next to the download.
- Every download is checked against the decrypted audio's own Ogg page checksums. The device's cipher has no integrity tag, so damaged bytes would otherwise still "decrypt".
- "Delete after download" removes the device's copy only when that check passes and the device still lists the recording at exactly the size that arrived.
- **Delete all** re-reads the device first and deletes nothing if it holds a recording you did not see in the list, or is recording.

## Where things are kept

| What | Where |
|---|---|
| Keys, token, signatures, settings | `%APPDATA%\PlaudeArchiver\state.dat`, encrypted with Windows DPAPI for your user account |
| Log | `%APPDATA%\PlaudeArchiver\log.txt` (no tokens or keys) |
| Sign-in browser profile | `%LOCALAPPDATA%\PlaudeArchiver\WebView2` (deleted on sign out) |
| Recordings | `Downloads\Plaude Recordings` by default: `plaud_<id>.ogg` (audio) and `plaud_<id>.plaud` (the encrypted original) |

## Troubleshooting

- **Every connection step is logged** to `%APPDATA%\PlaudeArchiver\log.txt`. If a connect fails, the last lines say which step stopped.
- **"Could not find the device"**: wake the recorder (press its button), and make sure the Plaud phone app is not connected to it. A connected device does not advertise.
- **"Bluetooth is turned off"**: turn it on in Settings › Bluetooth & devices, then Refresh.
- **The sign-in window does not open**: it needs the Microsoft Edge WebView2 Runtime, which Windows 11 includes. If it was removed, reinstall it from Microsoft. If it is installed and the single-file exe still fails, build with `.\build.ps1 -Folder`.
- **Playing the files**: Windows 11 Media Player plays Ogg Opus. VLC does too.
- **Do not pair the recorder in Windows Settings.** The app connects without pairing, like the Mac app.

## Testing against a real device

The app has hidden headless modes. **Quit the dashboard first** (tray icon › Quit), or the two will compete for the Bluetooth link. Each writes its report to the file given with `--out`, and to the log:

```powershell
Start-Process .\PlaudeArchiver.exe -ArgumentList '--probe-device','--out','probe.txt' -Wait; Get-Content probe.txt
```

| Mode | What it does to the device |
|------|------|
| `--probe-device` | Reads status and lists recordings. **Changes nothing. Run this first.** |
| `--probe-settings` | Reads every setting and every read command, and prints the raw replies. Changes nothing. |
| `--probe-features [--resume-from <plaud_ID.plaud>]` | Sets the clock, writes the name back unchanged, changes 3 settings and restores each one, and tests resume, the integrity check and cancel. With `--resume-from`, it also re-downloads that recording into your download folder. |
| `--test-recording` | Starts, pauses, resumes and stops a recording. **Leaves a short recording on the device.** |
| `--selftest` | Downloads the smallest recording, verifies it, then **deletes it from the device**. |
| `--decrypt <file.plaud> <private.pem>` | Decrypts a downloaded `.plaud` file to `.ogg`. No device needed. |

## How it is built

```
  web.plaud.ai  --login cookie--▶  sn-sign + gen_key  --▶  device signature + your RSA key
                                                                    │
  Note Pro  ◀--BLE 0x1910--▶  FE10 signature ▶ FE12 secret ▶  RSA-unwrap ▶ ChaCha20-Poly1305 session
                                                                    │
                            handshake ▶ list ▶ pull  --▶  PLAUD.AI file  --▶  decrypt  --▶  .ogg
```

Two projects. Everything that does not touch Windows lives in **PlaudeArchiver.Core** (plain .NET 8, no packages), so it builds and tests anywhere.

| File | Does | Swift original |
|------|------|------|
| `Core/Crypto.cs` | Fernet, RSA PKCS#1, raw ChaCha20 (RFC 8439), the `PLAUD.AI` file format, the Ogg integrity check | `Crypto.swift` |
| `Core/Proto.cs` | Packet framing, command numbers, the ChaCha20-Poly1305 session, the serial in the advert | `Protocol.swift` |
| `Core/PlaudApi.cs` | `sn-sign` / `gen_key`, Fernet replies, the region redirect | `PlaudAPI.swift` |
| `Core/DeviceClient.cs` | The protocol over any link: unlock, handshake, ordered sends, resumable pull, recording control, settings, device events | protocol half of `BLE.swift` |
| `Core/Downloader.cs` | Download with resume, part file, Ogg check, delete-after-download rules | part of `DeviceModel.swift` |
| `App/BleManager.cs` | WinRT Bluetooth: radio checks, scan and device choice, connect, GATT, writes, link loss | radio half of `BLE.swift` |
| `App/LoginForm.cs` | WebView2 window and `pld_ut` cookie capture | `LoginWindow.swift` |
| `App/DeviceModel.cs` | Dashboard state: connect with retries, actions, polling, device events | `DeviceModel.swift` |
| `App/MainForm.cs` | The WinForms dashboard | `DashboardView.swift` |
| `App/TrayContext.cs` | Notification-area icon and menu | `AppDelegate.swift` |
| `App/Store.cs` | DPAPI-encrypted state, log, Downloads folder lookup | `Store.swift` |
| `App/Probes.cs`, `App/Program.cs` | Entry point, single instance, headless test modes | `Entry.swift` |

### Differences from the Mac app

- **Secrets at rest**: state is DPAPI-encrypted for your Windows account (the Mac app relies on file protection and folder permissions).
- **Region redirect**: the API's region redirect is only followed to `https://*.plaud.ai`, so the bearer token cannot be sent to another host.
- **Sign out** also deletes the sign-in browser profile, so the next sign-in can use another account. (The Mac app keeps the web session.)
- **API errors** never echo the whole server reply, because a `gen_key` reply contains the private key.
- **Closing the window during a download** cancels it (the part file stays, so it resumes later) instead of reconnecting in the background.
- `--selftest` also requires the Ogg check to pass before it deletes anything.
- Windows has no "permission prompt" step for Bluetooth, so those messages are gone. The README screenshot mode is not ported.

## The Python scripts

`plaud_ble_pull.py` and `plaud_cloud_pull.py` at the repository root are the original's (only a help string now mentions Windows). They use `bleak`, which works on Windows. From the repository root:

```powershell
py -m pip install bleak requests cryptography
py plaud_ble_pull.py --scan
py plaud_ble_pull.py --address AA:BB:CC:DD:EE:FF --token <user_id> --keys-dir .\secrets\keys
```

## Tests

```powershell
py tests\vectors\make_vectors.py tests\vectors\out
dotnet run -c Release --project tests\PlaudeArchiver.Core.Tests -- tests\vectors\out
```

`make_vectors.py` builds a throwaway RSA key, a Fernet reply, ChaCha20 and session vectors, and a `PLAUD.AI` file around an Ogg stream written by the original script, and checks that the original script decrypts it. The C# tests then check the port against all of them, and run the full device flow against `FakeNotePro`.

## Protocol notes

The reverse-engineered protocol (GATT UUIDs, framing, the protocol-20 RSA handshake, the ECC protocol-30 variant, the file format) is in [PLAUD_NOTE_PRO_PROTOCOL.md](../PLAUD_NOTE_PRO_PROTOCOL.md), and the full command list in [DEVICE_OPERATIONS.md](../DEVICE_OPERATIONS.md). Both are the original project's.

What the original teardown found still applies: Plaud's `gen_key` endpoint hands *your private key* to the app (and keeps a copy), so the "end-to-end" encryption is not private from Plaud. This tool removes your dependence on Plaud's app and cloud sync, not Plaud's ability to read your audio.

## Legal

This is for pulling **your own** recordings off **your own** device. It only talks to Plaud's own servers and your hardware. Don't point it at devices or accounts that aren't yours.

## License

MIT, as the original. Original work © 2026 roopen219 (see [LICENSE](../LICENSE)).
