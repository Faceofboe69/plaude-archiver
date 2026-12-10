<div align="center">

<img src="../assets/icon-512.png" alt="Plaude Archiver" width="96">

# Plaude Archiver for Android

**Pull your Plaud Note Pro's recordings straight onto your phone over Bluetooth, with no cloud sync.**

An Android port of [Plaude Archiver](https://github.com/AllenChen-Xingan/plaude-archiver) (macOS), in the `android` folder of this fork. Same protocol and the same download safety rules as the macOS and Windows versions.

<sub>An independent interoperability tool for personal use, not affiliated with or endorsed by Plaud.</sub>

</div>

---

## Status

| Part | State |
|---|---|
| Protocol core (`core/`, plain Java): crypto, unlock, handshake, list, resumable download, delete safety, scan rules | **Tested**: 30 tests against vectors from Python `cryptography` and the original script's own decrypter, plus a simulated Note Pro. They run in CI on every build. |
| Android app (`app/`, Kotlin + Jetpack Compose): Bluetooth, sign-in, saving, screen | **Builds in CI. Not yet tried on a phone or a recorder.** |
| Recording control, device settings, rename | Not in this version (download-focused). |

## What it does

1. **Sign in to Plaud once** in a web view, to fetch the two keys the recorder needs. That is the only time the app goes online.
2. **Find the recorder over Bluetooth LE**, unlock its encrypted link (RSA-wrapped ChaCha20-Poly1305), and list its recordings.
3. **Download** one or all. Each recording is decrypted to an Ogg Opus file and saved to **Download/Plaude Recordings**, where the Files app and any player can see it. Play or Share from the list.

### Downloads never lose a recording

- A broken download resumes where it stopped, after a gap, a dropped link, or an app restart. Progress is kept in a private part file.
- Every download is checked against the decrypted audio's own Ogg page checksums, and the saved file is read back and checked again.
- **Delete from recorder after download** removes the recorder's copy only after that, and only when the recorder still lists the recording at exactly the size that arrived.

## Install

1. Open the latest **android** run under your fork's **Actions** tab, and download **PlaudeArchiver-android-apk** from Artifacts at the bottom. Unzip it to get `app-debug.apk`.
2. Open the APK on your phone and allow installing from that source when Android asks.
3. Requires **Android 10 or newer** and Bluetooth LE.

**Updating:** until the fork has a stable signing key (two repository secrets, `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD`), each build is signed with a different throwaway key. Android then refuses to install a new build over an old one: uninstall the old one first, and sign in again.

## Use

1. **Close the Plaud app** first (and keep it closed while pulling). A recorder connected to the Plaud app stops advertising, and the Plaud app transfers and may upload recordings when it connects.
2. Wake the recorder with its button.
3. In Plaude Archiver: **Sign in to Plaud**, allow **Nearby devices** (on Android 10 and 11: Location, with Location turned on), then **Refresh**.

The screen stays on while the app works: a transfer pauses if the phone sleeps mid-download.

## Where things are kept

| What | Where |
|---|---|
| Keys, token, signatures, settings | App-private storage, encrypted with an Android Keystore key. Excluded from cloud backup and device transfer. |
| Recordings | `Download/Plaude Recordings/plaud_<date>_<time>_<id>.ogg` |
| Log | App-private; menu › **Copy log** puts the last lines on the clipboard (no tokens or keys). |

## Build it yourself

Android Studio, or with JDK 17 and the Android SDK:

```bash
cd android
python3 tests/vectors/make_vectors.py tests/vectors/out   # needs: pip install cryptography
./gradlew :core:test :app:assembleDebug
```

The core tests also run with nothing but a JDK:

```bash
javac -d /tmp/core $(find core/src/main/java core/src/test/java -name '*.java' ! -name 'CoreTestsJUnit.java')
java -cp /tmp/core app.plaude.core.CoreTests tests/vectors/out
```

## License

MIT, as the original. Original work © 2026 roopen219 (see [LICENSE](../LICENSE)).
