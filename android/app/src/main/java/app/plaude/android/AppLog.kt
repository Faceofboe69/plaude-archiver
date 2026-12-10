package app.plaude.android

import android.content.Context
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** A small log file in the app's private storage (no tokens or keys), for "Copy log". */
class AppLog(context: Context) {
    private val file = File(context.filesDir, "log.txt")
    private val old = File(context.filesDir, "log.old.txt")
    private val stamp = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US)

    @Synchronized
    fun write(line: String) {
        Log.i("PlaudeArchiver", line)
        try {
            if (file.length() > 1_000_000) file.renameTo(old)
            file.appendText(stamp.format(Date()) + "  " + line + "\n")
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun tail(lines: Int = 120): String = try {
        file.readLines().takeLast(lines).joinToString("\n")
    } catch (_: Exception) {
        "(no log yet)"
    }
}
