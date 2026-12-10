package app.plaude.android

import android.content.ActivityNotFoundException
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import app.plaude.core.Crypto
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Saves recordings to Download/Plaude Recordings through MediaStore: visible in the Files app and
 * to any player, and no storage permission needed on Android 10+.
 */
object RecordingSaver {
    const val FOLDER = "Plaude Recordings"

    fun fileName(sessionId: Long): String =
        "plaud_" + SimpleDateFormat("yyyy-MM-dd_HHmm", Locale.US).format(Date(sessionId * 1000)) + "_" + sessionId + ".ogg"

    /** Writes the file, then reads it back and checks it is still a whole Ogg stream. */
    fun saveOgg(context: Context, sessionId: Long, data: ByteArray): Uri {
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, fileName(sessionId))
            put(MediaStore.MediaColumns.MIME_TYPE, "audio/ogg")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/" + FOLDER)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("could not create the file in Downloads")
        try {
            resolver.openOutputStream(uri)?.use { it.write(data) } ?: throw IOException("could not open the new file")
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            // A copy only counts once it reads back whole: the device's copy may be deleted next.
            val back = resolver.openInputStream(uri)?.use { it.readBytes() } ?: throw IOException("could not read the file back")
            if (back.size != data.size || !Crypto.isCompleteOgg(back)) throw IOException("the saved file did not read back whole")
            return uri
        } catch (e: Exception) {
            try { resolver.delete(uri, null, null) } catch (_: Exception) { }
            throw e
        }
    }

    fun exists(context: Context, uri: String): Boolean = try {
        context.contentResolver.query(Uri.parse(uri), arrayOf(MediaStore.MediaColumns._ID), null, null, null)
            ?.use { it.moveToFirst() } ?: false
    } catch (_: Exception) {
        false
    }

    fun open(context: Context, uri: String) {
        val intent = Intent(Intent.ACTION_VIEW).setDataAndType(Uri.parse(uri), "audio/ogg")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        try { context.startActivity(intent) } catch (_: ActivityNotFoundException) { }
    }

    fun share(context: Context, uri: String) {
        val send = Intent(Intent.ACTION_SEND).setType("audio/ogg")
            .putExtra(Intent.EXTRA_STREAM, Uri.parse(uri))
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(Intent.createChooser(send, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
