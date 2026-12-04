package dev.warpscout.app

import android.content.Context
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException

/** Cross-process result handoff for the VPN service, which runs in the separate :vpn process. */
internal object TunnelLaneComparisonBridge {
    private val safeId = Regex("[A-Za-z0-9_-]{1,80}")

    private fun resultFile(context: Context, requestId: String): AtomicFile {
        require(safeId.matches(requestId)) { "invalid tunnel-lane comparison request id" }
        return AtomicFile(File(context.filesDir, "tunnel-lane-comparison-$requestId.json"))
    }

    fun clear(context: Context, requestId: String) {
        resultFile(context, requestId).delete()
    }

    fun write(context: Context, requestId: String, value: JSONObject) {
        val file = resultFile(context, requestId)
        val stream = file.startWrite()
        try {
            stream.write(value.toString().toByteArray(Charsets.UTF_8))
            file.finishWrite(stream)
        } catch (t: Throwable) {
            file.failWrite(stream)
            throw t
        }
    }

    fun read(context: Context, requestId: String): JSONObject? = try {
        resultFile(context, requestId).openRead().bufferedReader(Charsets.UTF_8).use { reader ->
            JSONObject(reader.readText())
        }
    } catch (_: FileNotFoundException) {
        null
    }
}
