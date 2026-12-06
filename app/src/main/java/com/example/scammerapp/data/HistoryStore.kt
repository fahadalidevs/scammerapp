package com.example.scammerapp.data

import android.content.Context
import androidx.core.content.edit
import com.example.scammerapp.analysis.ScanReport
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

class HistoryStore(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    data class Entry(
        val payload: String,
        val score: Int,
        val severity: String,
        val timestamp: Long,
        val format: String = ""
    )

    fun add(report: ScanReport) {
        val entries = all().filterNot { it.payload == report.payload }.toMutableList()
        entries.add(
            0,
            Entry(
                report.payload,
                report.score,
                report.severity.name,
                System.currentTimeMillis(),
                report.format.name
            )
        )
        write(entries.take(MAX_ENTRIES))
    }

    fun all(): List<Entry> {
        val raw = prefs.getString(KEY_ENTRIES, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).map { index ->
                val item = array.getJSONObject(index)
                Entry(
                    payload = item.optString("payload"),
                    score = item.optInt("score"),
                    severity = item.optString("severity"),
                    timestamp = item.optLong("timestamp"),
                    format = item.optString("format")
                )
            }
        } catch (e: JSONException) {
            emptyList()
        }
    }

    fun clear() {
        prefs.edit { remove(KEY_ENTRIES) }
    }

    private fun write(entries: List<Entry>) {
        val array = JSONArray()
        entries.forEach { entry ->
            array.put(
                JSONObject().apply {
                    put("payload", entry.payload)
                    put("score", entry.score)
                    put("severity", entry.severity)
                    put("timestamp", entry.timestamp)
                    put("format", entry.format)
                }
            )
        }
        prefs.edit { putString(KEY_ENTRIES, array.toString()) }
    }

    private companion object {
        const val PREFS_NAME = "scan_history"
        const val KEY_ENTRIES = "entries"
        const val MAX_ENTRIES = 20
    }
}
