package com.example.scammerapp

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.example.scammerapp.analysis.CodeFormat
import com.example.scammerapp.analysis.ScamEngine
import com.example.scammerapp.analysis.Severity
import com.example.scammerapp.data.HistoryStore
import com.example.scammerapp.databinding.ActivityMainBinding
import com.example.scammerapp.databinding.ItemHistoryBinding
import com.example.scammerapp.result.ResultActivity
import com.example.scammerapp.scanner.ScanActivity
import java.text.DateFormat
import java.util.Date

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var historyStore: HistoryStore

    private val permissionLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            openScanner()
        } else {
            Toast.makeText(this, R.string.camera_permission_rationale, Toast.LENGTH_LONG).show()
        }
    }

    private val scannerLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            result.data?.getStringExtra(ScanActivity.EXTRA_PAYLOAD)?.let { payload ->
                val format = result.data?.getStringExtra(ScanActivity.EXTRA_FORMAT)
                    ?.let { name -> runCatching { CodeFormat.valueOf(name) }.getOrNull() }
                    ?: CodeFormat.UNKNOWN
                saveToHistory(payload, format)
                startActivity(ResultActivity.createIntent(this, payload, format))
                renderHistory()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        historyStore = HistoryStore(this)

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main)) { view, insets ->
            val systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom)
            insets
        }

        binding.scanButton.setOnClickListener { requestScan() }
        binding.checkButton.setOnClickListener { checkTypedPayload() }
        binding.clearButton.setOnClickListener {
            historyStore.clear()
            renderHistory()
        }

        renderHistory()
    }

    private fun requestScan() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            openScanner()
        } else {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun openScanner() {
        scannerLauncher.launch(Intent(this, ScanActivity::class.java))
    }

    private fun checkTypedPayload() {
        val payload = binding.urlInput.text?.toString()?.trim().orEmpty()
        if (payload.isEmpty()) {
            binding.urlInputLayout.error = getString(R.string.empty_url)
            return
        }
        binding.urlInputLayout.error = null
        binding.urlInput.text = null

        saveToHistory(payload, CodeFormat.UNKNOWN)
        startActivity(ResultActivity.createIntent(this, payload))
        renderHistory()
    }

    private fun saveToHistory(payload: String, format: CodeFormat) {
        historyStore.add(ScamEngine.analyze(payload, format))
    }

    private fun renderHistory() {
        binding.historyContainer.removeAllViews()

        val entries = historyStore.all()
        binding.emptyHistory.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
        binding.clearButton.visibility = if (entries.isEmpty()) View.GONE else View.VISIBLE
        binding.historyCount.visibility = if (entries.isEmpty()) View.GONE else View.VISIBLE
        binding.historyCount.text = entries.size.toString()

        entries.forEach { entry ->
            val item = ItemHistoryBinding.inflate(layoutInflater, binding.historyContainer, false)
            val severity = runCatching { Severity.valueOf(entry.severity) }.getOrDefault(Severity.SAFE)
            val format = runCatching { CodeFormat.valueOf(entry.format) }.getOrDefault(CodeFormat.UNKNOWN)

            item.historyPayload.text = entry.payload
            item.historyMeta.text = getString(
                R.string.history_meta,
                severityLabel(severity),
                entry.score,
                DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(entry.timestamp))
            )
            if (format == CodeFormat.UNKNOWN) {
                item.historyFormat.visibility = View.GONE
            } else {
                item.historyFormat.visibility = View.VISIBLE
                item.historyFormat.text = format.label
                item.historyFormat.contentDescription = getString(R.string.scanned_format, format.label)
            }
            item.severityStripe.backgroundTintList = ColorStateList.valueOf(severityColor(severity))
            item.root.setOnClickListener {
                startActivity(ResultActivity.createIntent(this, entry.payload, format))
            }
            binding.historyContainer.addView(item.root)
        }
    }

    private fun severityLabel(severity: Severity): String = getString(
        when (severity) {
            Severity.SAFE -> R.string.safe
            Severity.LOW -> R.string.low_risk
            Severity.MEDIUM -> R.string.medium_risk
            Severity.HIGH -> R.string.high_risk
        }
    )

    private fun severityColor(severity: Severity): Int = ContextCompat.getColor(
        this,
        when (severity) {
            Severity.SAFE -> R.color.sev_safe
            Severity.LOW -> R.color.sev_low
            Severity.MEDIUM -> R.color.sev_medium
            Severity.HIGH -> R.color.sev_high
        }
    )
}
