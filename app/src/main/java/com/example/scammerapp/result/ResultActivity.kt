package com.example.scammerapp.result

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.widget.LinearLayout
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import com.example.scammerapp.R
import com.example.scammerapp.analysis.CodeFormat
import com.example.scammerapp.analysis.ScamEngine
import com.example.scammerapp.analysis.ScanReport
import com.example.scammerapp.analysis.Severity
import com.example.scammerapp.databinding.ActivityResultBinding
import com.example.scammerapp.databinding.ItemFindingBinding
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.util.Locale

class ResultActivity : AppCompatActivity() {

    private lateinit var binding: ActivityResultBinding
    private lateinit var report: ScanReport

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityResultBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val payload = intent.getStringExtra(EXTRA_PAYLOAD).orEmpty()
        val format = intent.getStringExtra(EXTRA_FORMAT)
            ?.let { runCatching { CodeFormat.valueOf(it) }.getOrNull() }
            ?: CodeFormat.UNKNOWN
        report = ScamEngine.analyze(payload, format)

        render()

        binding.openButton.setOnClickListener { openTarget() }
        binding.copyButton.setOnClickListener { copyPayload() }
        binding.shareButton.setOnClickListener { shareReport() }
        binding.scanAgainButton.setOnClickListener { finish() }
        binding.backButton.setOnClickListener { finish() }
    }

    private fun render() {
        val severity = report.severity
        val color = severityColor(severity)

        binding.scoreText.text = String.format(Locale.getDefault(), "%d", report.score)
        binding.headerCard.setCardBackgroundColor(color)
        binding.gauge.score = report.score
        binding.gauge.progressColor = Color.WHITE
        binding.gauge.trackColor = 0x40FFFFFF

        binding.severityText.text = severityLabel(severity)
        binding.severityText.backgroundTintList = ColorStateList.valueOf(severityContainerColor(severity))
        binding.severityText.setTextColor(color)
        binding.summaryText.text = summaryFor(severity)

        binding.payloadText.text = report.payload
        if (report.format == CodeFormat.UNKNOWN) {
            binding.formatChip.visibility = View.GONE
        } else {
            binding.formatChip.visibility = View.VISIBLE
            binding.formatChip.text = report.format.label
            binding.formatChip.contentDescription = getString(R.string.scanned_format, report.format.label)
        }
        if (report.host.isNullOrEmpty()) {
            binding.hostLabel.visibility = View.GONE
            binding.hostText.visibility = View.GONE
        } else {
            binding.hostLabel.visibility = View.VISIBLE
            binding.hostText.visibility = View.VISIBLE
            binding.hostText.text = report.host
        }

        val findings = report.findings
        binding.findingsTitle.visibility = if (findings.isEmpty()) View.GONE else View.VISIBLE
        binding.noFindingsText.visibility = if (findings.isEmpty()) View.VISIBLE else View.GONE
        binding.findingsContainer.removeAllViews()

        findings.forEachIndexed { index, finding ->
            val item = ItemFindingBinding.inflate(layoutInflater, binding.findingsContainer, false)
            item.findingTitle.text = finding.title
            item.findingDetail.text = finding.detail
            item.findingDot.backgroundTintList = ColorStateList.valueOf(severityColor(finding.severity))
            binding.findingsContainer.addView(item.root)

            if (index < findings.lastIndex) {
                val divider = View(this).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        resources.getDimensionPixelSize(R.dimen.divider_height)
                    )
                    setBackgroundColor(ContextCompat.getColor(this@ResultActivity, R.color.outline_variant))
                }
                binding.findingsContainer.addView(divider)
            }
        }

        val canOpen = report.target?.startsWith("http") == true
        binding.openButton.visibility = if (canOpen) View.VISIBLE else View.GONE
        binding.openButton.setText(
            if (severity == Severity.HIGH || severity == Severity.MEDIUM) {
                R.string.open_link_risky
            } else {
                R.string.open_link
            }
        )
    }

    private fun openTarget() {
        val target = report.target ?: return
        if (!target.startsWith("http")) return

        if (report.severity == Severity.HIGH || report.severity == Severity.MEDIUM) {
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.open_warning_title)
                .setMessage(R.string.open_warning_body)
                .setNegativeButton(R.string.cancel, null)
                .setPositiveButton(R.string.open_warning_confirm) { _, _ -> launchLink(target) }
                .show()
        } else {
            launchLink(target)
        }
    }

    private fun launchLink(target: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, target.toUri()))
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(this, R.string.no_browser, Toast.LENGTH_LONG).show()
        }
    }

    private fun copyPayload() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("scan", report.payload))
        Toast.makeText(this, R.string.copied, Toast.LENGTH_SHORT).show()
    }

    private fun shareReport() {
        val summary = report.findings.joinToString("\n") { "• ${it.title}: ${it.detail}" }
        val text = getString(
            R.string.share_text,
            report.payload,
            report.score,
            severityLabel(report.severity),
            summary
        )
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        startActivity(Intent.createChooser(intent, getString(R.string.share_report)))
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

    private fun severityContainerColor(severity: Severity): Int = ContextCompat.getColor(
        this,
        when (severity) {
            Severity.SAFE -> R.color.sev_safe_container
            Severity.LOW -> R.color.sev_low_container
            Severity.MEDIUM -> R.color.sev_medium_container
            Severity.HIGH -> R.color.sev_high_container
        }
    )

    private fun summaryFor(severity: Severity): String = getString(
        when (severity) {
            Severity.SAFE -> R.string.summary_safe
            Severity.LOW -> R.string.summary_low
            Severity.MEDIUM -> R.string.summary_medium
            Severity.HIGH -> R.string.summary_high
        }
    )

    companion object {
        private const val EXTRA_PAYLOAD = "extra_payload"
        private const val EXTRA_FORMAT = "extra_format"

        fun createIntent(context: Context, payload: String, format: CodeFormat = CodeFormat.UNKNOWN): Intent =
            Intent(context, ResultActivity::class.java)
                .putExtra(EXTRA_PAYLOAD, payload)
                .putExtra(EXTRA_FORMAT, format.name)
    }
}
