package com.salticor.sentinel

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.salticor.sentinel.databinding.ItemThreatLogBinding
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class ThreatLogAdapter :
    ListAdapter<ThreatLogEntry, ThreatLogAdapter.ThreatViewHolder>(DIFF_CALLBACK) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ThreatViewHolder {
        val binding = ItemThreatLogBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false
        )
        return ThreatViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ThreatViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    class ThreatViewHolder(
        private val binding: ItemThreatLogBinding
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(entry: ThreatLogEntry) {
            val ctx = binding.root.context
            binding.tvSourceApp.text = entry.sourceLabel
            binding.tvLogTimestamp.text = formatTime(entry.createdAtMillis)
            binding.tvMessagePreview.text = entry.capturedText
            binding.tvCapturedCoordinates.text = formatCapturedLocation(entry)

            when (entry.syncState) {
                SyncState.PENDING -> {
                    binding.tvRiskBadge.text = "SCANNING"
                    binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_cyan)
                    binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.accent_cyan))

                    binding.tvScamType.text = "Analyzing Threat (${entry.matchedRule})"
                    binding.tvWarningSummary.text = "Dispatching encrypted telemetry to SALTICOR Command Center..."

                    binding.tvMapPinStatus.text = "SENDING TO SERVER..."
                    binding.tvMapPinStatus.setBackgroundResource(R.drawable.bg_pill_cyan)
                    binding.tvMapPinStatus.setTextColor(ContextCompat.getColor(ctx, R.color.accent_cyan))
                }

                SyncState.PINNED -> {
                    val level = entry.riskLevel ?: "SAFE"
                    val score = entry.riskScore ?: 0
                    val (badgeText, badgeBg, badgeColor) = when (level) {
                        "HIGH_RISK" -> Triple(
                            "HIGH RISK • $score",
                            R.drawable.bg_risk_high,
                            R.color.risk_high
                        )
                        "SUSPICIOUS" -> Triple(
                            "SUSPICIOUS • $score",
                            R.drawable.bg_risk_suspicious,
                            R.color.risk_suspicious
                        )
                        else -> Triple(
                            "SAFE • $score",
                            R.drawable.bg_risk_safe,
                            R.color.risk_safe
                        )
                    }
                    binding.tvRiskBadge.text = badgeText
                    binding.tvRiskBadge.setBackgroundResource(badgeBg)
                    binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, badgeColor))

                    binding.tvScamType.text = entry.scamType ?: entry.matchedRule
                    binding.tvWarningSummary.text = entry.warningEnglish
                        ?.takeIf { it.isNotBlank() }
                        ?: "Evaluated by SALTICOR Command Center."

                    val code = entry.httpStatusCode ?: 200
                    val idPart = entry.reportId?.takeIf { it > 0 }?.let { " • Report #$it" }.orEmpty()
                    val areaPart = entry.wardArea?.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
                    binding.tvMapPinStatus.text = "$code OK - PINNED TO MAP$idPart$areaPart"
                    binding.tvMapPinStatus.setBackgroundResource(R.drawable.bg_pill_active)
                    binding.tvMapPinStatus.setTextColor(ContextCompat.getColor(ctx, R.color.status_active))
                }

                SyncState.FAILED -> {
                    binding.tvRiskBadge.text = "SYNC FAILED"
                    binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_risk_high)
                    binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.risk_high))

                    binding.tvScamType.text = "Flagged Locally (${entry.matchedRule})"
                    binding.tvWarningSummary.text = "Telemetry upload failed. Verify internet connectivity."

                    val exactError = entry.errorMessage?.takeIf { it.isNotBlank() }
                        ?: "Unknown server sync failure"
                    binding.tvMapPinStatus.text = "SYNC ERROR: $exactError"
                    binding.tvMapPinStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
                    binding.tvMapPinStatus.setTextColor(ContextCompat.getColor(ctx, R.color.status_warn))
                }
            }
        }

        private fun formatCapturedLocation(entry: ThreatLogEntry): String {
            val lat = entry.capturedLatitude
            val lon = entry.capturedLongitude
            val area = entry.capturedArea?.takeIf { it.isNotBlank() }
            val provider = entry.locationProvider?.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
            return if (lat != null && lon != null) {
                val latStr = String.format(Locale.US, "%.6f", lat)
                val lonStr = String.format(Locale.US, "%.6f", lon)
                val areaSuffix = area?.let { " • $it" }.orEmpty()
                "GPS: $latStr, $lonStr$areaSuffix$provider"
            } else {
                val fallbackArea = area ?: ThreatApiClient.AREA_LIVE_SENTINEL
                "GPS: Unavailable • Area: $fallbackArea"
            }
        }

        private fun formatTime(millis: Long): String {
            if (millis <= 0L) return "--:--:--"
            return TIME_FORMATTER.format(Instant.ofEpochMilli(millis))
        }
    }

    companion object {
        private val TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter
            .ofPattern("dd MMM • HH:mm:ss", Locale.getDefault())
            .withZone(ZoneId.systemDefault())

        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<ThreatLogEntry>() {
            override fun areItemsTheSame(oldItem: ThreatLogEntry, newItem: ThreatLogEntry): Boolean {
                return oldItem.localId == newItem.localId
            }

            override fun areContentsTheSame(oldItem: ThreatLogEntry, newItem: ThreatLogEntry): Boolean {
                return oldItem == newItem
            }
        }
    }
}
