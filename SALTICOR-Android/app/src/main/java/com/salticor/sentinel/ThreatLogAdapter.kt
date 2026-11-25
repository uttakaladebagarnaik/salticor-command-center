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

            when (entry.syncState) {
                SyncState.PENDING -> {
                    binding.tvRiskBadge.text = "SCANNING"
                    binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_cyan)
                    binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.accent_cyan))

                    binding.tvScamType.text = "Analyzing Threat (${entry.matchedRule})"
                    binding.tvWarningSummary.text = "Dispatching encrypted telemetry to SALTICOR Command Center..."

                    binding.tvMapPinStatus.text = "SYNCING TO SALTICOR COMMAND CENTER..."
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

                    val latStr = entry.latitude?.let { String.format(Locale.US, "%.4f", it) } ?: "--"
                    val lonStr = entry.longitude?.let { String.format(Locale.US, "%.4f", it) } ?: "--"
                    val idSuffix = entry.reportId?.takeIf { it > 0 }?.let { "#$it • " } ?: ""
                    binding.tvMapPinStatus.text =
                        "PINNED TO SALTICOR COMMAND CENTER MAP ($idSuffix$latStr, $lonStr)"
                    binding.tvMapPinStatus.setBackgroundResource(R.drawable.bg_pill_active)
                    binding.tvMapPinStatus.setTextColor(ContextCompat.getColor(ctx, R.color.status_active))
                }

                SyncState.FAILED -> {
                    binding.tvRiskBadge.text = "OFFLINE"
                    binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_inactive)
                    binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.status_warn))

                    binding.tvScamType.text = "Flagged Locally (${entry.matchedRule})"
                    binding.tvWarningSummary.text = entry.errorMessage
                        ?: "Could not reach SALTICOR Command Center."

                    binding.tvMapPinStatus.text = "TELEMETRY NOT PINNED — CHECK NETWORK CONNECTION"
                    binding.tvMapPinStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
                    binding.tvMapPinStatus.setTextColor(ContextCompat.getColor(ctx, R.color.status_warn))
                }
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
