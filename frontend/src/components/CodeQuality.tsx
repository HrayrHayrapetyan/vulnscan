import { motion } from 'framer-motion';
import {
  Activity, Copy, Skull, Eye,
  BarChart3, TrendingUp
} from 'lucide-react';
import type { CodeQualityMetrics } from '../utils/types';

interface CodeQualityProps {
  metrics: CodeQualityMetrics;
}

function MetricCard({
  icon: Icon, label, value, subtitle, color, delay
}: {
  icon: React.ElementType; label: string; value: string | number; subtitle?: string; color: string; delay: number
}) {
  return (
    <motion.div
      className="bg-vulnscan-surface border border-vulnscan-border rounded-xl p-5"
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay }}
    >
      <div className="flex items-center gap-3 mb-3">
        <div className={`p-2 rounded-lg ${color}`}>
          <Icon className="w-5 h-5" />
        </div>
        <span className="text-sm text-vulnscan-text-muted">{label}</span>
      </div>
      <div className="text-3xl font-bold font-mono">{value}</div>
      {subtitle && (
        <div className="text-xs text-vulnscan-text-muted mt-1">{subtitle}</div>
      )}
    </motion.div>
  );
}

function ProgressBar({ value, max, color }: { value: number; max: number; color: string }) {
  const pct = Math.min((value / max) * 100, 100);
  return (
    <div className="w-full h-2 bg-vulnscan-bg rounded-full overflow-hidden">
      <motion.div
        className={`h-full rounded-full ${color}`}
        initial={{ width: 0 }}
        animate={{ width: `${pct}%` }}
        transition={{ duration: 0.8, ease: 'easeOut' }}
      />
    </div>
  );
}

export function CodeQuality({ metrics }: CodeQualityProps) {
  const complexityRating = metrics.avg_cyclomatic <= 5 ? 'Low' : metrics.avg_cyclomatic <= 10 ? 'Moderate' : 'High';
  const complexityColor = metrics.avg_cyclomatic <= 5 ? 'text-vulnscan-low' : metrics.avg_cyclomatic <= 10 ? 'text-vulnscan-medium' : 'text-vulnscan-high';

  return (
    <div>
      {/* Main Metrics Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
        <MetricCard
          icon={BarChart3}
          label="Avg Cyclomatic"
          value={metrics.avg_cyclomatic}
          subtitle={`Max: ${metrics.max_cyclomatic}`}
          color="bg-vulnscan-accent/20 text-vulnscan-accent"
          delay={0}
        />
        <MetricCard
          icon={Activity}
          label="Avg Cognitive"
          value={metrics.avg_cognitive}
          subtitle={`Max: ${metrics.max_cognitive}`}
          color="bg-purple-500/20 text-purple-400"
          delay={0.1}
        />
        <MetricCard
          icon={Copy}
          label="Duplication"
          value={`${metrics.duplication_percentage}%`}
          subtitle="of codebase"
          color="bg-vulnscan-medium/20 text-vulnscan-medium"
          delay={0.2}
        />
        <MetricCard
          icon={Skull}
          label="Dead Code"
          value={metrics.dead_code_count}
          subtitle="findings"
          color="bg-vulnscan-high/20 text-vulnscan-high"
          delay={0.3}
        />
      </div>

      {/* Detailed Breakdown */}
      <motion.div
        className="bg-vulnscan-surface border border-vulnscan-border rounded-xl p-6"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.4 }}
      >
        <h3 className="text-lg font-semibold mb-5 flex items-center gap-2">
          <TrendingUp className="w-5 h-5 text-vulnscan-accent" />
          Complexity Overview
        </h3>

        <div className="space-y-5">
          {/* Cyclomatic */}
          <div>
            <div className="flex justify-between text-sm mb-2">
              <span className="text-vulnscan-text-muted">Cyclomatic Complexity (avg)</span>
              <span className={complexityColor}>{complexityRating} ({metrics.avg_cyclomatic})</span>
            </div>
            <ProgressBar value={metrics.avg_cyclomatic} max={25} color="bg-vulnscan-accent" />
            <div className="flex justify-between text-xs text-vulnscan-text-muted mt-1">
              <span>0</span>
              <span>Threshold: 10</span>
              <span>25+</span>
            </div>
          </div>

          {/* Cognitive */}
          <div>
            <div className="flex justify-between text-sm mb-2">
              <span className="text-vulnscan-text-muted">Cognitive Complexity (avg)</span>
              <span>{metrics.avg_cognitive}</span>
            </div>
            <ProgressBar value={metrics.avg_cognitive} max={30} color="bg-purple-500" />
            <div className="flex justify-between text-xs text-vulnscan-text-muted mt-1">
              <span>0</span>
              <span>Threshold: 15</span>
              <span>30+</span>
            </div>
          </div>

          {/* Summary stats */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-4 border-t border-vulnscan-border">
            <div>
              <div className="text-2xl font-bold font-mono">{metrics.total_functions}</div>
              <div className="text-xs text-vulnscan-text-muted">Total Functions</div>
            </div>
            <div>
              <div className="text-2xl font-bold font-mono">{metrics.functions_above_threshold}</div>
              <div className="text-xs text-vulnscan-text-muted">Above Threshold</div>
            </div>
            <div>
              <div className="text-2xl font-bold font-mono flex items-center gap-1">
                <Eye className="w-4 h-4 text-vulnscan-info" />
                {metrics.hotspot_count}
              </div>
              <div className="text-xs text-vulnscan-text-muted">Security Hotspots</div>
            </div>
            <div>
              <div className="text-2xl font-bold font-mono">
                {metrics.total_lines.toLocaleString()}
              </div>
              <div className="text-xs text-vulnscan-text-muted">Lines of Code</div>
            </div>
          </div>
        </div>
      </motion.div>
    </div>
  );
}
