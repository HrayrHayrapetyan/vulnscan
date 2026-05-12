import { motion } from 'framer-motion';
import {
  Shield, AlertTriangle, FileCode, Clock, RefreshCw,
  TrendingUp, AlertCircle, CheckCircle2, Download
} from 'lucide-react';
import type { ScanResult } from '../utils/types';
import { getReportDownloadUrl } from '../utils/api';

interface DashboardProps {
  result: ScanResult;
  onNewScan: () => void;
}

export function Dashboard({ result, onNewScan }: DashboardProps) {
  const { summary } = result;
  
  const gradeColors: Record<string, string> = {
    A: 'from-green-500 to-emerald-600',
    B: 'from-lime-500 to-green-600',
    C: 'from-yellow-500 to-amber-600',
    D: 'from-orange-500 to-red-500',
    F: 'from-red-500 to-red-700',
  };

  const gradeGlow: Record<string, string> = {
    A: 'shadow-green-500/30',
    B: 'shadow-lime-500/30',
    C: 'shadow-yellow-500/30',
    D: 'shadow-orange-500/30',
    F: 'shadow-red-500/30',
  };

  const severityCounts = [
    { label: 'Critical', count: summary.critical_count, color: 'bg-vulnscan-critical', icon: AlertCircle },
    { label: 'High', count: summary.high_count, color: 'bg-vulnscan-high', icon: AlertTriangle },
    { label: 'Medium', count: summary.medium_count, color: 'bg-vulnscan-medium', icon: TrendingUp },
    { label: 'Low', count: summary.low_count, color: 'bg-vulnscan-low', icon: CheckCircle2 },
  ];

  return (
    <div>
      {/* Header with Grade */}
      <div className="flex flex-col lg:flex-row gap-6 mb-8">
        {/* Grade Card */}
        <motion.div
          className="lg:w-72 bg-vulnscan-surface border border-vulnscan-border rounded-2xl p-6"
          initial={{ opacity: 0, scale: 0.9 }}
          animate={{ opacity: 1, scale: 1 }}
        >
          <div className="text-center">
            <motion.div
              className={`w-32 h-32 mx-auto rounded-full bg-gradient-to-br ${gradeColors[summary.grade]} flex items-center justify-center shadow-2xl ${gradeGlow[summary.grade]}`}
              initial={{ scale: 0 }}
              animate={{ scale: 1 }}
              transition={{ type: 'spring', stiffness: 200, delay: 0.2 }}
            >
              <span className="text-6xl font-bold text-white font-display">
                {summary.grade}
              </span>
            </motion.div>
            <div className="mt-4">
              <div className="text-3xl font-bold">{summary.security_score}</div>
              <div className="text-vulnscan-text-muted text-sm">Security Score</div>
            </div>
          </div>
        </motion.div>

        {/* Stats Grid */}
        <div className="flex-1 grid grid-cols-2 md:grid-cols-4 gap-4">
          {severityCounts.map((item, idx) => (
            <motion.div
              key={item.label}
              className="bg-vulnscan-surface border border-vulnscan-border rounded-xl p-4"
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.1 * idx }}
            >
              <div className="flex items-center justify-between mb-3">
                <item.icon className={`w-5 h-5 ${item.color.replace('bg-', 'text-')}`} />
                <span className={`w-2 h-2 rounded-full ${item.color}`} />
              </div>
              <div className="text-3xl font-bold font-mono">{item.count}</div>
              <div className="text-sm text-vulnscan-text-muted">{item.label}</div>
            </motion.div>
          ))}
        </div>
      </div>

      {/* Project Info Bar */}
      <motion.div
        className="bg-vulnscan-surface border border-vulnscan-border rounded-xl p-4 flex flex-wrap items-center justify-between gap-4"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.3 }}
      >
        <div className="flex items-center gap-6 flex-wrap">
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-vulnscan-accent" />
            <span className="font-semibold">{result.project_name}</span>
          </div>
          <div className="flex items-center gap-2 text-vulnscan-text-muted">
            <FileCode className="w-4 h-4" />
            <span>{result.files_scanned.toLocaleString()} files</span>
          </div>
          <div className="flex items-center gap-2 text-vulnscan-text-muted">
            <span className="font-mono">{result.lines_of_code.toLocaleString()}</span>
            <span>lines of code</span>
          </div>
          <div className="flex items-center gap-2 text-vulnscan-text-muted">
            <Clock className="w-4 h-4" />
            <span>{result.duration_seconds.toFixed(1)}s</span>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <a
            href={getReportDownloadUrl(result.scan_id)}
            className="flex items-center gap-2 px-4 py-2 bg-vulnscan-low/10 hover:bg-vulnscan-low/20 text-vulnscan-low rounded-lg transition-colors"
          >
            <Download className="w-4 h-4" />
            Report
          </a>
          <button
            onClick={onNewScan}
            className="flex items-center gap-2 px-4 py-2 bg-vulnscan-accent/10 hover:bg-vulnscan-accent/20 text-vulnscan-accent rounded-lg transition-colors"
          >
            <RefreshCw className="w-4 h-4" />
            New Scan
          </button>
        </div>
      </motion.div>

      {/* Total Issues Summary */}
      <motion.div
        className="mt-6 p-4 bg-vulnscan-surface-light/50 border border-vulnscan-border rounded-xl"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.4 }}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <AlertTriangle className={`w-6 h-6 ${summary.total_issues > 0 ? 'text-vulnscan-high' : 'text-vulnscan-low'}`} />
            <div>
              <span className="text-2xl font-bold">{summary.total_issues}</span>
              <span className="text-vulnscan-text-muted ml-2">total issues found</span>
            </div>
          </div>
          
          {/* Severity Bar */}
          <div className="hidden md:flex items-center gap-1 h-4 w-64 bg-vulnscan-bg rounded-full overflow-hidden">
            {summary.critical_count > 0 && (
              <div 
                className="h-full bg-vulnscan-critical" 
                style={{ width: `${(summary.critical_count / summary.total_issues) * 100}%` }}
              />
            )}
            {summary.high_count > 0 && (
              <div 
                className="h-full bg-vulnscan-high" 
                style={{ width: `${(summary.high_count / summary.total_issues) * 100}%` }}
              />
            )}
            {summary.medium_count > 0 && (
              <div 
                className="h-full bg-vulnscan-medium" 
                style={{ width: `${(summary.medium_count / summary.total_issues) * 100}%` }}
              />
            )}
            {summary.low_count > 0 && (
              <div 
                className="h-full bg-vulnscan-low" 
                style={{ width: `${(summary.low_count / summary.total_issues) * 100}%` }}
              />
            )}
          </div>
        </div>
      </motion.div>
    </div>
  );
}

