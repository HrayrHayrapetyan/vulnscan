import { useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Shield, FileCode, Bug, Loader2, Search, Key, BookOpen, Package, Globe, Terminal } from 'lucide-react';
import type { ScanProgress as ScanProgressType, ActivityLogEntry } from '../utils/types';

interface ScanProgressProps {
  progress: ScanProgressType;
}

const scannerIcons: Record<string, React.ReactNode> = {
  system: <Terminal className="w-3.5 h-3.5" />,
  taint_analysis: <Search className="w-3.5 h-3.5" />,
  secret_scanner: <Key className="w-3.5 h-3.5" />,
  rule_engine: <BookOpen className="w-3.5 h-3.5" />,
  dependency_scanner: <Package className="w-3.5 h-3.5" />,
  web_scanner: <Globe className="w-3.5 h-3.5" />,
};

const scannerLabels: Record<string, string> = {
  system: 'SYSTEM',
  taint_analysis: 'TAINT',
  secret_scanner: 'SECRETS',
  rule_engine: 'RULES',
  dependency_scanner: 'DEPS',
  web_scanner: 'WEB',
};

const scannerColors: Record<string, string> = {
  system: 'text-slate-400',
  taint_analysis: 'text-purple-400',
  secret_scanner: 'text-yellow-400',
  rule_engine: 'text-blue-400',
  dependency_scanner: 'text-cyan-400',
  web_scanner: 'text-green-400',
};

const scannerBgColors: Record<string, string> = {
  system: 'bg-slate-400/10',
  taint_analysis: 'bg-purple-400/10',
  secret_scanner: 'bg-yellow-400/10',
  rule_engine: 'bg-blue-400/10',
  dependency_scanner: 'bg-cyan-400/10',
  web_scanner: 'bg-green-400/10',
};

function LogEntry({ entry }: { entry: ActivityLogEntry }) {
  const color = scannerColors[entry.scanner] || 'text-slate-400';
  const bgColor = scannerBgColors[entry.scanner] || 'bg-slate-400/10';
  const icon = scannerIcons[entry.scanner] || <Terminal className="w-3.5 h-3.5" />;
  const label = scannerLabels[entry.scanner] || entry.scanner.toUpperCase();

  const typeStyles: Record<string, string> = {
    finding: 'text-red-400',
    warning: 'text-yellow-400',
    step: 'text-vulnscan-accent',
    info: 'text-vulnscan-text-muted',
  };

  const actionColor = typeStyles[entry.log_type] || 'text-vulnscan-text-muted';

  return (
    <motion.div
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.15 }}
      className="flex items-start gap-2 py-1 px-2 font-mono text-xs leading-relaxed hover:bg-white/[0.02] rounded"
    >
      <span className="text-vulnscan-text-muted/50 shrink-0 w-[72px] text-right tabular-nums">
        {entry.timestamp}
      </span>
      <span className={`shrink-0 flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${color} ${bgColor}`}>
        {icon}
        {label}
      </span>
      <span className="min-w-0">
        <span className={actionColor}>
          {entry.log_type === 'finding' && '>> '}
          {entry.action}
        </span>
        {entry.detail && (
          <span className="text-vulnscan-text-muted/60 ml-1.5">
            {entry.detail}
          </span>
        )}
      </span>
    </motion.div>
  );
}

export function ScanProgress({ progress }: ScanProgressProps) {
  const percentage = Math.round(progress.progress * 100);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [progress.activity_log?.length]);

  return (
    <div className="max-w-4xl mx-auto">
      <motion.div
        className="bg-vulnscan-surface border border-vulnscan-border rounded-2xl p-8"
        initial={{ opacity: 0, scale: 0.95 }}
        animate={{ opacity: 1, scale: 1 }}
      >
        {/* Top row: Shield + Status + Progress */}
        <div className="flex items-center gap-6 mb-6">
          <div className="relative shrink-0">
            <motion.div
              animate={{ rotate: 360 }}
              transition={{ duration: 8, repeat: Infinity, ease: 'linear' }}
              className="absolute inset-0 rounded-full border-2 border-dashed border-vulnscan-accent/30"
              style={{ width: '72px', height: '72px', marginLeft: '-6px', marginTop: '-6px' }}
            />
            <motion.div
              animate={{ scale: [1, 1.1, 1] }}
              transition={{ duration: 2, repeat: Infinity }}
              className="w-[60px] h-[60px] bg-vulnscan-accent/10 rounded-full flex items-center justify-center"
            >
              <Shield className="w-7 h-7 text-vulnscan-accent" />
            </motion.div>
          </div>

          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between mb-1">
              <h2 className="text-lg font-bold font-display">
                {progress.status === 'scanning' ? 'Scanning...' :
                 progress.status === 'initializing' ? 'Initializing...' :
                 progress.status === 'finalizing' ? 'Finalizing...' : 'Processing...'}
              </h2>
              <span className="text-vulnscan-accent font-mono font-bold text-lg">{percentage}%</span>
            </div>
            <div className="h-2.5 bg-vulnscan-bg rounded-full overflow-hidden mb-2">
              <motion.div
                className="h-full progress-bar rounded-full"
                initial={{ width: 0 }}
                animate={{ width: `${percentage}%` }}
                transition={{ duration: 0.5 }}
              />
            </div>
            <p className="text-vulnscan-text-muted text-sm truncate">
              {progress.message}
            </p>
          </div>
        </div>

        {/* Stats Row */}
        <div className="grid grid-cols-3 gap-3 mb-6">
          <motion.div
            className="bg-vulnscan-bg rounded-xl p-3 text-center"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
          >
            <FileCode className="w-5 h-5 mx-auto mb-1 text-vulnscan-accent" />
            <div className="text-xl font-bold font-mono">{progress.files_scanned}</div>
            <div className="text-xs text-vulnscan-text-muted">
              of {progress.total_files} files
            </div>
          </motion.div>

          <motion.div
            className="bg-vulnscan-bg rounded-xl p-3 text-center"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
          >
            <Bug className="w-5 h-5 mx-auto mb-1 text-vulnscan-high" />
            <div className="text-xl font-bold font-mono">{progress.issues_found}</div>
            <div className="text-xs text-vulnscan-text-muted">issues found</div>
          </motion.div>

          <motion.div
            className="bg-vulnscan-bg rounded-xl p-3 text-center"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.3 }}
          >
            <Loader2 className="w-5 h-5 mx-auto mb-1 text-vulnscan-info animate-spin" />
            <div className="text-sm font-medium truncate">
              {progress.current_file ? progress.current_file.split('/').pop() : 'Waiting...'}
            </div>
            <div className="text-xs text-vulnscan-text-muted">current file</div>
          </motion.div>
        </div>

        {/* Live Activity Feed */}
        <div className="bg-vulnscan-bg rounded-xl border border-vulnscan-border overflow-hidden">
          <div className="flex items-center gap-2 px-4 py-2.5 border-b border-vulnscan-border bg-vulnscan-bg/80">
            <Terminal className="w-4 h-4 text-vulnscan-accent" />
            <span className="text-sm font-semibold text-vulnscan-text-muted">Live Scanner Activity</span>
            <motion.span
              animate={{ opacity: [1, 0.3, 1] }}
              transition={{ duration: 1.5, repeat: Infinity }}
              className="ml-auto w-2 h-2 rounded-full bg-green-400"
            />
          </div>
          <div className="max-h-[320px] overflow-y-auto p-2 scrollbar-thin" id="activity-log">
            <AnimatePresence>
              {(progress.activity_log || []).map((entry, idx) => (
                <LogEntry key={idx} entry={entry} />
              ))}
            </AnimatePresence>
            <div ref={logEndRef} />
          </div>
        </div>
      </motion.div>
    </div>
  );
}
