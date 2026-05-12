import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  ChevronDown, ChevronRight, FileCode, Eye, ShieldCheck, ShieldAlert,
  Lock, Globe, HardDrive, Terminal, FileSearch, AlertCircle
} from 'lucide-react';
import type { SecurityHotspot } from '../utils/types';

interface SecurityHotspotsProps {
  hotspots: SecurityHotspot[];
}

const categoryIcons: Record<string, React.ElementType> = {
  Cryptography: Lock,
  Authentication: ShieldCheck,
  'File I/O': HardDrive,
  Network: Globe,
  Serialization: FileSearch,
  'Process Execution': Terminal,
};

const statusConfig = {
  TO_REVIEW: { label: 'To Review', color: 'bg-vulnscan-medium text-black', icon: Eye },
  ACKNOWLEDGED: { label: 'Acknowledged', color: 'bg-vulnscan-info text-white', icon: ShieldAlert },
  SAFE: { label: 'Safe', color: 'bg-vulnscan-low text-black', icon: ShieldCheck },
};

function HotspotCard({ hotspot }: { hotspot: SecurityHotspot }) {
  const [isExpanded, setIsExpanded] = useState(false);
  const CategoryIcon = categoryIcons[hotspot.category] || Eye;
  const status = statusConfig[hotspot.status] || statusConfig.TO_REVIEW;

  return (
    <motion.div
      layout
      className="bg-vulnscan-surface border-l-4 border-vulnscan-medium rounded-lg overflow-hidden"
    >
      <button
        onClick={() => setIsExpanded(!isExpanded)}
        className="w-full p-4 text-left flex items-start gap-4"
      >
        <div className="flex-shrink-0 mt-1">
          {isExpanded ? (
            <ChevronDown className="w-5 h-5 text-vulnscan-text-muted" />
          ) : (
            <ChevronRight className="w-5 h-5 text-vulnscan-text-muted" />
          )}
        </div>

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-3 flex-wrap mb-2">
            <span className={`px-2 py-0.5 rounded-md text-xs font-semibold ${status.color}`}>
              {status.label}
            </span>
            <CategoryIcon className="w-4 h-4 text-vulnscan-text-muted" />
            <span className="font-semibold">{hotspot.title}</span>
            <span className="text-xs text-vulnscan-text-muted bg-vulnscan-bg px-2 py-0.5 rounded">
              {hotspot.category}
            </span>
          </div>

          <div className="flex items-center gap-2 text-sm text-vulnscan-text-muted">
            <FileCode className="w-4 h-4" />
            <span className="font-mono truncate">{hotspot.file}:{hotspot.line}</span>
          </div>
        </div>
      </button>

      <AnimatePresence>
        {isExpanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="px-4 pb-4 ml-9"
          >
            <p className="text-sm text-vulnscan-text-muted mb-4">
              {hotspot.description}
            </p>

            {hotspot.code_snippet && (
              <div className="mb-4">
                <div className="text-xs text-vulnscan-text-muted mb-1">Code:</div>
                <pre className="bg-vulnscan-bg rounded-lg p-3 text-sm font-mono overflow-x-auto">
                  <code className="text-vulnscan-medium">{hotspot.code_snippet}</code>
                </pre>
              </div>
            )}

            <div className="bg-vulnscan-medium/10 border border-vulnscan-medium/30 rounded-lg p-3">
              <div className="flex items-start gap-2">
                <Eye className="w-5 h-5 text-vulnscan-medium flex-shrink-0" />
                <div>
                  <div className="text-sm font-medium text-vulnscan-medium mb-1">Review Guidance:</div>
                  <p className="text-sm text-vulnscan-text-muted">{hotspot.review_guidance}</p>
                </div>
              </div>
            </div>

            {hotspot.cwe && (
              <div className="mt-3 text-xs text-vulnscan-text-muted">
                {hotspot.cwe}
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

export function SecurityHotspots({ hotspots }: SecurityHotspotsProps) {
  const [filter, setFilter] = useState<string>('all');

  const categories = ['all', ...new Set(hotspots.map(h => h.category))];
  const filtered = filter === 'all' ? hotspots : hotspots.filter(h => h.category === filter);

  if (hotspots.length === 0) {
    return (
      <div className="text-center py-16">
        <AlertCircle className="w-16 h-16 mx-auto mb-4 text-vulnscan-text-muted" />
        <h3 className="text-xl font-semibold mb-2">No hotspots found</h3>
        <p className="text-vulnscan-text-muted">No security-sensitive code patterns detected.</p>
      </div>
    );
  }

  return (
    <div>
      {/* Category Filter */}
      <div className="flex gap-2 mb-4 overflow-x-auto pb-2">
        {categories.map(cat => (
          <button
            key={cat}
            onClick={() => setFilter(cat)}
            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-all whitespace-nowrap ${
              filter === cat
                ? 'bg-vulnscan-medium text-black'
                : 'bg-vulnscan-surface text-vulnscan-text-muted hover:bg-vulnscan-surface-light'
            }`}
          >
            {cat === 'all' ? 'All' : cat}
            {cat === 'all' ? ` (${hotspots.length})` : ` (${hotspots.filter(h => h.category === cat).length})`}
          </button>
        ))}
      </div>

      <div className="space-y-4">
        {filtered.map(hotspot => (
          <HotspotCard key={hotspot.id} hotspot={hotspot} />
        ))}
      </div>
    </div>
  );
}
