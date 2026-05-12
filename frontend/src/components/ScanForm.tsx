import { useState, useRef, useEffect } from 'react';
import { motion } from 'framer-motion';
import { Folder, Upload, Search, AlertCircle, Shield, Code, Package, Key, Globe, Github, Zap } from 'lucide-react';
import { getDemoPath } from '../utils/api';

interface ScanFormProps {
  onScanPath: (path: string) => void;
  onScanFile: (file: File) => void;
  onScanUrl: (url: string) => void;
  onScanGitHub: (url: string) => void;
  error?: string | null;
}

export function ScanForm({ onScanPath, onScanFile, onScanUrl, onScanGitHub, error }: ScanFormProps) {
  const [path, setPath] = useState('');
  const [url, setUrl] = useState('');
  const [githubUrl, setGithubUrl] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [dropError, setDropError] = useState<string | null>(null);
  const [demoPath, setDemoPath] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    getDemoPath().then(p => setDemoPath(p)).catch(() => {});
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (path.trim()) {
      onScanPath(path.trim());
    }
  };

  const handleUrlSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (url.trim()) {
      onScanUrl(url.trim());
    }
  };

  const handleGitHubSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (githubUrl.trim()) {
      onScanGitHub(githubUrl.trim());
    }
  };

  const handleDemoScan = () => {
    if (demoPath) {
      onScanPath(demoPath);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragActive(false);
    setDropError(null);

    const file = e.dataTransfer.files[0];
    if (file && file.name.endsWith('.zip')) {
      onScanFile(file);
    } else if (file) {
      setDropError('Only .zip files are supported. Please upload a zip archive.');
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onScanFile(file);
    }
  };

  const features = [
    { icon: Code, label: 'Taint Analysis', desc: 'Track data flow' },
    { icon: Key, label: 'Secret Detection', desc: 'Find leaked credentials' },
    { icon: Package, label: 'Dependency Scan', desc: 'Check for CVEs' },
    { icon: Globe, label: 'Web Security', desc: 'XSS, SQLi detection' },
  ];

  return (
    <div className="max-w-4xl mx-auto">
      {/* Hero Section */}
      <motion.div
        className="text-center mb-12"
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
      >
        <div className="relative inline-block mb-6">
          <Shield className="w-20 h-20 text-vulnscan-accent" />
          <motion.div
            className="absolute inset-0 bg-vulnscan-accent/20 rounded-full blur-2xl"
            animate={{ scale: [1, 1.2, 1], opacity: [0.5, 0.8, 0.5] }}
            transition={{ duration: 3, repeat: Infinity }}
          />
        </div>
        <h2 className="text-4xl font-bold mb-4 font-display bg-gradient-to-r from-vulnscan-text via-vulnscan-accent-light to-vulnscan-text bg-clip-text text-transparent">
          Scan Your Code for Vulnerabilities
        </h2>
        <p className="text-vulnscan-text-muted text-lg max-w-2xl mx-auto">
          Advanced security scanning with taint analysis, secret detection, and dependency checks.
          Protect your applications before deployment.
        </p>

        {/* Demo Scan Button */}
        {demoPath && (
          <motion.button
            onClick={handleDemoScan}
            className="mt-6 inline-flex items-center gap-2 px-6 py-3 bg-gradient-to-r from-vulnscan-accent to-purple-600 hover:from-vulnscan-accent-light hover:to-purple-500 rounded-xl font-semibold transition-all text-white shadow-lg shadow-vulnscan-accent/25"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.4 }}
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
          >
            <Zap className="w-5 h-5" />
            Try Demo Scan
            <span className="text-xs bg-white/20 px-2 py-0.5 rounded-full">Vulnerable App</span>
          </motion.button>
        )}
      </motion.div>

      {/* Features Grid */}
      <motion.div
        className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-10"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.2 }}
      >
        {features.map((feature, idx) => (
          <motion.div
            key={feature.label}
            className="bg-vulnscan-surface/50 border border-vulnscan-border/50 rounded-xl p-4 text-center"
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 * idx }}
            whileHover={{ scale: 1.02, borderColor: 'rgba(99, 102, 241, 0.5)' }}
          >
            <feature.icon className="w-8 h-8 mx-auto mb-2 text-vulnscan-accent" />
            <h3 className="font-semibold text-sm">{feature.label}</h3>
            <p className="text-xs text-vulnscan-text-muted mt-1">{feature.desc}</p>
          </motion.div>
        ))}
      </motion.div>

      {/* Scan Form */}
      <motion.div
        className="bg-vulnscan-surface border border-vulnscan-border rounded-2xl p-8"
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ delay: 0.3 }}
      >
        {/* Path Input */}
        <form onSubmit={handleSubmit} className="mb-8">
          <label className="block text-sm font-medium mb-2 text-vulnscan-text-muted">
            Project Path
          </label>
          <div className="flex gap-3">
            <div className="relative flex-1">
              <Folder className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-vulnscan-text-muted" />
              <input
                type="text"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                placeholder="/path/to/your/project"
                className="w-full bg-vulnscan-bg border border-vulnscan-border rounded-xl py-3 pl-12 pr-4 text-vulnscan-text placeholder-vulnscan-text-muted/50 focus:outline-none focus:border-vulnscan-accent focus:ring-1 focus:ring-vulnscan-accent transition-all font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={!path.trim()}
              className="px-6 py-3 bg-vulnscan-accent hover:bg-vulnscan-accent-light disabled:opacity-50 disabled:cursor-not-allowed rounded-xl font-semibold transition-all flex items-center gap-2 glow-accent"
            >
              <Search className="w-5 h-5" />
              Scan
            </button>
          </div>
        </form>

        {/* Divider */}
        <div className="flex items-center gap-4 mb-8">
          <div className="flex-1 h-px bg-vulnscan-border" />
          <span className="text-vulnscan-text-muted text-sm">or</span>
          <div className="flex-1 h-px bg-vulnscan-border" />
        </div>

        {/* GitHub URL Input */}
        <form onSubmit={handleGitHubSubmit} className="mb-8">
          <label className="block text-sm font-medium mb-2 text-vulnscan-text-muted">
            GitHub Repository <span className="text-vulnscan-accent">(Clone & Scan)</span>
          </label>
          <div className="flex gap-3">
            <div className="relative flex-1">
              <Github className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-vulnscan-text-muted" />
              <input
                type="text"
                value={githubUrl}
                onChange={(e) => setGithubUrl(e.target.value)}
                placeholder="https://github.com/owner/repo or owner/repo"
                className="w-full bg-vulnscan-bg border border-vulnscan-border rounded-xl py-3 pl-12 pr-4 text-vulnscan-text placeholder-vulnscan-text-muted/50 focus:outline-none focus:border-vulnscan-accent focus:ring-1 focus:ring-vulnscan-accent transition-all font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={!githubUrl.trim()}
              className="px-6 py-3 bg-vulnscan-accent hover:bg-vulnscan-accent-light disabled:opacity-50 disabled:cursor-not-allowed rounded-xl font-semibold transition-all flex items-center gap-2 glow-accent"
            >
              <Github className="w-5 h-5" />
              Scan
            </button>
          </div>
        </form>

        {/* Divider */}
        <div className="flex items-center gap-4 mb-8">
          <div className="flex-1 h-px bg-vulnscan-border" />
          <span className="text-vulnscan-text-muted text-sm">or</span>
          <div className="flex-1 h-px bg-vulnscan-border" />
        </div>

        {/* URL Input */}
        <form onSubmit={handleUrlSubmit} className="mb-8">
          <label className="block text-sm font-medium mb-2 text-vulnscan-text-muted">
            Website URL <span className="text-vulnscan-accent">(Web Scanner)</span>
          </label>
          <div className="flex gap-3">
            <div className="relative flex-1">
              <Globe className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-vulnscan-text-muted" />
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="w-full bg-vulnscan-bg border border-vulnscan-border rounded-xl py-3 pl-12 pr-4 text-vulnscan-text placeholder-vulnscan-text-muted/50 focus:outline-none focus:border-vulnscan-accent focus:ring-1 focus:ring-vulnscan-accent transition-all font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={!url.trim()}
              className="px-6 py-3 bg-vulnscan-accent hover:bg-vulnscan-accent-light disabled:opacity-50 disabled:cursor-not-allowed rounded-xl font-semibold transition-all flex items-center gap-2 glow-accent"
            >
              <Globe className="w-5 h-5" />
              Scan
            </button>
          </div>
        </form>

        {/* Divider */}
        <div className="flex items-center gap-4 mb-8">
          <div className="flex-1 h-px bg-vulnscan-border" />
          <span className="text-vulnscan-text-muted text-sm">or</span>
          <div className="flex-1 h-px bg-vulnscan-border" />
        </div>

        {/* File Upload */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`border-2 border-dashed rounded-xl p-10 text-center cursor-pointer transition-all ${
            dragActive
              ? 'border-vulnscan-accent bg-vulnscan-accent/10'
              : 'border-vulnscan-border hover:border-vulnscan-accent/50 hover:bg-vulnscan-surface-light/50'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".zip"
            onChange={handleFileSelect}
            className="hidden"
          />
          <Upload className={`w-12 h-12 mx-auto mb-4 ${dragActive ? 'text-vulnscan-accent' : 'text-vulnscan-text-muted'}`} />
          <p className="text-vulnscan-text font-medium mb-1">
            Drop a ZIP file here or click to browse
          </p>
          <p className="text-vulnscan-text-muted text-sm">
            Upload your project as a .zip archive for scanning
          </p>
        </div>

        {/* Drop Error Display */}
        {dropError && (
          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="mt-4 p-3 bg-vulnscan-high/10 border border-vulnscan-high/30 rounded-xl flex items-start gap-3"
          >
            <AlertCircle className="w-5 h-5 text-vulnscan-high flex-shrink-0 mt-0.5" />
            <p className="text-vulnscan-high text-sm">{dropError}</p>
          </motion.div>
        )}

        {/* Error Display */}
        {error && (
          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="mt-6 p-4 bg-vulnscan-critical/10 border border-vulnscan-critical/30 rounded-xl flex items-start gap-3"
          >
            <AlertCircle className="w-5 h-5 text-vulnscan-critical flex-shrink-0 mt-0.5" />
            <p className="text-vulnscan-critical text-sm">{error}</p>
          </motion.div>
        )}
      </motion.div>
    </div>
  );
}
