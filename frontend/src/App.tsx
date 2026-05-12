import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useScan } from './hooks/useScan';
import { Header } from './components/Header';
import { ScanForm } from './components/ScanForm';
import { ScanProgress } from './components/ScanProgress';
import { Dashboard } from './components/Dashboard';
import { VulnerabilityList } from './components/VulnerabilityList';
import { CodeQuality } from './components/CodeQuality';
import { SecurityHotspots } from './components/SecurityHotspots';

type TabKey = 'code' | 'deps' | 'web' | 'headers' | 'quality' | 'hotspots';

function App() {
  const { isScanning, progress, result, error, startPathScan, startFileScan, startUrlScan, startGitHubScan, reset } = useScan();
  const [activeTab, setActiveTab] = useState<TabKey>('code');

  const tabs = result ? [
    { key: 'code' as TabKey, label: 'Code Vulnerabilities', count: result.vulnerabilities.length },
    { key: 'deps' as TabKey, label: 'Dependencies', count: result.dependency_vulnerabilities.length },
    { key: 'web' as TabKey, label: 'Web Issues', count: result.web_vulnerabilities.length },
    { key: 'headers' as TabKey, label: 'Security Headers', count: result.security_headers.filter(h => !h.present).length },
    ...(result.code_quality ? [{ key: 'quality' as TabKey, label: 'Code Quality', count: 0 }] : []),
    ...(result.security_hotspots?.length ? [{ key: 'hotspots' as TabKey, label: 'Hotspots', count: result.security_hotspots.length }] : []),
  ] : [];

  return (
    <div className="min-h-screen bg-vulnscan-bg bg-grid">
      {/* Ambient background effects */}
      <div className="fixed inset-0 pointer-events-none">
        <div className="absolute top-0 left-1/4 w-96 h-96 bg-vulnscan-accent/10 rounded-full blur-3xl" />
        <div className="absolute bottom-0 right-1/4 w-96 h-96 bg-purple-500/10 rounded-full blur-3xl" />
      </div>

      <div className="relative z-10">
        <Header />

        <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <AnimatePresence mode="wait">
            {!isScanning && !result && (
              <motion.div
                key="form"
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -20 }}
                transition={{ duration: 0.3 }}
              >
                <ScanForm
                  onScanPath={startPathScan}
                  onScanFile={startFileScan}
                  onScanUrl={startUrlScan}
                  onScanGitHub={startGitHubScan}
                  error={error}
                />
              </motion.div>
            )}

            {isScanning && progress && (
              <motion.div
                key="progress"
                initial={{ opacity: 0, scale: 0.95 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.95 }}
                transition={{ duration: 0.3 }}
              >
                <ScanProgress progress={progress} />
              </motion.div>
            )}

            {result && (
              <motion.div
                key="results"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                transition={{ duration: 0.5 }}
              >
                <Dashboard result={result} onNewScan={reset} />

                {/* Tab Navigation */}
                <div className="flex gap-2 mb-6 mt-8 overflow-x-auto pb-2">
                  {tabs.map((tab) => (
                    <button
                      key={tab.key}
                      onClick={() => setActiveTab(tab.key)}
                      className={`px-4 py-2 rounded-lg font-medium transition-all whitespace-nowrap flex items-center gap-2 ${
                        activeTab === tab.key
                          ? 'bg-vulnscan-accent text-white'
                          : 'bg-vulnscan-surface text-vulnscan-text-muted hover:bg-vulnscan-surface-light'
                      }`}
                    >
                      {tab.label}
                      {tab.count > 0 && (
                        <span className={`text-xs px-2 py-0.5 rounded-full ${
                          activeTab === tab.key ? 'bg-white/20' : 'bg-vulnscan-border'
                        }`}>
                          {tab.count}
                        </span>
                      )}
                    </button>
                  ))}
                </div>

                {/* Tab Content */}
                <AnimatePresence mode="wait">
                  <motion.div
                    key={activeTab}
                    initial={{ opacity: 0, x: 10 }}
                    animate={{ opacity: 1, x: 0 }}
                    exit={{ opacity: 0, x: -10 }}
                    transition={{ duration: 0.2 }}
                  >
                    {activeTab === 'code' && (
                      <VulnerabilityList
                        vulnerabilities={result.vulnerabilities}
                        type="code"
                      />
                    )}
                    {activeTab === 'deps' && (
                      <VulnerabilityList
                        dependencyVulnerabilities={result.dependency_vulnerabilities}
                        type="dependency"
                      />
                    )}
                    {activeTab === 'web' && (
                      <VulnerabilityList
                        webVulnerabilities={result.web_vulnerabilities}
                        type="web"
                      />
                    )}
                    {activeTab === 'headers' && (
                      <VulnerabilityList
                        securityHeaders={result.security_headers}
                        type="headers"
                      />
                    )}
                    {activeTab === 'quality' && result.code_quality && (
                      <CodeQuality metrics={result.code_quality} />
                    )}
                    {activeTab === 'hotspots' && (
                      <SecurityHotspots hotspots={result.security_hotspots || []} />
                    )}
                  </motion.div>
                </AnimatePresence>
              </motion.div>
            )}
          </AnimatePresence>
        </main>

        {/* Footer */}
        <footer className="text-center py-8 text-vulnscan-text-muted text-sm">
          <p>VulnScan Security Scanner</p>
        </footer>
      </div>
    </div>
  );
}

export default App;
