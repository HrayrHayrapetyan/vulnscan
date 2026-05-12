import { Shield, Github } from 'lucide-react';

export function Header() {
  return (
    <header className="border-b border-vulnscan-border/50 backdrop-blur-sm bg-vulnscan-bg/80 sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          <div className="flex items-center gap-3">
            <div className="relative">
              <Shield className="w-8 h-8 text-vulnscan-accent" />
              <div className="absolute inset-0 bg-vulnscan-accent/30 blur-lg rounded-full" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-vulnscan-text font-display">
                VulnScan
              </h1>
              <p className="text-xs text-vulnscan-text-muted -mt-0.5">
                Security Scanner
              </p>
            </div>
          </div>

          <nav className="flex items-center gap-4">
            <a
              href="https://github.com"
              target="_blank"
              rel="noopener noreferrer"
              className="p-2 rounded-lg hover:bg-vulnscan-surface transition-colors text-vulnscan-text-muted hover:text-vulnscan-text"
            >
              <Github className="w-5 h-5" />
            </a>
          </nav>
        </div>
      </div>
    </header>
  );
}

