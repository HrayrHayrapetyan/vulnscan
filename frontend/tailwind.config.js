/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'vulnscan': {
          'bg': '#0a0a0f',
          'surface': '#12121a',
          'surface-light': '#1a1a24',
          'border': '#2a2a3a',
          'text': '#e4e4ed',
          'text-muted': '#8888a0',
          'accent': '#6366f1',
          'accent-light': '#818cf8',
          'critical': '#ef4444',
          'high': '#f97316',
          'medium': '#eab308',
          'low': '#22c55e',
          'info': '#3b82f6',
        }
      },
      fontFamily: {
        'display': ['Space Grotesk', 'system-ui', 'sans-serif'],
        'mono': ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'scan': 'scan 2s ease-in-out infinite',
        'glow': 'glow 2s ease-in-out infinite alternate',
      },
      keyframes: {
        scan: {
          '0%, 100%': { transform: 'translateY(0)' },
          '50%': { transform: 'translateY(10px)' },
        },
        glow: {
          '0%': { boxShadow: '0 0 20px rgba(99, 102, 241, 0.3)' },
          '100%': { boxShadow: '0 0 40px rgba(99, 102, 241, 0.6)' },
        }
      }
    },
  },
  plugins: [],
}

