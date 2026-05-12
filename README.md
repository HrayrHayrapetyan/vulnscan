# 🛡️ VulnScan - Security Vulnerability Scanner

A comprehensive security scanning tool that performs static analysis, taint tracking, secret detection, and dependency vulnerability scanning on your codebase.

![VulnScan](https://img.shields.io/badge/Security-Scanner-6366f1)
![Python](https://img.shields.io/badge/Python-3.10+-3776ab)
![React](https://img.shields.io/badge/React-18-61dafb)

## Features

- **🔍 Taint Analysis** - Tracks data flow from untrusted sources to dangerous sinks
- **🔑 Secret Detection** - Finds hardcoded API keys, passwords, and credentials
- **📦 Dependency Scanning** - Checks for vulnerable dependencies using OSV database
- **🌐 Web Security** - Detects XSS, SQL injection, and other web vulnerabilities
- **📊 Security Scoring** - Provides a security grade (A-F) based on findings
- **📈 Real-time Progress** - WebSocket-based live scanning updates

## Supported Languages

- Python
- JavaScript / TypeScript
- PHP
- Java (partial)
- Go (partial)

## Quick Start

### Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run the API server
python main.py
```

The API will be available at `http://localhost:8000`

### Frontend Setup

```bash
cd frontend

# Install dependencies
npm install

# Run the development server
npm run dev
```

The UI will be available at `http://localhost:3000`

## API Endpoints

### Start a Scan

```bash
POST /api/scan/start
Content-Type: application/json

{
  "project_path": "/path/to/your/project",
  "scan_options": {
    "taint_analysis": true,
    "secret_detection": true,
    "dependency_scan": true
  }
}
```

### Upload and Scan

```bash
POST /api/scan/upload
Content-Type: multipart/form-data

file: <your-project.zip>
```

### Get Scan Status

```bash
GET /api/scan/{scan_id}/status
```

### Get Scan Results

```bash
GET /api/scan/{scan_id}/results
```

### WebSocket Progress

```
WS /ws/{scan_id}
```

## Vulnerability Types Detected

### Code Vulnerabilities
- SQL Injection (CWE-89)
- Cross-Site Scripting / XSS (CWE-79)
- Command Injection (CWE-78)
- Path Traversal (CWE-22)
- Server-Side Request Forgery / SSRF (CWE-918)
- Insecure Deserialization (CWE-502)
- Code Injection (CWE-95)
- Insecure Cryptography (CWE-327, CWE-328)

### Hardcoded Secrets
- AWS Access Keys and Secrets
- GitHub Tokens
- Slack Tokens
- Stripe API Keys
- Database Credentials
- JWT Secrets
- Private Keys (RSA, SSH, PGP)
- Generic API Keys and Passwords

### Dependency Vulnerabilities
- Scans `requirements.txt`, `package.json`, `Gemfile.lock`, `composer.json`, `go.mod`
- Uses OSV (Open Source Vulnerabilities) database
- Reports CVE IDs and fixed versions

## Project Structure

```
vulnscan/
├── backend/
│   ├── main.py              # FastAPI application
│   ├── config.py            # Configuration settings
│   ├── models.py            # Pydantic data models
│   ├── requirements.txt     # Python dependencies
│   ├── scanners/
│   │   ├── taint_analyzer.py    # Taint analysis engine
│   │   ├── secret_scanner.py    # Secret detection
│   │   ├── dependency_scanner.py # Dependency scanning
│   │   ├── web_scanner.py       # Web vulnerability scanner
│   │   └── rule_engine.py       # Pattern-based rules
│   └── utils/
│       ├── file_utils.py        # File operations
│       └── report_generator.py  # Report generation
│
└── frontend/
    ├── src/
    │   ├── App.tsx          # Main React component
    │   ├── components/      # UI components
    │   ├── hooks/           # Custom React hooks
    │   ├── utils/           # API and types
    │   └── styles/          # CSS styles
    ├── package.json
    └── vite.config.ts
```

## Configuration

Environment variables (`.env`):

```env
API_HOST=0.0.0.0
API_PORT=8000
DEBUG=true
MAX_FILE_SIZE_MB=10
SCAN_TIMEOUT_SECONDS=300
```

## Security

This tool is designed to find vulnerabilities in code. Please use responsibly:

- Only scan code you own or have permission to analyze
- Do not use the web scanner on systems without authorization
- Keep your scan results confidential

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

## License

MIT License - see LICENSE file for details.

