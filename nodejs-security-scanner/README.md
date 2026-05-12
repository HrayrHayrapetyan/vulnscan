# 🛡️ NodeSecScan

## Security Vulnerability Scanner for Node.js Backend Systems

A comprehensive security scanner that automatically detects vulnerabilities in Node.js applications, including Express, Koa, and Fastify backends.

---

## 📋 Overview

NodeSecScan uses **four scanning algorithms** to find security vulnerabilities:

| Scanner | What It Finds | How It Works |
|---------|---------------|--------------|
| **Taint Analysis** | SQL Injection, XSS, Command Injection, Path Traversal, SSRF | Tracks data flow from untrusted inputs to dangerous functions |
| **Dependency Scanner** | Known CVEs in npm packages | Queries the OSV vulnerability database |
| **Rule Engine** | Misconfigurations, insecure patterns | Pattern matching for known bad practices |
| **Secret Scanner** | Hardcoded API keys, passwords, tokens | Pattern matching + Shannon entropy analysis |

---

## 🚀 Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Scan a Node.js project
python scanner/main.py /path/to/nodejs/project

# Scan with JSON report output
python scanner/main.py /path/to/nodejs/project --output report.json

# Skip dependency scanning (faster, offline)
python scanner/main.py /path/to/nodejs/project --skip-deps
```

---

## 📁 Project Structure

```
nodejs-security-scanner/
├── scanner/
│   ├── main.py              # Main entry point & CLI
│   ├── models.py            # Data models (Vulnerability, etc.)
│   ├── taint_analyzer.py    # Data flow taint analysis
│   ├── dependency_scanner.py # npm CVE scanning via OSV
│   ├── rule_engine.py       # Pattern-based rules
│   └── secret_scanner.py    # Hardcoded secret detection
├── examples/
│   └── vulnerable-app/      # Demo app with vulnerabilities
├── presentation/
│   └── slides.md            # Presentation outline
├── requirements.txt
└── README.md
```

---

## 🔍 Vulnerability Types Detected

### Code Vulnerabilities (via Taint Analysis)

| Type | CWE | Risk |
|------|-----|------|
| SQL Injection | CWE-89 | CRITICAL |
| NoSQL Injection | CWE-943 | CRITICAL |
| Command Injection | CWE-78 | CRITICAL |
| Code Injection (eval) | CWE-95 | CRITICAL |
| XSS (Cross-Site Scripting) | CWE-79 | HIGH |
| Path Traversal | CWE-22 | HIGH |
| SSRF | CWE-918 | HIGH |
| Open Redirect | CWE-601 | MEDIUM |

### Configuration Issues (via Rule Engine)

| Type | CWE | Risk |
|------|-----|------|
| Prototype Pollution | CWE-1321 | HIGH |
| JWT Without Verification | CWE-347 | CRITICAL |
| Weak Cryptography (MD5/SHA1) | CWE-328 | MEDIUM |
| SSL Verification Disabled | CWE-295 | HIGH |
| Insecure Cookie Flags | CWE-614 | MEDIUM |
| CORS Misconfiguration | CWE-942 | MEDIUM |
| Missing Security Headers | CWE-693 | MEDIUM |

### Hardcoded Secrets (via Secret Scanner)

- npm tokens
- AWS Access Keys & Secrets
- GitHub Personal Access Tokens
- Stripe API Keys (live & test)
- MongoDB/PostgreSQL/MySQL connection strings
- JWT secrets
- Private keys (RSA, SSH, PGP)
- Generic API keys & passwords

### Dependency Vulnerabilities (via OSV)

- Known CVEs in npm packages
- GHSA (GitHub Security Advisories)
- Snyk vulnerability data

---

## 🎓 How the Algorithms Work

### 1. Taint Analysis Algorithm

**Purpose:** Find injection vulnerabilities by tracking untrusted data flow.

```
STEP 1: IDENTIFY SOURCES (where user input enters)
        - req.body, req.query, req.params (Express)
        - ctx.request.body (Koa)
        - process.env, process.argv

STEP 2: PROPAGATE TAINT (track data through variables)
        - If A is tainted and B = A + something, then B is tainted
        - Continue until no new variables become tainted

STEP 3: DETECT SINKS (dangerous functions)
        - SQL: db.query(), sequelize.query()
        - Commands: exec(), execSync()
        - Files: fs.readFile(), sendFile()
        - Code: eval(), new Function()

STEP 4: CHECK SANITIZATION
        - If tainted data reaches a sink WITHOUT sanitization → VULNERABILITY
        - Sanitizers: parseInt(), encodeURIComponent(), DOMPurify, etc.
```

### 2. Secret Detection Algorithm

**Purpose:** Find hardcoded credentials using pattern matching + entropy.

```
PATTERN MATCHING:
  - Match against 30+ known secret formats
  - AWS keys: AKIA[0-9A-Z]{16}
  - GitHub tokens: ghp_[A-Za-z0-9_]{36,}
  - etc.

ENTROPY ANALYSIS:
  - Calculate Shannon entropy of long strings
  - High entropy (>5.0) + length ≥32 = possibly a secret
  - Real secrets are random → high entropy
  - Normal text is predictable → low entropy

FALSE POSITIVE FILTERING:
  - Skip comments
  - Skip example values ("your_api_key_here")
  - Skip test files
```

### 3. Dependency Scanning Algorithm

**Purpose:** Find npm packages with known CVEs.

```
1. Parse package.json to extract dependencies
2. For each package@version:
   - Query OSV API: "Is this version vulnerable?"
   - OSV returns: CVE ID, severity, description, fixed version
3. Generate report with upgrade recommendations
```

### 4. Rule Engine Algorithm

**Purpose:** Detect insecure configurations and patterns.

```
1. Define rules as (pattern, severity, description, fix)
2. For each file:
   - Match each rule's pattern against code
   - If match found and no "negative pattern" (false positive):
     → Report vulnerability
```

---

## 📊 Security Scoring

VulnScan calculates a security score from 0-100:

```
Score = 100 - (CRITICAL × 25) - (HIGH × 15) - (MEDIUM × 5) - (LOW × 2)

Grade:
  A: 90-100 (Excellent)
  B: 80-89  (Good)
  C: 70-79  (Fair)
  D: 60-69  (Poor)
  F: 0-59   (Failing)
```

---

## 🧪 Demo: Scanning the Vulnerable App

```bash
# Scan the included vulnerable Express app
python scanner/main.py examples/vulnerable-app/

# Expected output:
# - SQL Injection vulnerabilities
# - Command Injection vulnerabilities  
# - Hardcoded secrets (JWT secret, API keys, DB passwords)
# - XSS vulnerabilities
# - Path Traversal vulnerabilities
# - Vulnerable npm dependencies (lodash, axios, etc.)
# - Insecure configurations (CORS, cookies, etc.)
```

---

## 📚 References

- [OWASP Top 10](https://owasp.org/Top10/)
- [CWE (Common Weakness Enumeration)](https://cwe.mitre.org/)
- [OSV - Open Source Vulnerabilities](https://osv.dev/)
- [Node.js Security Best Practices](https://nodejs.org/en/docs/guides/security/)

---

## 📝 License

MIT License - Educational Use

---

*Built for Course Project: Finding Vulnerabilities in Node.js Backend Systems*

