# Finding Vulnerabilities in Node.js Backend Systems
## Course Project Presentation

---

# Slide 1: Title

## Finding Vulnerabilities in Node.js Backend Systems

**A Security Scanner for Express, Koa, and Fastify Applications**

- Automated vulnerability detection
- Taint analysis for injection vulnerabilities
- npm dependency CVE scanning
- Hardcoded secret detection

---

# Slide 2: The Problem

## Why Node.js Security Matters

- Node.js powers **millions of web applications** (Netflix, PayPal, LinkedIn, Uber)
- Backend systems handle **sensitive data** (user credentials, payments, PII)
- Common vulnerabilities are easy to introduce:
  - SQL/NoSQL Injection
  - Command Injection
  - Cross-Site Scripting (XSS)
  - Insecure Dependencies

**Challenge:** Developers often lack security expertise and time for manual code review.

---

# Slide 3: Solution Overview

## NodeSecScan: Automated Security Analysis

Four scanning algorithms working together:

| Scanner | Purpose |
|---------|---------|
| **Taint Analysis** | Track untrusted data flow to find injections |
| **Dependency Scanner** | Find CVEs in npm packages |
| **Rule Engine** | Detect misconfigurations and bad patterns |
| **Secret Scanner** | Find hardcoded credentials |

**Output:** Security grade (A-F) + detailed vulnerability reports with fix recommendations

---

# Slide 4: Algorithm 1 - Taint Analysis

## How Taint Analysis Works

**Goal:** Find injection vulnerabilities by tracking untrusted data.

### Key Concepts:

1. **Sources** - Where user input enters (req.body, req.query, etc.)
2. **Sinks** - Dangerous operations (SQL queries, exec(), eval())
3. **Sanitizers** - Functions that clean data (parseInt, escape)

### Algorithm:
```
1. Mark variables from sources as "tainted"
2. Propagate taint through assignments (if A is tainted and B = A, then B is tainted)
3. Check if tainted data reaches sinks
4. If unsanitized → Report vulnerability
```

---

# Slide 5: Taint Analysis Example

## Finding SQL Injection

```javascript
// SOURCE: User input
const userId = req.query.id;  // ← TAINTED

// PROPAGATION
const query = "SELECT * FROM users WHERE id = " + userId;  // ← TAINTED

// SINK: SQL execution
db.query(query);  // ← VULNERABILITY! Tainted data in SQL
```

**Data Flow Trace:**
```
req.query.id (source, line 2)
  → query (propagation, line 5)
    → db.query() (sink, line 8) → SQL INJECTION!
```

---

# Slide 6: Algorithm 2 - Secret Detection

## Finding Hardcoded Credentials

### Two Techniques:

**1. Pattern Matching** (30+ patterns)
- AWS keys: `AKIA[0-9A-Z]{16}`
- GitHub tokens: `ghp_[A-Za-z0-9_]{36,}`
- MongoDB URIs: `mongodb://user:pass@host`

**2. Entropy Analysis**
- Real secrets are random → high Shannon entropy
- Calculate entropy of long strings
- If entropy > 5.0 and length ≥ 32 → suspicious

```javascript
const JWT_SECRET = 'super_secret_key_12345';  // Pattern match!
const API_KEY = 'xK9mP2vL8nQ5jR2wE6...';      // High entropy!
```

---

# Slide 7: Algorithm 3 - Dependency Scanning

## Finding Vulnerable npm Packages

### How It Works:

1. **Parse** `package.json` → extract dependencies with versions
2. **Query** OSV (Open Source Vulnerabilities) API
3. **Report** CVEs with severity and fix versions

### Example:
```json
{
  "dependencies": {
    "lodash": "4.17.20",    // Has CVE-2021-23337 (Prototype Pollution)
    "axios": "0.21.1"       // Has CVE-2021-3749 (ReDoS)
  }
}
```

**Output:** "Upgrade lodash to 4.17.21, axios to 0.21.2"

---

# Slide 8: Algorithm 4 - Rule Engine

## Pattern-Based Detection

### Finding Insecure Configurations:

| Rule | Pattern | Issue |
|------|---------|-------|
| NODE020 | `createHash('md5')` | Weak hash algorithm |
| NODE030 | `jwt.decode(token)` | JWT without verification |
| NODE011 | `secure: false` | Insecure cookies |
| NODE040 | `rejectUnauthorized: false` | SSL disabled |

```javascript
// VULNERABLE: JWT decoded without signature verification
const user = jwt.decode(token);  // ← Rule NODE030 fires!

// SECURE: JWT verified with secret
const user = jwt.verify(token, secret);  // ✓ OK
```

---

# Slide 9: Security Scoring

## How We Calculate the Grade

### Penalty-Based Scoring:

```
Score = 100 - (CRITICAL × 25) - (HIGH × 15) - (MEDIUM × 5) - (LOW × 2)
```

### Grade Assignment:
| Score | Grade |
|-------|-------|
| 90-100 | A (Excellent) |
| 80-89 | B (Good) |
| 70-79 | C (Fair) |
| 60-69 | D (Poor) |
| 0-59 | F (Failing) |

**Example:** 1 Critical + 2 High + 3 Medium = 25 + 30 + 15 = 70 penalty → Score 30 → Grade F

---

# Slide 10: Live Demo

## Scanning a Vulnerable Express App

```bash
python scanner/main.py examples/vulnerable-app/
```

### What the scanner finds:
- ✓ SQL Injection (direct query concatenation)
- ✓ Command Injection (exec with user input)
- ✓ Hardcoded JWT secret
- ✓ Hardcoded database password
- ✓ XSS (reflected user input)
- ✓ Path Traversal (unvalidated file paths)
- ✓ Vulnerable lodash, axios versions
- ✓ Missing security headers (no Helmet)

---

# Slide 11: Sample Output

```
╔═══════════════════════════════════════════════════════════════╗
║                    SCAN RESULTS                                ║
╚═══════════════════════════════════════════════════════════════╝

Project: vulnerable-app
Files Scanned: 1
Lines of Code: 280

Security Grade: F (15/100)

Issues Found: 24
  ● CRITICAL: 8
  ● HIGH: 10
  ● MEDIUM: 4
  ● LOW: 2

[CRITICAL] SQL Injection via user_input
  File: server.js:42
  Data Flow: req.query.id → query → db.query()
  Fix: Use parameterized queries
```

---

# Slide 12: Vulnerabilities Covered

## Complete Coverage

| Category | Vulnerabilities |
|----------|-----------------|
| **Injection** | SQL, NoSQL, Command, Code, XSS |
| **Access Control** | Path Traversal, Open Redirect |
| **Network** | SSRF, SSL Bypass |
| **Cryptography** | Weak hashes (MD5/SHA1), Insecure random |
| **Authentication** | JWT issues, Hardcoded secrets |
| **Configuration** | CORS, Cookies, Missing headers |
| **Dependencies** | Known CVEs in npm packages |

**Standards:** CWE, OWASP Top 10 2021

---

# Slide 13: Technical Implementation

## Architecture

```
┌─────────────────────────────────────────┐
│           main.py (Entry Point)         │
│      - Collect files                    │
│      - Orchestrate scanners             │
│      - Generate reports                 │
└─────────────┬───────────────────────────┘
              │
    ┌─────────┼─────────┬─────────┐
    ▼         ▼         ▼         ▼
┌─────────┐ ┌─────────┐ ┌─────┐ ┌─────────┐
│  Taint  │ │ Secret  │ │Rule │ │   Dep   │
│Analyzer │ │ Scanner │ │Eng. │ │ Scanner │
└─────────┘ └─────────┘ └─────┘ └────┬────┘
                                     │
                                     ▼
                               OSV API
```

---

# Slide 14: Future Improvements

## What Could Be Added

1. **Full AST Parsing** - Better accuracy with tree-sitter
2. **Cross-File Analysis** - Track data flow across modules
3. **CI/CD Integration** - GitHub Actions, GitLab CI
4. **IDE Plugin** - VS Code extension for real-time scanning
5. **Auto-Fix** - Automatically apply some fixes
6. **TypeScript Types** - Leverage type info for better analysis

---

# Slide 15: Conclusion

## Key Takeaways

1. **Automated security scanning** makes finding vulnerabilities faster and more accessible

2. **Taint analysis** is powerful for detecting injection vulnerabilities by tracking data flow

3. **Multiple algorithms working together** provide comprehensive coverage

4. **npm dependency scanning** is critical - your app is only as secure as its weakest library

5. **Clear reports with fix recommendations** help developers actually fix the issues

---

# Slide 16: Questions?

## Thank You!

**Repository:** nodejs-security-scanner/

**Demo Command:**
```bash
python scanner/main.py examples/vulnerable-app/
```

### References:
- OWASP Top 10: https://owasp.org/Top10/
- OSV Database: https://osv.dev/
- Node.js Security: https://nodejs.org/en/docs/guides/security/

