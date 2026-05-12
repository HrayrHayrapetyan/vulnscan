# VulnScan - Security Vulnerability Scanner
## Capstone Project Documentation

---

## 1. Project Overview

**VulnScan** is a full-stack security vulnerability scanner inspired by tools like SonarCloud, Snyk, and Semgrep. It performs static and dynamic analysis on source code to detect security vulnerabilities, hardcoded secrets, vulnerable dependencies, and web application security issues.

### Motivation
Modern software is vulnerable to a wide range of security threats — from SQL injection and XSS to leaked API keys and outdated dependencies with known CVEs. VulnScan provides an automated way to detect these issues before they reach production.

### Key Capabilities
- **Multi-language support**: Python, JavaScript/TypeScript, PHP, Java, Ruby, Go, C#
- **10 independent scanning engines** working together
- **Real-time progress** via WebSocket
- **Security grading** (A through F) with a 0-100 score
- **Detailed fix recommendations** for every finding
- **SonarCloud-inspired analysis**: AST-based analysis, cyclomatic/cognitive complexity, dead code detection, code duplication detection, and security hotspot classification

---

## 2. Tech Stack

### Backend
| Technology | Purpose |
|---|---|
| **Python 3.10+** | Core language |
| **FastAPI** | Async web framework for REST API + WebSocket |
| **Pydantic** | Data validation and serialization |
| **ast** (stdlib) | Python Abstract Syntax Tree analysis |
| **httpx** | Async HTTP client (for web scanner) |
| **BeautifulSoup** | HTML parsing (for web crawler) |
| **Jinja2** | HTML report generation |
| **aiohttp/aiofiles** | Async I/O operations |

### Frontend
| Technology | Purpose |
|---|---|
| **React 18** | UI framework |
| **TypeScript** | Type-safe JavaScript |
| **Vite** | Build tool and dev server |
| **Tailwind CSS** | Utility-first CSS |
| **Framer Motion** | Animations |
| **Lucide React** | Icon library |

### Communication
- **REST API** for scan initiation and results retrieval
- **WebSocket** for real-time scan progress updates
- **Vite proxy** routes `/api` and `/ws` to the backend during development

---

## 3. Architecture

```
                              +-----------------------+
                              |     React Frontend    |
                              |  (Vite + Tailwind)    |
                              +----------+------------+
                                         |
                              REST API + WebSocket
                                         |
                              +----------v------------+
                              |   FastAPI Backend      |
                              |   (main.py)            |
                              +----------+------------+
                                         |
        +----------+----------+----------+----------+-----------+
        |          |          |          |          |           |
 +------v--+ +----v----+ +--v-----+ +-v-------+ +v--------+  |
 | Taint   | | Secret  | | Rule   | | Dep     | | Web     |  |
 |Analyzer | |Scanner  | | Engine | | Scanner | | Scanner |  |
 +---------+ +---------+ +--------+ +---------+ +---------+  |
 Data Flow    Regex +     40+ Static  OSV API     Dynamic     |
 Tracking     Entropy     Rules       Lookup      Testing     |
                                                              |
        +----------+----------+----------+----------+---------+
        |          |          |          |          |
 +------v--+ +----v----+ +--v------+ +-v--------+ +v---------+
 | AST     | |Complexi-| | Dead   | | Duplica- | | Security |
 |Analyzer | |ty Analy-| | Code   | | tion     | | Hotspot  |
 |         | |zer      | | Detect | | Detector | | Scanner  |
 +---------+ +---------+ +--------+ +----------+ +----------+
 Structural   Cyclomatic   Unused     Copy-Paste   Needs-Review
 Analysis     + Cognitive   Code       Detection    Classification
```

### Scan Flow (Step by Step)
1. User submits a scan via the frontend (project path, .zip upload, or website URL)
2. Backend creates a unique `scan_id` and starts a background task
3. Frontend connects via WebSocket to receive real-time progress
4. Backend scans each file through **8 engines**: Taint Analyzer, Secret Scanner, Rule Engine, AST Analyzer, Complexity Analyzer, Dead Code Detector, Security Hotspot Scanner
5. Backend runs **Duplication Detector** across all project files
6. Backend runs **Dependency Scanner** on the whole project
7. If a URL was provided, backend runs **Web Scanner**
8. Results are aggregated, scored, and saved as JSON (including code quality metrics and security hotspots)
9. Frontend displays the dashboard with grade, severity breakdown, detailed findings, and code quality metrics

---

## 4. The 10 Detection Algorithms

### Algorithm 1: Taint Analysis (Data Flow Tracking)

**File**: `backend/scanners/taint_analyzer.py`

**What it does**: Tracks untrusted user input ("tainted" data) from its entry point through variable assignments until it reaches a dangerous function. If no sanitization is found along the way, it reports a vulnerability.

**The Three Components**:

#### Sources (where untrusted data enters)
```python
# Python sources
"request.args", "request.form", "request.json", "input()", "sys.argv"

# JavaScript sources
"req.query", "req.body", "req.params", "window.location", "document.URL"

# PHP sources
"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"
```

#### Sinks (dangerous functions that could be exploited)
```python
# SQL Injection sinks
"cursor.execute()", ".query()", "mysql_query()", "pg_query()"

# Command Injection sinks
"os.system()", "subprocess.call(shell=True)", "child_process.exec()"

# XSS sinks
"innerHTML", "dangerouslySetInnerHTML", "document.write()"

# Path Traversal sinks
"open()", "fs.readFile()", "file_get_contents()", "include()"
```

#### Sanitizers (functions that neutralize the threat)
```python
# Python sanitizers
"shlex.quote()", "html.escape()", "parameterized queries (%s, ?)"

# JavaScript sanitizers
"DOMPurify.sanitize()", "encodeURIComponent()", "validator.escape()"

# PHP sanitizers
"htmlspecialchars()", "mysqli_real_escape_string()", "intval()"
```

**Algorithm Flow**:
1. Scan each line for **source** patterns → mark variables as TAINTED
2. Track **propagation**: when a tainted variable is assigned to another variable, the new one becomes tainted too
3. Scan for **sink** patterns that use tainted variables
4. Check if a **sanitizer** exists between the source and sink
5. If no sanitizer is found → report vulnerability with full data flow path

**Vulnerabilities Detected**: SQL Injection (CWE-89), XSS (CWE-79), Command Injection (CWE-78), Path Traversal (CWE-22), SSRF (CWE-918), Code Injection (CWE-95), Insecure Deserialization (CWE-502)

**Key methods to review**: `_analyze_data_flow()`, `SOURCES` dict, `SINKS` dict

---

### Algorithm 2: Secret Detection (Regex + Shannon Entropy)

**File**: `backend/scanners/secret_scanner.py`

**What it does**: Finds hardcoded secrets using two complementary techniques.

#### Technique A: Pattern Matching (40+ patterns)

Each pattern is a regex designed to match specific secret formats:

| Secret Type | Pattern Example | Confidence |
|---|---|---|
| AWS Access Key | `AKIA[0-9A-Z]{16}` | 0.95 |
| GitHub Token | `gh[pousr]_[A-Za-z0-9_]{36,}` | 0.95 |
| Stripe Key | `sk_live_[A-Za-z0-9]{24,}` | 0.95 |
| Private Key | `-----BEGIN (RSA\|SSH\|PGP) PRIVATE KEY-----` | 0.95 |
| Database URL | `(mysql\|postgres\|mongodb)://[^:]+:[^@]+@` | 0.85 |
| Generic API Key | `[aA][pP][iI][-_]?[kK][eE][yY].*=.*[A-Za-z0-9]{20,}` | 0.70 |

#### Technique B: Shannon Entropy Analysis

**The Math**: For any string, calculate the "randomness" using the Shannon entropy formula:

```
H = -Σ(p × log₂(p))
```

Where `p` is the frequency of each unique character in the string.

- **Low entropy** (< 3.0): Common words like "password", "example" → NOT a secret
- **Medium entropy** (3.0-5.0): Could be anything → Needs further analysis
- **High entropy** (> 5.0): Looks random like `aK3x9mP2qR7nB5vL` → Likely a secret

**Example**:
```
"hello"     → entropy ≈ 1.92 (low - common word)
"password1" → entropy ≈ 3.17 (medium)
"aK3x9mP2q" → entropy ≈ 3.32 (medium-high, flagged if in key context)
"sk_live_4eC39HqLyjWDarjtT1zdp7dc" → entropy ≈ 4.8 (high - definite secret)
```

#### False Positive Reduction
- Skip comments in code
- Ignore placeholder values: `example`, `test`, `demo`, `YOUR_`, `INSERT_`, `xxx`
- Require minimum length of 10 characters
- Reject strings with 3 or fewer unique characters

**Key methods to review**: `SECRET_PATTERNS` list, `_calculate_entropy()`

---

### Algorithm 3: Rule Engine (Static Pattern Analysis)

**File**: `backend/scanners/rule_engine.py`

**What it does**: Applies 40+ predefined security rules using regex pattern matching. Each rule has a pattern to detect and optionally a negative pattern to reduce false positives.

#### Rule Structure
```python
{
    "id": "CRYPTO-001",
    "name": "Weak Hash Algorithm (MD5)",
    "description": "MD5 is cryptographically broken...",
    "severity": "MEDIUM",
    "cwe": "CWE-328",
    "pattern": r"md5\s*\(",            # Detect this
    "negative_pattern": r"#.*test|#.*dev",  # Ignore if in test comments
    "languages": ["python", "php", "javascript"],
    "confidence": 0.7,
    "recommendation": "Use SHA-256 or bcrypt instead"
}
```

#### Rule Categories

**Cryptography Issues** (CRYPTO-001 to CRYPTO-004):
- Weak hash: MD5, SHA1
- Weak encryption: DES
- Insecure random: `random.random()` instead of `secrets`
- Hardcoded crypto keys

**Authentication Issues** (AUTH-001 to AUTH-004):
- Weak password hashing (MD5/SHA1 for passwords)
- Passwords logged to output
- JWT without verification (`verify=False`)
- Session fixation risks

**Security Misconfiguration** (CONFIG-001 to CONFIG-005):
- Debug mode enabled in production
- SSL/TLS verification disabled
- CORS allowing all origins (`*`)
- Verbose error messages exposed
- Insecure cookie settings (missing `secure`/`httpOnly`)

**Language-Specific Rules**:
- JavaScript: Prototype pollution, missing Helmet
- PHP: `extract()` on superglobals, unsafe file uploads

**How rules are applied**:
1. For each file, determine its language from the extension
2. Filter rules applicable to that language
3. For each rule, run the regex `pattern` against each line
4. If matched, check `negative_pattern` — if it also matches, skip (false positive)
5. Create a Vulnerability with the rule's severity, CWE, and recommendation

**Key methods to review**: `SECURITY_RULES` list, `scan_file()` / `scan()`

---

### Algorithm 4: Dependency Scanning (OSV Database Lookup)

**File**: `backend/scanners/dependency_scanner.py`

**What it does**: Parses project dependency files to extract package names and versions, then queries the **OSV (Open Source Vulnerabilities)** database to check for known CVEs.

#### Supported Dependency Files

| File | Ecosystem | Language |
|---|---|---|
| `requirements.txt` | PyPI | Python |
| `Pipfile` | PyPI | Python |
| `pyproject.toml` | PyPI | Python |
| `package.json` | npm | JavaScript |
| `Gemfile.lock` | RubyGems | Ruby |
| `composer.json` | Packagist | PHP |
| `go.mod` | Go | Go |

#### How It Works

1. **Find dependency files** in the project directory
2. **Parse each file** using format-specific logic:
   ```python
   # requirements.txt: "flask==2.0.1" → ("flask", "2.0.1")
   # package.json: {"dependencies": {"express": "^4.17.1"}} → ("express", "4.17.1")
   ```
3. **Query OSV API** for each package:
   ```
   POST https://api.osv.dev/v1/query
   {
     "package": {"name": "flask", "ecosystem": "PyPI"},
     "version": "2.0.1"
   }
   ```
4. **Parse response** for CVE IDs, CVSS severity scores, affected version ranges, and fix versions
5. **Cache results** to avoid duplicate API calls

**Key methods to review**: `_check_vulnerability()`, `_parse_requirements_txt()`, `_parse_package_json()`

---

### Algorithm 5: Web Scanner (Dynamic Testing)

**File**: `backend/scanners/web_scanner.py`

**What it does**: Actively crawls a live web application and tests it with real attack payloads — like a simplified Burp Suite or OWASP ZAP.

#### Test 1: XSS (Cross-Site Scripting)
Injects payloads into URL parameters and form fields, then checks if the payload appears in the response:
```
Payloads:
  <script>alert(1)</script>
  "><script>alert(1)</script>
  '-alert(1)-'
  <img src=x onerror=alert(1)>
  {{7*7}}     ← Template injection
  ${7*7}      ← Template injection
```

#### Test 2: SQL Injection
Injects SQL payloads and checks for database error messages in the response:
```
Payloads:
  ' OR '1'='1
  " OR "1"="1
  1; DROP TABLE users--
  1 UNION SELECT NULL--
  ' AND SLEEP(5)--
  1' ORDER BY 1--

Error patterns detected:
  MySQL: "You have an error in your SQL syntax"
  PostgreSQL: "ERROR: syntax error at"
  SQLite: "SQLITE_ERROR"
  Oracle: "ORA-01756"
  MSSQL: "Unclosed quotation mark"
```

#### Test 3: Open Redirect
Tests common redirect parameters with an external URL:
```
Parameters tested: url, redirect, next, return, goto, dest, continue, target
Payload: https://evil.com
Detection: Checks Location header in response
```

#### Test 4: Security Headers Audit
Checks for the presence of 7 critical HTTP security headers:

| Header | Purpose |
|---|---|
| Strict-Transport-Security | Forces HTTPS connections |
| Content-Security-Policy | Prevents XSS and data injection |
| X-Content-Type-Options | Prevents MIME type sniffing |
| X-Frame-Options | Prevents clickjacking |
| X-XSS-Protection | Browser XSS filter |
| Referrer-Policy | Controls referrer information |
| Permissions-Policy | Controls browser features |

**Key methods to review**: `_test_xss()`, `_test_sql_injection()`, `_check_security_headers()`

---

### Algorithm 6: AST-Based Analysis (Abstract Syntax Tree)

**File**: `backend/scanners/ast_analyzer.py`

**What it does**: Parses source code into an Abstract Syntax Tree and walks the tree to detect structural security issues that regex-based pattern matching cannot catch. Inspired by SonarCloud's core AST analysis approach.

**Why regex isn't enough**: Regex operates on text — it cannot understand code structure. For example, regex can't tell if `eval()` is called with a string literal (safe) or a variable (dangerous). AST analysis can, because it understands the node types.

#### Python AST Analyzer (uses `ast` stdlib module)

Detects these structural issues by walking the AST:

| Issue | How AST Catches It | Why Regex Can't |
|---|---|---|
| `eval()`/`exec()` with dynamic args | Checks if argument is `ast.Constant` vs `ast.Name` | Regex can't distinguish literal from variable |
| Assert for security checks | Finds `ast.Assert` nodes with auth-related keywords | Regex matches all asserts, too many false positives |
| Bare `except: pass` | Finds `ExceptHandler` with `type=None` and `Pass` body | Regex can't verify the except body is just pass |
| SQL with f-strings | Detects `ast.JoinedStr` inside `.execute()` calls | Regex struggles with multi-line f-strings |
| Hardcoded credential kwargs | Checks `keyword.value` is `ast.Constant` for sensitive names | Regex can't identify keyword arguments structurally |
| Mutable default arguments | Detects `ast.List`/`ast.Dict` in `FunctionDef.defaults` | Regex can't parse function signatures reliably |
| Timing-unsafe comparisons | Detects `ast.Compare` with secret-named variables | Regex can find `==` but can't verify it's a comparison |
| Dynamic `getattr()` | Checks if second arg is non-constant | Regex can't distinguish `getattr(obj, "name")` from `getattr(obj, var)` |

#### JavaScript AST Analyzer (structural regex heuristics)

Since JavaScript doesn't have a built-in AST module in Python, uses structural regex patterns:
- **Prototype pollution**: `Object.assign`, `_.merge` with user input
- **NoSQL injection**: MongoDB `.find()` / `$where` with request data
- **ReDoS**: `new RegExp()` constructed from user input
- **VM sandbox escape**: `vm.runInNewContext()` is not secure
- **Error info leak**: `res.send(err.stack)` exposing internals
- **Timing attacks**: `=== secret` instead of `crypto.timingSafeEqual()`

**Algorithm Flow**:
1. Parse source code into AST (Python) or scan lines (JavaScript)
2. Visit each node type (Call, FunctionDef, Assert, Compare, ExceptHandler, etc.)
3. For each node, check structural properties (argument types, nesting, context)
4. Report findings with high confidence since AST gives structural certainty

**Key methods to review**: `PythonASTAnalyzer.visit_Call()`, `visit_Assert()`, `visit_Compare()`

---

### Algorithm 7: Complexity Analysis (Cyclomatic + Cognitive)

**File**: `backend/scanners/complexity_analyzer.py`

**What it does**: Calculates two industry-standard complexity metrics for every function in the codebase. Functions that exceed thresholds are flagged because high complexity correlates with bugs and security vulnerabilities — complex code is harder to review, test, and audit.

#### Cyclomatic Complexity (McCabe)

Counts the number of independent paths through a function. Every branch adds a path.

```
Base = 1 (the function itself)
  +1 for each: if, elif, for, while, except, assert, with
  +1 for each: and, or (boolean operators in conditions)
  +1 for each: comprehension with if clause
```

**Example**:
```python
def process_user(user, role):      # base = 1
    if user.is_active:             # +1 → 2
        if role == "admin":        # +1 → 3
            grant_admin(user)
        elif role == "editor":     # +1 → 4
            grant_editor(user)
    for perm in user.permissions:  # +1 → 5
        if perm.expired:           # +1 → 6
            revoke(perm)
    # Cyclomatic complexity = 6
```

#### Cognitive Complexity (SonarCloud Algorithm)

Measures how hard code is for a **human** to understand. Unlike cyclomatic complexity, it penalizes nesting depth.

```
+1 for each: if, for, while, catch (break in linear flow)
+N nesting increment (nested structures are harder to follow)
+1 for each: and, or, break, continue
NOT incremented for: elif (treated as flat, not nested)
```

**Example**:
```python
def process(data):
    if data:                    # +1 (nesting=0) → 1
        for item in data:      # +1+1 (nesting=1) → 3
            if item.valid:     # +1+2 (nesting=2) → 6
                if item.ready: # +1+3 (nesting=3) → 10
                    handle(item)
    # Cognitive complexity = 10
```

#### Thresholds (SonarCloud Defaults)

| Metric | Threshold | Critical |
|---|---|---|
| Cyclomatic | > 10 → Medium | > 25 → High |
| Cognitive | > 15 → Medium | > 30 → High |

**Key methods to review**: `PythonComplexityVisitor._calc_cyclomatic()`, `_calc_cognitive()`

---

### Algorithm 8: Dead Code Detection

**File**: `backend/scanners/dead_code_detector.py`

**What it does**: Finds code that is never executed or never used — dead code increases maintenance burden, attack surface, and can indicate incomplete implementations or logic errors.

#### Detection Categories

**1. Unused Imports** (CWE-561)
```python
import os          # Used ✓
import json        # Never referenced → DEAD CODE
x = os.path.join(...)
```
Algorithm: Collect all `ast.Import` / `ast.ImportFrom` names, then collect all `ast.Name` references with `Load` context. Names in imports but not in references are unused.

**2. Unused Variables** (CWE-563)
```python
result = expensive_calculation()  # Never read → DEAD CODE
output = other_function()
return output
```
Algorithm: Track all `ast.Assign` targets and all `ast.Name` with `Load` context. Variables assigned but never loaded are unused.

**3. Unreachable Code** (CWE-561)
```python
def process():
    return result
    cleanup()      # Never executes → DEAD CODE
```
Algorithm: Walk function bodies looking for statements after `ast.Return` or `ast.Raise`. Any subsequent statement is unreachable.

**4. Unused Private Functions** (CWE-561)
```python
def _helper():     # Never called → DEAD CODE
    pass

def public_api():
    return compute()
```
Algorithm: Collect all `_name` function definitions, then check if they appear in any `ast.Name` reference with `Load` context.

**Key methods to review**: `PythonDeadCodeVisitor._find_unused_imports()`, `_detect_unreachable()`

---

### Algorithm 9: Code Duplication Detection (Copy-Paste Detection)

**File**: `backend/scanners/duplication_detector.py`

**What it does**: Finds duplicate and near-duplicate code blocks across the entire project. Duplicated code means security fixes must be applied in multiple places, increasing the risk of inconsistent patching. Inspired by SonarCloud's CPD (Copy-Paste Detection) engine.

#### Algorithm (Line-Based Fingerprinting)

**Step 1: Normalize** each line to remove superficial differences:
```
Original:    user_name = get_input("Enter name")
Normalized:  user_name = get_input("STR")

Original:    timeout = 300
Normalized:  timeout = NUM

Original:    x = "hello world"
Normalized:  x = "STR"
```

Normalization: strip whitespace, replace string/number literals with placeholders, collapse whitespace.

**Step 2: Fingerprint** — create MD5 hashes for sliding windows of N consecutive normalized lines (default N=6):
```
Lines 1-6 → fingerprint abc123
Lines 2-7 → fingerprint def456
Lines 3-8 → fingerprint abc123  ← MATCH with lines 1-6 in another file!
```

**Step 3: Match** — group identical fingerprints across all files.

**Step 4: Merge** — adjacent matching windows are merged into larger duplicate blocks:
```
Lines 1-6 match + Lines 2-7 match → Merged: Lines 1-7 are duplicated
```

**Step 5: Report** — blocks above the minimum threshold (6 lines, 30 tokens) are reported.

#### Filters to Reduce Noise
- Skip windows that are mostly empty lines
- Require minimum 30 tokens (skip trivial blocks like just closing braces)
- Deduplicate overlapping matches
- Report both same-file and cross-file duplication

**Key methods to review**: `DuplicationDetector._normalize_line()`, `_index_file()`, `_merge_adjacent()`

---

### Algorithm 10: Security Hotspot Scanner

**File**: `backend/scanners/security_hotspots.py`

**What it does**: Identifies security-sensitive code patterns that need **human review** but are NOT confirmed vulnerabilities. This is a key concept from SonarCloud that distinguishes between:

- **Vulnerability**: Definitely a problem (e.g., SQL injection with clear taint path)
- **Security Hotspot**: Potentially risky code where security depends on context (e.g., using encryption — but is the configuration correct?)

#### Hotspot Categories

| Category | Example Pattern | What Reviewer Should Check |
|---|---|---|
| **Cryptography** | `AES`, `encrypt`, `hashlib` | Key size ≥ 256? AES-GCM mode? IV random? |
| **Authentication** | `session[`, `jwt.encode` | Session regenerated after login? Token has expiry? |
| **File I/O** | `open()`, `readFile()` | Path validated? No `../` possible? |
| **Network** | `socket.socket`, `CORS` | Binding to specific interface? Origins whitelisted? |
| **Serialization** | `json.loads`, `yaml.load` | Data source trusted? Schema validated? |
| **Logging** | `logging.info()`, `console.log` | No passwords/PII in logs? |
| **Regular Expressions** | `re.compile`, `new RegExp` | No nested quantifiers? Input bounded? |
| **Permissions** | `chmod`, `0o777` | Least privilege? No world-writable? |
| **Process Execution** | `subprocess`, `exec` | Args not from user? shell=False? |

#### Hotspot States (SonarCloud Workflow)

Each hotspot has a status that reviewers can change:
- **TO_REVIEW** (default): Not yet reviewed
- **ACKNOWLEDGED**: Reviewed and accepted as-is
- **SAFE**: Reviewed and confirmed not vulnerable

#### How It Differs from the Rule Engine

| | Rule Engine | Hotspot Scanner |
|---|---|---|
| **Output** | Vulnerability (confirmed issue) | SecurityHotspot (needs review) |
| **Confidence** | 0.4-0.95 | 0.5 (always ambiguous) |
| **Action needed** | Fix the code | Review and decide |
| **Example** | `DEBUG = True` → misconfiguration | `hashlib.sha256()` → is this the right algorithm for the use case? |

**Key methods to review**: `SecurityHotspotScanner.scan()`, `_deduplicate()`, `HotspotRule` dataclass

---

## 5. Code Quality Metrics (SonarCloud-Style)

In addition to vulnerabilities, VulnScan now calculates project-wide code quality metrics, stored in the `CodeQualityMetrics` model:

| Metric | Description | Source |
|---|---|---|
| `total_lines` | Total lines of code scanned | File scanner |
| `total_functions` | Total functions analyzed | Complexity analyzer |
| `avg_cyclomatic` | Average cyclomatic complexity across all functions | Complexity analyzer |
| `avg_cognitive` | Average cognitive complexity across all functions | Complexity analyzer |
| `max_cyclomatic` | Highest cyclomatic complexity in any single function | Complexity analyzer |
| `max_cognitive` | Highest cognitive complexity in any single function | Complexity analyzer |
| `functions_above_threshold` | Number of functions exceeding complexity thresholds | Complexity analyzer |
| `duplication_percentage` | Estimated percentage of duplicated lines | Duplication detector |
| `dead_code_count` | Number of dead code findings | Dead code detector |
| `hotspot_count` | Number of security hotspots needing review | Hotspot scanner |

---

## 6. Security Scoring Formula

The security score is calculated based on the number and severity of findings:

```
penalty = (critical × 25) + (high × 15) + (medium × 5) + (low × 2) + (info × 0.5)
score = max(0, min(100, 100 - penalty))
```

| Score | Grade | Meaning |
|---|---|---|
| 90-100 | A | Excellent — minimal or no issues |
| 80-89 | B | Good — minor issues only |
| 70-79 | C | Fair — some medium-severity issues |
| 60-69 | D | Poor — significant issues found |
| 0-59 | F | Failing — critical vulnerabilities present |

**Location**: `backend/main.py` → `calculate_summary()` function

---

## 7. CWE/OWASP Mapping

Each vulnerability is tagged with its CWE (Common Weakness Enumeration) and OWASP category:

| Vulnerability | CWE | OWASP Top 10 | Detected By |
|---|---|---|---|
| SQL Injection | CWE-89 | A03:2021 - Injection | Taint Analyzer, AST Analyzer |
| XSS | CWE-79 | A03:2021 - Injection | Taint Analyzer, Web Scanner |
| Command Injection | CWE-78 | A03:2021 - Injection | Taint Analyzer, AST Analyzer |
| Path Traversal | CWE-22 | A01:2021 - Broken Access Control | Taint Analyzer |
| SSRF | CWE-918 | A10:2021 - Server-Side Request Forgery | Taint Analyzer |
| Hardcoded Secret | CWE-798 | A07:2021 - Identification and Auth Failures | Secret Scanner, AST Analyzer |
| Insecure Deserialization | CWE-502 | A08:2021 - Software and Data Integrity | Taint Analyzer, Rule Engine |
| Weak Cryptography | CWE-327/328 | A02:2021 - Cryptographic Failures | Rule Engine |
| Security Misconfiguration | CWE-16 | A05:2021 - Security Misconfiguration | Rule Engine, AST Analyzer |
| Vulnerable Dependencies | CWE-1104 | A06:2021 - Vulnerable Components | Dependency Scanner |
| Code Injection (eval/exec) | CWE-95 | A03:2021 - Injection | AST Analyzer |
| Timing Attack | CWE-208 | A07:2021 - Auth Failures | AST Analyzer |
| Assert for Security | CWE-617 | A07:2021 - Auth Failures | AST Analyzer |
| Prototype Pollution | CWE-1321 | A03:2021 - Injection | AST Analyzer |
| NoSQL Injection | CWE-943 | A03:2021 - Injection | AST Analyzer |
| ReDoS | CWE-1333 | A03:2021 - Injection | AST Analyzer |
| High Complexity | CWE-1121 | — | Complexity Analyzer |
| Dead Code | CWE-561 | — | Dead Code Detector |
| Unused Variable | CWE-563 | — | Dead Code Detector |
| Code Duplication | CWE-1041 | — | Duplication Detector |

---

## 8. Key Files Reference

### Backend (Python)
| File | Description | Key Functions/Classes |
|---|---|---|
| `backend/main.py` | API endpoints, scan orchestration | `run_scan()`, `calculate_summary()`, WebSocket endpoint |
| `backend/models.py` | All data models | `Vulnerability`, `ScanResult`, `SecurityHotspot`, `CodeQualityMetrics`, `Severity` enum |
| `backend/config.py` | Configuration settings | `Settings` class |
| `backend/scanners/taint_analyzer.py` | Taint analysis engine | `TaintAnalyzer.analyze()`, `_find_tainted_variables()`, `_propagate_taint()` |
| `backend/scanners/secret_scanner.py` | Secret detection | `SecretScanner.scan()`, `_calculate_entropy()` |
| `backend/scanners/rule_engine.py` | Static analysis rules | `RuleEngine.scan()`, `SECURITY_RULES` |
| `backend/scanners/dependency_scanner.py` | Dependency CVE check | `DependencyScanner.scan()`, `_check_vulnerability()` |
| `backend/scanners/web_scanner.py` | Dynamic web testing | `WebScanner.scan()`, `_test_xss()`, `_test_sql_injection()` |
| `backend/scanners/ast_analyzer.py` | AST-based structural analysis | `ASTAnalyzer.analyze()`, `PythonASTAnalyzer.visit_Call()`, `JavaScriptASTAnalyzer` |
| `backend/scanners/complexity_analyzer.py` | Cyclomatic + cognitive complexity | `ComplexityAnalyzer.analyze()`, `PythonComplexityVisitor._calc_cyclomatic()`, `_calc_cognitive()` |
| `backend/scanners/dead_code_detector.py` | Dead code detection | `DeadCodeDetector.analyze()`, `PythonDeadCodeVisitor._find_unused_imports()`, `_detect_unreachable()` |
| `backend/scanners/duplication_detector.py` | Code duplication detection | `DuplicationDetector.analyze_project()`, `_normalize_line()`, `_merge_adjacent()` |
| `backend/scanners/security_hotspots.py` | Security hotspot classification | `SecurityHotspotScanner.scan()`, `HotspotRule` |
| `backend/utils/file_utils.py` | File utilities | `scan_directory()`, `extract_zip()` |
| `backend/utils/report_generator.py` | Report generation | `generate_report()`, `generate_html_report()` |

### Frontend (TypeScript/React)
| File | Description |
|---|---|
| `frontend/src/App.tsx` | Main app with state management and view routing |
| `frontend/src/hooks/useScan.ts` | Custom hook for scan state and WebSocket |
| `frontend/src/utils/api.ts` | API client functions |
| `frontend/src/utils/types.ts` | TypeScript type definitions |
| `frontend/src/components/ScanForm.tsx` | Scan input form (path, URL, file upload) |
| `frontend/src/components/ScanProgress.tsx` | Real-time progress display |
| `frontend/src/components/Dashboard.tsx` | Results summary with grade |
| `frontend/src/components/VulnerabilityList.tsx` | Vulnerability cards (4 types) |

---

## 9. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API root info |
| GET | `/health` | Health check |
| POST | `/api/scan/start` | Start scan with path or URL |
| POST | `/api/scan/upload` | Upload .zip and scan |
| GET | `/api/scan/{scan_id}/status` | Get scan status |
| GET | `/api/scan/{scan_id}/results` | Get completed results |
| WS | `/ws/{scan_id}` | WebSocket for real-time progress |

---

## 10. How to Run

### Prerequisites
- Python 3.10+
- Node.js 18+
- npm

### Backend
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

### Demo with Sample Vulnerable App
The project includes a sample vulnerable Node.js application at:
```
nodejs-security-scanner/examples/vulnerable-app/
```

Enter this path in the scanner to see it detect real vulnerabilities.

---

## 11. Sample Output

When scanning a vulnerable project, the scanner produces:
- **Security Grade**: A letter grade (A-F) with numerical score
- **Code Vulnerabilities**: SQL injection, XSS, command injection findings with file:line, code snippet, data flow path, and fix recommendation
- **AST Findings**: Structural issues like eval with dynamic args, assert for auth, bare except swallowing errors
- **Complexity Warnings**: Functions exceeding cyclomatic/cognitive thresholds
- **Dead Code**: Unused imports, variables, unreachable code, unused private functions
- **Code Duplication**: Duplicate code blocks within and across files
- **Security Hotspots**: Code patterns needing human review with guidance on what to check
- **Code Quality Metrics**: Project-wide averages for complexity, duplication %, dead code count
- **Dependency Vulnerabilities**: CVE IDs for vulnerable packages with version info and upgrade guidance
- **Web Vulnerabilities**: XSS, SQLi, open redirect findings from dynamic testing
- **Security Headers**: Missing HTTP security headers with recommended values
