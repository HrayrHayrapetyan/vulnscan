"""
Security Hotspot Scanner
Identifies code patterns that are security-sensitive and need human review,
but are NOT confirmed vulnerabilities. This is a key SonarCloud concept:

- Vulnerability: definitely a problem (e.g., SQL injection with clear taint path)
- Security Hotspot: potentially risky code that needs human judgment
  (e.g., using a crypto library — is the config correct?)

Categories: Cryptography, Authentication, File I/O, Network, Serialization,
            Permissions, Logging, Regular Expressions
"""
import re
import uuid
from typing import List, Optional
from dataclasses import dataclass

from models import SecurityHotspot, HotspotStatus


@dataclass
class HotspotRule:
    """A rule that identifies a security hotspot"""
    pattern: str
    category: str
    title: str
    description: str
    review_guidance: str
    cwe: Optional[str] = None
    languages: List[str] = None  # file extensions

    def __post_init__(self):
        if self.languages is None:
            self.languages = ['.py', '.js', '.ts', '.php']


class SecurityHotspotScanner:
    """
    Scans for security-sensitive code patterns that need human review.
    Unlike the rule engine (which reports definite issues), hotspots are
    ambiguous patterns where security depends on context.
    """

    def __init__(self):
        self._init_rules()

    def _init_rules(self):
        self.rules = [
            # === Cryptography ===
            HotspotRule(
                pattern=r'(?:AES|DES|Blowfish|RC4|encrypt|decrypt|cipher)',
                category="Cryptography",
                title="Encryption usage detected",
                description="This code uses encryption. Incorrect configuration (wrong mode, "
                            "weak key size, missing IV) can make encryption ineffective.",
                review_guidance="Verify: (1) Key size >= 256 bits, (2) Using AES-GCM or AES-CBC with HMAC, "
                                "(3) IV is random per encryption, (4) Keys from secure source, not hardcoded.",
                cwe="CWE-327",
                languages=['.py', '.js', '.ts']
            ),
            HotspotRule(
                pattern=r'hashlib\.\w+|crypto\.createHash|MessageDigest\.getInstance',
                category="Cryptography",
                title="Hashing function used",
                description="A hash function is used. The security depends on which algorithm "
                            "is chosen and whether it's used for the right purpose.",
                review_guidance="Verify: (1) Not MD5/SHA1 for security purposes, (2) If password hashing, "
                                "use bcrypt/argon2/scrypt instead, (3) HMAC used for message authentication.",
                cwe="CWE-328",
                languages=['.py', '.js']
            ),

            # === Authentication & Sessions ===
            HotspotRule(
                pattern=r'session\[|req\.session|session_start|setcookie',
                category="Authentication",
                title="Session management detected",
                description="This code manages user sessions. Misconfiguration can lead to "
                            "session fixation, hijacking, or unauthorized access.",
                review_guidance="Verify: (1) Session ID regenerated after login, (2) Secure and HttpOnly "
                                "cookie flags set, (3) Session timeout configured, (4) SameSite attribute set.",
                cwe="CWE-384",
            ),
            HotspotRule(
                pattern=r'(?:jwt\.encode|jwt\.sign|jsonwebtoken|jose)',
                category="Authentication",
                title="JWT token creation",
                description="JWT tokens are being created. The security depends on algorithm choice, "
                            "secret strength, and expiration settings.",
                review_guidance="Verify: (1) Algorithm is RS256/ES256 (not 'none' or HS256 with weak secret), "
                                "(2) Token has expiration (exp claim), (3) Secret is strong and from secure source.",
                cwe="CWE-347",
                languages=['.py', '.js', '.ts']
            ),

            # === File I/O ===
            HotspotRule(
                pattern=r'(?:open|fopen|file_get_contents|readFile|createReadStream)\s*\(',
                category="File I/O",
                title="File read operation",
                description="This code reads files. If the file path includes any user input, "
                            "it could be vulnerable to path traversal.",
                review_guidance="Verify: (1) File path is validated against allowed directories, "
                                "(2) No '../' sequences possible, (3) Symlinks checked if relevant, "
                                "(4) File permissions are restrictive.",
                cwe="CWE-22",
            ),
            HotspotRule(
                pattern=r'(?:tempfile|mktemp|tmpfile|os\.tmpnam)',
                category="File I/O",
                title="Temporary file creation",
                description="Temporary files are created. Insecure temp files can be exploited "
                            "via race conditions or predictable names.",
                review_guidance="Verify: (1) Using mkstemp or NamedTemporaryFile (not mktemp), "
                                "(2) Temp dir permissions are restrictive, (3) Files cleaned up after use.",
                cwe="CWE-377",
                languages=['.py']
            ),

            # === Network ===
            HotspotRule(
                pattern=r'(?:socket\.socket|bind|listen|SOCK_RAW)',
                category="Network",
                title="Socket/network programming",
                description="Low-level network operations detected. These require careful "
                            "security configuration.",
                review_guidance="Verify: (1) Binding to specific interface (not 0.0.0.0 in production), "
                                "(2) TLS used for sensitive data, (3) Input validation on received data, "
                                "(4) Connection timeouts set.",
                cwe="CWE-200",
                languages=['.py', '.js']
            ),
            HotspotRule(
                pattern=r'(?:CORS|cors|Access-Control-Allow)',
                category="Network",
                title="CORS configuration",
                description="CORS headers are being configured. Overly permissive CORS can "
                            "expose APIs to unauthorized cross-origin access.",
                review_guidance="Verify: (1) Origins are explicitly listed (not '*' with credentials), "
                                "(2) Methods restricted to what's needed, (3) Headers whitelist is minimal.",
                cwe="CWE-942",
            ),

            # === Serialization ===
            HotspotRule(
                pattern=r'(?:json\.loads|JSON\.parse|yaml\.load|xml\.parse|etree\.parse)',
                category="Serialization",
                title="Data deserialization",
                description="Data is being deserialized. Depending on the source and format, "
                            "this could be safe or exploitable.",
                review_guidance="Verify: (1) Data source is trusted, (2) Schema validation applied, "
                                "(3) For YAML: using safe_load, (4) For XML: external entities disabled.",
                cwe="CWE-502",
            ),

            # === Logging ===
            HotspotRule(
                pattern=r'(?:logging\.(?:debug|info|warning|error)|console\.log|logger\.\w+)\s*\(',
                category="Logging",
                title="Logging statement",
                description="Data is being logged. Logs may inadvertently contain sensitive "
                            "information (PII, credentials, tokens).",
                review_guidance="Verify: (1) No passwords/tokens in log messages, (2) PII is masked, "
                                "(3) Log level appropriate for production, (4) Logs stored securely.",
                cwe="CWE-532",
            ),

            # === Regular Expressions ===
            HotspotRule(
                pattern=r'(?:re\.compile|RegExp|new\s+RegExp|re\.match|re\.search)',
                category="Regular Expressions",
                title="Regular expression usage",
                description="Regular expressions are used. Complex regex patterns can be "
                            "vulnerable to ReDoS (catastrophic backtracking).",
                review_guidance="Verify: (1) No nested quantifiers like (a+)+, (2) Input length is "
                                "bounded, (3) Regex is not constructed from user input, "
                                "(4) Consider using re2 for untrusted patterns.",
                cwe="CWE-1333",
            ),

            # === Permissions ===
            HotspotRule(
                pattern=r'(?:chmod|chown|os\.chmod|fs\.chmod|umask|0o777|0777)',
                category="Permissions",
                title="File permission modification",
                description="File permissions are being changed. Overly permissive permissions "
                            "can expose sensitive files.",
                review_guidance="Verify: (1) Permissions follow least privilege (not 777/666), "
                                "(2) Sensitive files are owner-only (600/400), (3) Directories "
                                "don't allow world-write.",
                cwe="CWE-732",
            ),

            # === Process Execution ===
            HotspotRule(
                pattern=r'(?:subprocess|child_process|exec|spawn|popen)\s*[\.(]',
                category="Process Execution",
                title="External process execution",
                description="An external process is being executed. This is a common attack "
                            "vector for command injection.",
                review_guidance="Verify: (1) Command arguments are NOT from user input, "
                                "(2) shell=False (Python) or execFile (Node), (3) Arguments "
                                "passed as array not string, (4) PATH is controlled.",
                cwe="CWE-78",
            ),
        ]
        # Compile patterns
        self._compiled = [(rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in self.rules]

    def scan(self, source_code: str, filepath: str) -> List[SecurityHotspot]:
        """
        Scan source code for security hotspots.

        Returns SecurityHotspot objects (NOT Vulnerability — these need human review).
        """
        hotspots = []
        lines = source_code.split('\n')
        ext = '.' + filepath.rsplit('.', 1)[-1] if '.' in filepath else ''

        for rule, compiled in self._compiled:
            if ext not in rule.languages:
                continue

            for line_num, line in enumerate(lines, 1):
                stripped = line.strip()
                # Skip comments
                if stripped.startswith('#') or stripped.startswith('//'):
                    continue

                if compiled.search(line):
                    hotspot = SecurityHotspot(
                        id=str(uuid.uuid4())[:8],
                        title=rule.title,
                        description=rule.description,
                        file=filepath,
                        line=line_num,
                        code_snippet=stripped,
                        category=rule.category,
                        review_guidance=rule.review_guidance,
                        status=HotspotStatus.TO_REVIEW,
                        cwe=rule.cwe,
                        confidence=0.5,
                    )
                    hotspots.append(hotspot)

        # Deduplicate: keep only the first hotspot per category per ~5 line window
        return self._deduplicate(hotspots)

    def _deduplicate(self, hotspots: List[SecurityHotspot]) -> List[SecurityHotspot]:
        """Remove near-duplicate hotspots (same category within 5 lines)"""
        if not hotspots:
            return []

        seen = set()
        deduped = []
        for h in hotspots:
            key = (h.file, h.category, h.line // 5)
            if key not in seen:
                seen.add(key)
                deduped.append(h)
        return deduped
