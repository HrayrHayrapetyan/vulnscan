"""
Rule Engine
Static analysis rule engine for detecting security issues via pattern matching
"""
import re
import uuid
from typing import List, Dict, Optional
from dataclasses import dataclass
from pathlib import Path

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class SecurityRule:
    """Defines a security rule for pattern-based detection"""
    id: str
    name: str
    pattern: str
    vulnerability_type: VulnerabilityType
    severity: Severity
    description: str
    cwe: str
    owasp: Optional[str]
    fix_recommendation: str
    fix_code: Optional[str]
    languages: List[str]  # Applicable file extensions
    confidence: float = 0.8
    negative_pattern: Optional[str] = None  # Pattern that indicates false positive


class RuleEngine:
    """
    Pattern-based static analysis engine.
    Uses predefined rules to detect security vulnerabilities.
    """
    
    def __init__(self):
        self._init_rules()
    
    def _init_rules(self):
        """Initialize security rules"""
        self.rules = [
            # === Insecure Cryptography ===
            SecurityRule(
                id="CRYPTO001",
                name="Weak Hash Algorithm (MD5)",
                pattern=r'(?:hashlib\.)?md5\s*\(',
                vulnerability_type=VulnerabilityType.INSECURE_CRYPTO,
                severity=Severity.MEDIUM,
                description="MD5 is cryptographically broken and should not be used for security purposes",
                cwe="CWE-328",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use SHA-256 or better: hashlib.sha256()",
                fix_code="hashlib.sha256(data).hexdigest()",
                languages=['.py']
            ),
            SecurityRule(
                id="CRYPTO002",
                name="Weak Hash Algorithm (SHA1)",
                pattern=r'(?:hashlib\.)?sha1\s*\(',
                vulnerability_type=VulnerabilityType.INSECURE_CRYPTO,
                severity=Severity.MEDIUM,
                description="SHA1 is deprecated for security use due to collision attacks",
                cwe="CWE-328",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use SHA-256 or better: hashlib.sha256()",
                fix_code="hashlib.sha256(data).hexdigest()",
                languages=['.py']
            ),
            SecurityRule(
                id="CRYPTO003",
                name="Weak Encryption (DES)",
                pattern=r'(?:DES|des)\.new\s*\(|from\s+Crypto\.Cipher\s+import\s+DES',
                vulnerability_type=VulnerabilityType.INSECURE_CRYPTO,
                severity=Severity.HIGH,
                description="DES is a weak encryption algorithm with small key size",
                cwe="CWE-327",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use AES-256 encryption instead",
                fix_code="from Crypto.Cipher import AES",
                languages=['.py']
            ),
            SecurityRule(
                id="CRYPTO004",
                name="Insecure Random Number Generator",
                pattern=r'random\.(?:random|randint|choice|randrange)\s*\(',
                vulnerability_type=VulnerabilityType.INSECURE_CRYPTO,
                severity=Severity.MEDIUM,
                description="Python's random module is not cryptographically secure",
                cwe="CWE-338",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use secrets module for security-sensitive random values",
                fix_code="import secrets; secrets.token_hex(32)",
                languages=['.py'],
                negative_pattern=r'#.*test|#.*seed|#.*example'
            ),
            SecurityRule(
                id="CRYPTO005",
                name="Hardcoded Cryptographic Key",
                pattern=r'(?:AES|DES|Blowfish)\.new\s*\(["\'][^"\']{16,}["\']',
                vulnerability_type=VulnerabilityType.INSECURE_CRYPTO,
                severity=Severity.CRITICAL,
                description="Cryptographic key is hardcoded in source code",
                cwe="CWE-321",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Load cryptographic keys from secure key management",
                fix_code=None,
                languages=['.py']
            ),
            
            # === Authentication Issues ===
            SecurityRule(
                id="AUTH001",
                name="Weak Password Hashing",
                pattern=r'(?:password|passwd|pwd)\s*=\s*(?:hashlib\.)?(?:md5|sha1)\s*\(',
                vulnerability_type=VulnerabilityType.BROKEN_AUTH,
                severity=Severity.CRITICAL,
                description="Using weak hash algorithm for password storage",
                cwe="CWE-916",
                owasp="A07:2021-Identification and Authentication Failures",
                fix_recommendation="Use bcrypt, argon2, or PBKDF2 for password hashing",
                fix_code="import bcrypt; bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
                languages=['.py']
            ),
            SecurityRule(
                id="AUTH002",
                name="Password in Log",
                pattern=r'(?:log|print|logger).*(?:password|passwd|pwd|secret|token)',
                vulnerability_type=VulnerabilityType.BROKEN_AUTH,
                severity=Severity.HIGH,
                description="Sensitive credential may be logged",
                cwe="CWE-532",
                owasp="A09:2021-Security Logging and Monitoring Failures",
                fix_recommendation="Never log passwords or sensitive credentials",
                fix_code=None,
                languages=['.py', '.js', '.ts', '.java'],
                confidence=0.6
            ),
            SecurityRule(
                id="AUTH003",
                name="JWT Without Verification",
                pattern=r'jwt\.decode\s*\([^)]*verify\s*=\s*False',
                vulnerability_type=VulnerabilityType.BROKEN_AUTH,
                severity=Severity.CRITICAL,
                description="JWT token decoded without signature verification",
                cwe="CWE-347",
                owasp="A07:2021-Identification and Authentication Failures",
                fix_recommendation="Always verify JWT signatures: jwt.decode(token, key, algorithms=['HS256'])",
                fix_code="jwt.decode(token, SECRET_KEY, algorithms=['HS256'])",
                languages=['.py']
            ),
            SecurityRule(
                id="AUTH004",
                name="Session Fixation Risk",
                pattern=r'session\[.*\]\s*=.*request\.',
                vulnerability_type=VulnerabilityType.BROKEN_AUTH,
                severity=Severity.MEDIUM,
                description="Session may be vulnerable to fixation attacks",
                cwe="CWE-384",
                owasp="A07:2021-Identification and Authentication Failures",
                fix_recommendation="Regenerate session ID after authentication",
                fix_code=None,
                languages=['.py'],
                confidence=0.5
            ),
            
            # === Security Misconfiguration ===
            SecurityRule(
                id="CONFIG001",
                name="Debug Mode Enabled",
                pattern=r'(?:DEBUG|debug)\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.HIGH,
                description="Debug mode should be disabled in production",
                cwe="CWE-489",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Disable debug mode in production: DEBUG = False",
                fix_code="DEBUG = os.environ.get('DEBUG', 'False').lower() == 'true'",
                languages=['.py'],
                negative_pattern=r'#.*test|#.*dev|settings_dev|config_dev'
            ),
            SecurityRule(
                id="CONFIG002",
                name="Insecure SSL/TLS Configuration",
                pattern=r'verify\s*=\s*False|CERT_NONE|ssl\._create_unverified_context',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.HIGH,
                description="SSL/TLS certificate verification is disabled",
                cwe="CWE-295",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Enable SSL certificate verification",
                fix_code="requests.get(url, verify=True)",
                languages=['.py']
            ),
            SecurityRule(
                id="CONFIG003",
                name="CORS Allow All Origins",
                pattern=r'(?:Access-Control-Allow-Origin|CORS_ORIGINS?)\s*[=:]\s*["\']?\*["\']?|allow_origins\s*=\s*\[?\s*["\']?\*["\']?\]?',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.MEDIUM,
                description="CORS allows all origins which may lead to data exposure",
                cwe="CWE-942",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Restrict CORS to specific trusted origins",
                fix_code='allow_origins=["https://trusted-domain.com"]',
                languages=['.py', '.js', '.ts']
            ),
            SecurityRule(
                id="CONFIG004",
                name="Verbose Error Messages",
                pattern=r'app\.config\s*\[\s*["\']PROPAGATE_EXCEPTIONS["\']\s*\]\s*=\s*True|traceback\.print_exc|raise.*from\s+None',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.LOW,
                description="Verbose error messages may leak sensitive information",
                cwe="CWE-209",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Use generic error messages in production",
                fix_code=None,
                languages=['.py']
            ),
            
            # === JavaScript/TypeScript Specific ===
            SecurityRule(
                id="JS001",
                name="Prototype Pollution Risk",
                pattern=r'Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.CODE_INJECTION,
                severity=Severity.HIGH,
                description="Object.assign with user input may lead to prototype pollution",
                cwe="CWE-1321",
                owasp="A03:2021-Injection",
                fix_recommendation="Validate and sanitize object properties from user input",
                fix_code=None,
                languages=['.js', '.ts']
            ),
            SecurityRule(
                id="JS002",
                name="Insecure Cookie Configuration",
                pattern=r'(?:res\.cookie|cookie)\s*\([^)]*(?:secure\s*:\s*false|httpOnly\s*:\s*false)',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.MEDIUM,
                description="Cookie is missing secure or httpOnly flags",
                cwe="CWE-614",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Set secure: true and httpOnly: true for sensitive cookies",
                fix_code="res.cookie('session', token, { secure: true, httpOnly: true, sameSite: 'strict' })",
                languages=['.js', '.ts']
            ),
            SecurityRule(
                id="JS003",
                name="Helmet Not Used",
                pattern=r'express\s*\(\s*\)|const\s+app\s*=\s*express\(\)',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.LOW,
                description="Express app may be missing security headers (use helmet)",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Use helmet middleware: app.use(helmet())",
                fix_code="const helmet = require('helmet'); app.use(helmet());",
                languages=['.js', '.ts'],
                negative_pattern=r'helmet',
                confidence=0.4
            ),
            
            # === PHP Specific ===
            SecurityRule(
                id="PHP001",
                name="Register Globals Emulation",
                pattern=r'extract\s*\(\s*\$_(?:GET|POST|REQUEST)',
                vulnerability_type=VulnerabilityType.CODE_INJECTION,
                severity=Severity.CRITICAL,
                description="Extracting superglobals creates security vulnerabilities",
                cwe="CWE-621",
                owasp="A03:2021-Injection",
                fix_recommendation="Access request variables directly instead of extracting",
                fix_code=None,
                languages=['.php']
            ),
            SecurityRule(
                id="PHP002",
                name="Dangerous File Upload",
                pattern=r'move_uploaded_file\s*\([^)]*\$_FILES',
                vulnerability_type=VulnerabilityType.PATH_TRAVERSAL,
                severity=Severity.HIGH,
                description="File upload without proper validation",
                cwe="CWE-434",
                owasp="A04:2021-Insecure Design",
                fix_recommendation="Validate file type, size, and use safe filename",
                fix_code=None,
                languages=['.php'],
                confidence=0.6
            ),
            SecurityRule(
                id="PHP003",
                name="Unsafe Session Configuration",
                pattern=r'session\.cookie_httponly\s*=\s*(?:0|false|off)|session\.use_only_cookies\s*=\s*(?:0|false|off)',
                vulnerability_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                severity=Severity.MEDIUM,
                description="Insecure session configuration",
                cwe="CWE-614",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Enable secure session settings in php.ini",
                fix_code="session.cookie_httponly = 1; session.use_only_cookies = 1",
                languages=['.php', '.ini']
            ),
            
            # === CSRF ===
            SecurityRule(
                id="CSRF001",
                name="Missing CSRF Protection",
                pattern=r'@app\.route\s*\([^)]*methods\s*=\s*\[[^\]]*(?:POST|PUT|DELETE)',
                vulnerability_type=VulnerabilityType.CSRF,
                severity=Severity.MEDIUM,
                description="State-changing endpoint may be missing CSRF protection",
                cwe="CWE-352",
                owasp="A01:2021-Broken Access Control",
                fix_recommendation="Implement CSRF token validation",
                fix_code="from flask_wtf.csrf import CSRFProtect; csrf = CSRFProtect(app)",
                languages=['.py'],
                confidence=0.5
            ),
            
            # === Deserialization ===
            SecurityRule(
                id="DESER001",
                name="Unsafe JSON Parse",
                pattern=r'JSON\.parse\s*\(\s*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.INSECURE_DESERIALIZATION,
                severity=Severity.LOW,
                description="JSON parsing of user input without validation",
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                fix_recommendation="Validate JSON schema before processing",
                fix_code=None,
                languages=['.js', '.ts'],
                confidence=0.4
            ),
            SecurityRule(
                id="DESER002",
                name="Marshal/Unmarshal Unsafe",
                pattern=r'(?:Marshal|Unmarshal)\.(?:load|dump)s?\s*\(',
                vulnerability_type=VulnerabilityType.INSECURE_DESERIALIZATION,
                severity=Severity.HIGH,
                description="Unsafe deserialization may allow code execution",
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                fix_recommendation="Use JSON or validated deserialization",
                fix_code=None,
                languages=['.py', '.rb']
            ),
        ]
        
        # Compile patterns
        self.compiled_rules = []
        for rule in self.rules:
            compiled = re.compile(rule.pattern, re.IGNORECASE | re.MULTILINE)
            negative_compiled = re.compile(rule.negative_pattern, re.IGNORECASE) if rule.negative_pattern else None
            self.compiled_rules.append((rule, compiled, negative_compiled))
    
    def scan(self, source_code: str, filepath: str) -> List[Vulnerability]:
        """
        Scan source code using rule-based pattern matching.
        
        Args:
            source_code: The source code to scan
            filepath: Path to the file being scanned
            
        Returns:
            List of detected vulnerabilities
        """
        vulnerabilities = []
        file_ext = Path(filepath).suffix.lower()
        lines = source_code.split('\n')
        
        for rule, compiled, negative_compiled in self.compiled_rules:
            # Check if rule applies to this file type
            if file_ext not in rule.languages:
                continue
            
            for line_num, line in enumerate(lines, 1):
                match = compiled.search(line)
                if match:
                    # Check for false positive patterns
                    if negative_compiled and negative_compiled.search(source_code):
                        continue
                    
                    vuln = Vulnerability(
                        id=str(uuid.uuid4())[:8],
                        type=rule.vulnerability_type,
                        severity=rule.severity,
                        title=rule.name,
                        description=rule.description,
                        file=filepath,
                        line=line_num,
                        code_snippet=line.strip(),
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        fix_recommendation=rule.fix_recommendation,
                        fix_code=rule.fix_code,
                        confidence=rule.confidence,
                        references=[
                            f"https://cwe.mitre.org/data/definitions/{rule.cwe.split('-')[1]}.html"
                        ]
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def get_rules_for_language(self, language: str) -> List[SecurityRule]:
        """Get all rules applicable to a language"""
        ext_map = {
            'python': '.py',
            'javascript': '.js',
            'typescript': '.ts',
            'php': '.php',
            'java': '.java',
        }
        ext = ext_map.get(language.lower(), f'.{language}')
        return [r for r in self.rules if ext in r.languages]
    
    def add_custom_rule(self, rule: SecurityRule):
        """Add a custom rule to the engine"""
        self.rules.append(rule)
        compiled = re.compile(rule.pattern, re.IGNORECASE | re.MULTILINE)
        negative_compiled = re.compile(rule.negative_pattern, re.IGNORECASE) if rule.negative_pattern else None
        self.compiled_rules.append((rule, compiled, negative_compiled))

