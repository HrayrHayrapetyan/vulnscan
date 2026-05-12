"""
Node.js Security Rule Engine
Pattern-based static analysis for detecting security misconfigurations
"""
import re
import uuid
from typing import List, Optional
from dataclasses import dataclass
from pathlib import Path

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class SecurityRule:
    """
    Defines a security rule for pattern-based detection.
    
    Attributes:
        id: Unique rule identifier (e.g., "NODE001")
        name: Human-readable rule name
        pattern: Regex pattern to detect the issue
        vulnerability_type: Category of vulnerability
        severity: Risk level
        description: Detailed explanation of the issue
        cwe: Common Weakness Enumeration ID
        owasp: OWASP Top 10 category (if applicable)
        fix_recommendation: How to fix the issue
        fix_code: Example of fixed code
        negative_pattern: Pattern that indicates false positive
        confidence: How confident we are (0.0-1.0)
    """
    id: str
    name: str
    pattern: str
    vulnerability_type: VulnerabilityType
    severity: Severity
    description: str
    cwe: str
    owasp: Optional[str]
    fix_recommendation: str
    fix_code: Optional[str] = None
    negative_pattern: Optional[str] = None
    confidence: float = 0.8


class NodeJSRuleEngine:
    """
    Pattern-based static analysis engine for Node.js applications.
    
    Algorithm:
    1. Load predefined security rules (patterns known to be dangerous)
    2. For each file, check each rule's pattern against the code
    3. If pattern matches and no negative pattern (false positive indicator):
       - Report the vulnerability with location and fix recommendation
    
    This catches issues that don't require data flow analysis, like:
    - Insecure configurations
    - Dangerous function usage
    - Missing security middleware
    - Weak cryptography
    """
    
    def __init__(self):
        self._init_rules()
    
    def _init_rules(self):
        """Initialize Node.js-specific security rules"""
        self.rules = [
            # ===== PROTOTYPE POLLUTION =====
            SecurityRule(
                id="NODE001",
                name="Potential Prototype Pollution",
                pattern=r'Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
                severity=Severity.HIGH,
                description="Object.assign with user input can lead to prototype pollution, "
                           "allowing attackers to inject properties into Object.prototype",
                cwe="CWE-1321",
                owasp="A03:2021-Injection",
                fix_recommendation="Validate object keys or use a safe merge function",
                fix_code="const safeObj = JSON.parse(JSON.stringify(userInput))"
            ),
            SecurityRule(
                id="NODE002",
                name="Lodash Merge Prototype Pollution",
                pattern=r'_\.merge\s*\([^,]+,\s*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
                severity=Severity.HIGH,
                description="lodash merge() with user input can cause prototype pollution",
                cwe="CWE-1321",
                owasp="A03:2021-Injection",
                fix_recommendation="Upgrade lodash and validate input keys"
            ),
            SecurityRule(
                id="NODE003",
                name="Spread Operator with User Input",
                pattern=r'\{\s*\.\.\.(?:req|request)\.',
                vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
                severity=Severity.MEDIUM,
                description="Spreading user input directly into objects can be dangerous",
                cwe="CWE-1321",
                owasp="A03:2021-Injection",
                fix_recommendation="Whitelist allowed properties instead of spreading all",
                confidence=0.6
            ),
            
            # ===== EXPRESS SECURITY =====
            SecurityRule(
                id="NODE010",
                name="Express Without Helmet",
                pattern=r'express\s*\(\s*\)|const\s+app\s*=\s*express\s*\(\s*\)',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="Express app may be missing security headers. "
                           "Use helmet middleware to set secure HTTP headers.",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Install and use helmet: app.use(helmet())",
                fix_code="const helmet = require('helmet');\napp.use(helmet());",
                negative_pattern=r'helmet',
                confidence=0.5
            ),
            SecurityRule(
                id="NODE011",
                name="Insecure Cookie Configuration",
                pattern=r'(?:res\.cookie|cookie)\s*\([^)]*secure\s*:\s*false',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="Cookie has secure flag disabled, allowing transmission over HTTP",
                cwe="CWE-614",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Set secure: true for cookies in production",
                fix_code="res.cookie('session', token, { secure: true, httpOnly: true, sameSite: 'strict' })"
            ),
            SecurityRule(
                id="NODE012",
                name="Cookie Missing httpOnly",
                pattern=r'(?:res\.cookie|cookie)\s*\([^)]*httpOnly\s*:\s*false',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="Cookie has httpOnly disabled, allowing JavaScript access (XSS risk)",
                cwe="CWE-1004",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Set httpOnly: true to prevent JavaScript access",
                fix_code="res.cookie('session', token, { httpOnly: true })"
            ),
            SecurityRule(
                id="NODE013",
                name="CORS Allow All Origins",
                pattern=r'cors\s*\(\s*\)|origin\s*:\s*["\']?\*["\']?|Access-Control-Allow-Origin.*\*',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="CORS configured to allow all origins, which may expose API to unauthorized sites",
                cwe="CWE-942",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Specify allowed origins explicitly",
                fix_code="app.use(cors({ origin: ['https://trusted-site.com'] }))"
            ),
            SecurityRule(
                id="NODE014",
                name="Disabled X-Powered-By",
                pattern=r'app\.disable\s*\(\s*["\']x-powered-by["\']\s*\)',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.INFO,
                description="Good: X-Powered-By header is disabled (reduces fingerprinting)",
                cwe="CWE-200",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="This is actually good practice!",
                confidence=0.0  # Don't report as vuln
            ),
            
            # ===== CRYPTOGRAPHY =====
            SecurityRule(
                id="NODE020",
                name="Weak Hash Algorithm (MD5)",
                pattern=r'createHash\s*\(\s*["\']md5["\']',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="MD5 is cryptographically broken and should not be used for security",
                cwe="CWE-328",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use SHA-256 or better",
                fix_code="crypto.createHash('sha256')"
            ),
            SecurityRule(
                id="NODE021",
                name="Weak Hash Algorithm (SHA1)",
                pattern=r'createHash\s*\(\s*["\']sha1["\']',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="SHA1 is deprecated for security use due to collision attacks",
                cwe="CWE-328",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use SHA-256 or better",
                fix_code="crypto.createHash('sha256')"
            ),
            SecurityRule(
                id="NODE022",
                name="Hardcoded Encryption Key",
                pattern=r'createCipher(?:iv)?\s*\([^,]+,\s*["\'][^"\']{8,}["\']',
                vulnerability_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.CRITICAL,
                description="Encryption key is hardcoded in source code",
                cwe="CWE-321",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Load encryption keys from environment variables or key management service"
            ),
            SecurityRule(
                id="NODE023",
                name="Insecure Random for Security",
                pattern=r'Math\.random\s*\(\s*\)',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.MEDIUM,
                description="Math.random() is not cryptographically secure",
                cwe="CWE-338",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use crypto.randomBytes() for security-sensitive randomness",
                fix_code="crypto.randomBytes(32).toString('hex')",
                negative_pattern=r'test|mock|seed|example',
                confidence=0.6
            ),
            
            # ===== AUTHENTICATION =====
            SecurityRule(
                id="NODE030",
                name="JWT Without Verification",
                pattern=r'jwt\.decode\s*\([^)]+\)|verify\s*:\s*false',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.CRITICAL,
                description="JWT decoded without signature verification, accepting forged tokens",
                cwe="CWE-347",
                owasp="A07:2021-Identification and Authentication Failures",
                fix_recommendation="Always verify JWT signatures",
                fix_code="jwt.verify(token, secretKey, { algorithms: ['HS256'] })"
            ),
            SecurityRule(
                id="NODE031",
                name="Hardcoded JWT Secret",
                pattern=r'jwt\.sign\s*\([^,]+,\s*["\'][^"\']{8,}["\']',
                vulnerability_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.CRITICAL,
                description="JWT secret is hardcoded in source code",
                cwe="CWE-798",
                owasp="A07:2021-Identification and Authentication Failures",
                fix_recommendation="Load JWT secret from environment variables",
                fix_code="jwt.sign(payload, process.env.JWT_SECRET)"
            ),
            SecurityRule(
                id="NODE032",
                name="Weak JWT Algorithm",
                pattern=r'algorithm\s*:\s*["\'](?:none|HS256)["\']',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.HIGH,
                description="Weak or no JWT algorithm specified",
                cwe="CWE-327",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use strong algorithms like RS256 or ES256",
                fix_code="{ algorithm: 'RS256' }",
                confidence=0.7
            ),
            
            # ===== SSL/TLS =====
            SecurityRule(
                id="NODE040",
                name="SSL Certificate Verification Disabled",
                pattern=r'rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED.*0',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.HIGH,
                description="SSL/TLS certificate verification is disabled, allowing MITM attacks",
                cwe="CWE-295",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Enable certificate verification in production",
                fix_code="{ rejectUnauthorized: true }"
            ),
            SecurityRule(
                id="NODE041",
                name="Insecure HTTP Usage",
                pattern=r'http\.createServer|require\s*\(\s*["\']http["\']\s*\)\.createServer',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.LOW,
                description="Using HTTP instead of HTTPS (unencrypted traffic)",
                cwe="CWE-319",
                owasp="A02:2021-Cryptographic Failures",
                fix_recommendation="Use HTTPS in production",
                fix_code="https.createServer(options, app)",
                negative_pattern=r'localhost|127\.0\.0\.1|test|dev',
                confidence=0.4
            ),
            
            # ===== RATE LIMITING & DDOS =====
            SecurityRule(
                id="NODE050",
                name="Missing Rate Limiting",
                pattern=r'app\.(?:get|post|put|delete|patch)\s*\(\s*["\']/',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.LOW,
                description="API endpoints may lack rate limiting, vulnerable to DoS/brute force",
                cwe="CWE-770",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Implement rate limiting with express-rate-limit",
                fix_code="const rateLimit = require('express-rate-limit');\n"
                        "app.use(rateLimit({ windowMs: 15*60*1000, max: 100 }));",
                negative_pattern=r'rateLimit|rate-limit|express-rate-limit',
                confidence=0.3
            ),
            
            # ===== ERROR HANDLING =====
            SecurityRule(
                id="NODE060",
                name="Verbose Error in Production",
                pattern=r'err\.stack|error\.stack|console\.error\s*\(\s*err\s*\)',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.LOW,
                description="Stack traces may be exposed to users, leaking implementation details",
                cwe="CWE-209",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Use generic error messages in production, log details server-side",
                confidence=0.4
            ),
            
            # ===== NOSQL =====
            SecurityRule(
                id="NODE070",
                name="MongoDB Injection via $where",
                pattern=r'\$where\s*:',
                vulnerability_type=VulnerabilityType.NOSQL_INJECTION,
                severity=Severity.CRITICAL,
                description="$where operator executes JavaScript, vulnerable to injection",
                cwe="CWE-943",
                owasp="A03:2021-Injection",
                fix_recommendation="Avoid $where, use standard MongoDB query operators"
            ),
            SecurityRule(
                id="NODE071",
                name="MongoDB Query from User Input",
                pattern=r'\.find\s*\(\s*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.NOSQL_INJECTION,
                severity=Severity.HIGH,
                description="MongoDB query built directly from user input",
                cwe="CWE-943",
                owasp="A03:2021-Injection",
                fix_recommendation="Validate and sanitize query parameters",
                fix_code="const query = { field: sanitize(req.body.field) };"
            ),
            
            # ===== FILE OPERATIONS =====
            SecurityRule(
                id="NODE080",
                name="Unsafe File Deletion",
                pattern=r'fs\.(?:unlink|rmdir|rm)\s*\([^)]*(?:req|request)\.',
                vulnerability_type=VulnerabilityType.PATH_TRAVERSAL,
                severity=Severity.HIGH,
                description="File deletion with user-controlled path",
                cwe="CWE-22",
                owasp="A01:2021-Broken Access Control",
                fix_recommendation="Validate paths and use allowlist approach"
            ),
            
            # ===== DEBUGGING =====
            SecurityRule(
                id="NODE090",
                name="Debugger Statement",
                pattern=r'\bdebugger\b',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.LOW,
                description="Debugger statement left in code",
                cwe="CWE-489",
                owasp="A05:2021-Security Misconfiguration",
                fix_recommendation="Remove debugger statements before production"
            ),
            SecurityRule(
                id="NODE091",
                name="Console.log in Production",
                pattern=r'console\.log\s*\(',
                vulnerability_type=VulnerabilityType.INSECURE_CONFIG,
                severity=Severity.INFO,
                description="Console.log statements may leak sensitive data",
                cwe="CWE-532",
                owasp="A09:2021-Security Logging and Monitoring Failures",
                fix_recommendation="Use proper logging library with log levels",
                confidence=0.2
            ),
        ]
        
        # Compile patterns
        self.compiled_rules = []
        for rule in self.rules:
            if rule.confidence > 0:  # Skip rules with 0 confidence
                compiled = re.compile(rule.pattern, re.IGNORECASE | re.MULTILINE)
                negative = re.compile(rule.negative_pattern, re.IGNORECASE) if rule.negative_pattern else None
                self.compiled_rules.append((rule, compiled, negative))
    
    def scan(self, source_code: str, filepath: str) -> List[Vulnerability]:
        """
        Scan source code using rule-based pattern matching.
        
        Args:
            source_code: The JavaScript/TypeScript source code
            filepath: Path to the file being scanned
            
        Returns:
            List of detected vulnerabilities
        """
        vulnerabilities = []
        
        # Only scan JS/TS files
        ext = Path(filepath).suffix.lower()
        if ext not in ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']:
            return vulnerabilities
        
        lines = source_code.split('\n')
        
        for rule, compiled, negative in self.compiled_rules:
            # Check if negative pattern matches entire file (false positive)
            if negative and negative.search(source_code):
                continue
            
            for line_num, line in enumerate(lines, 1):
                if compiled.search(line):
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
                        confidence=rule.confidence
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def get_all_rules(self) -> List[SecurityRule]:
        """Get all security rules for documentation/reference"""
        return self.rules

