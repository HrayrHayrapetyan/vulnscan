"""
Secret Scanner for Node.js Applications
Detects hardcoded secrets, API keys, passwords, and sensitive data
"""
import re
import math
import uuid
from typing import List
from dataclasses import dataclass
from pathlib import Path

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class SecretPattern:
    """Defines a pattern for detecting a specific type of secret"""
    name: str
    pattern: str
    severity: Severity
    description: str
    fix: str


class SecretScanner:
    """
    Scans Node.js source code for hardcoded secrets and sensitive data.
    
    Algorithm:
    1. PATTERN MATCHING: Check against 30+ known secret formats
       - npm tokens, AWS keys, GitHub tokens, Stripe keys, etc.
    2. ENTROPY ANALYSIS: Find high-randomness strings that might be secrets
       - Uses Shannon entropy to detect random-looking strings
    3. FALSE POSITIVE FILTERING: Skip comments, examples, test values
    
    This catches secrets that developers accidentally commit, like:
    - API keys hardcoded in config files
    - Database passwords in connection strings
    - Private keys embedded in source
    """
    
    def __init__(self):
        self._init_patterns()
    
    def _init_patterns(self):
        """Initialize secret detection patterns common in Node.js projects"""
        self.patterns = [
            # npm tokens
            SecretPattern(
                name="npm Token",
                pattern=r'npm_[A-Za-z0-9]{36}',
                severity=Severity.CRITICAL,
                description="npm authentication token detected",
                fix="Use environment variables: process.env.NPM_TOKEN"
            ),
            
            # AWS
            SecretPattern(
                name="AWS Access Key",
                pattern=r'AKIA[0-9A-Z]{16}',
                severity=Severity.CRITICAL,
                description="AWS Access Key ID detected",
                fix="Use AWS SDK with IAM roles or environment variables"
            ),
            SecretPattern(
                name="AWS Secret Key",
                pattern=r'(?i)aws[_\-\.]?secret[_\-\.]?(?:access[_\-\.]?)?key[\s]*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
                severity=Severity.CRITICAL,
                description="AWS Secret Access Key detected",
                fix="Use environment variables: process.env.AWS_SECRET_ACCESS_KEY"
            ),
            
            # GitHub
            SecretPattern(
                name="GitHub Personal Access Token",
                pattern=r'ghp_[A-Za-z0-9_]{36,}',
                severity=Severity.CRITICAL,
                description="GitHub Personal Access Token detected",
                fix="Use environment variables or GitHub Secrets"
            ),
            SecretPattern(
                name="GitHub OAuth Token",
                pattern=r'gho_[A-Za-z0-9_]{36,}',
                severity=Severity.CRITICAL,
                description="GitHub OAuth Token detected",
                fix="Store in environment variables"
            ),
            SecretPattern(
                name="GitHub App Token",
                pattern=r'ghu_[A-Za-z0-9_]{36,}|ghs_[A-Za-z0-9_]{36,}',
                severity=Severity.CRITICAL,
                description="GitHub App Token detected",
                fix="Use environment variables"
            ),
            
            # Slack
            SecretPattern(
                name="Slack Token",
                pattern=r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*',
                severity=Severity.HIGH,
                description="Slack API Token detected",
                fix="Use environment variables: process.env.SLACK_TOKEN"
            ),
            SecretPattern(
                name="Slack Webhook",
                pattern=r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+',
                severity=Severity.MEDIUM,
                description="Slack Webhook URL detected",
                fix="Store in environment variables"
            ),
            
            # Stripe
            SecretPattern(
                name="Stripe Secret Key",
                pattern=r'sk_live_[0-9a-zA-Z]{24,}',
                severity=Severity.CRITICAL,
                description="Stripe Live Secret Key detected",
                fix="Use environment variables: process.env.STRIPE_SECRET_KEY"
            ),
            SecretPattern(
                name="Stripe Test Key",
                pattern=r'sk_test_[0-9a-zA-Z]{24,}',
                severity=Severity.LOW,
                description="Stripe Test Secret Key detected",
                fix="Remove test keys from production code"
            ),
            SecretPattern(
                name="Stripe Publishable Key",
                pattern=r'pk_(?:live|test)_[0-9a-zA-Z]{24,}',
                severity=Severity.LOW,
                description="Stripe Publishable Key (client-side safe, but verify)",
                fix="Ensure this is only used client-side"
            ),
            
            # Google
            SecretPattern(
                name="Google API Key",
                pattern=r'AIza[0-9A-Za-z\-_]{35}',
                severity=Severity.HIGH,
                description="Google API Key detected",
                fix="Use environment variables and restrict key in Google Console"
            ),
            SecretPattern(
                name="Google OAuth Client Secret",
                pattern=r'(?i)google[_\-\.]?(?:oauth[_\-\.]?)?(?:client[_\-\.]?)?secret[\s]*[=:]\s*["\']?([A-Za-z0-9\-_]{24})["\']?',
                severity=Severity.HIGH,
                description="Google OAuth Client Secret detected",
                fix="Store in environment variables"
            ),
            
            # Firebase
            SecretPattern(
                name="Firebase API Key",
                pattern=r'(?i)firebase[_\-\.]?(?:api[_\-\.]?)?key[\s]*[=:]\s*["\']?AIza[0-9A-Za-z\-_]{35}["\']?',
                severity=Severity.HIGH,
                description="Firebase API Key detected",
                fix="Use Firebase Admin SDK with service account"
            ),
            
            # SendGrid
            SecretPattern(
                name="SendGrid API Key",
                pattern=r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',
                severity=Severity.HIGH,
                description="SendGrid API Key detected",
                fix="Use environment variables"
            ),
            
            # Twilio
            SecretPattern(
                name="Twilio API Key",
                pattern=r'SK[a-f0-9]{32}',
                severity=Severity.HIGH,
                description="Twilio API Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Twilio Auth Token",
                pattern=r'(?i)twilio[_\-\.]?auth[_\-\.]?token[\s]*[=:]\s*["\']?([a-f0-9]{32})["\']?',
                severity=Severity.HIGH,
                description="Twilio Auth Token detected",
                fix="Use environment variables"
            ),
            
            # Mailgun
            SecretPattern(
                name="Mailgun API Key",
                pattern=r'key-[a-f0-9]{32}',
                severity=Severity.HIGH,
                description="Mailgun API Key detected",
                fix="Use environment variables"
            ),
            
            # Database
            SecretPattern(
                name="MongoDB Connection String",
                pattern=r'mongodb(?:\+srv)?://[^\s<>"\']+:[^\s<>"\']+@[^\s<>"\']+',
                severity=Severity.CRITICAL,
                description="MongoDB connection string with credentials detected",
                fix="Use environment variables: process.env.MONGODB_URI"
            ),
            SecretPattern(
                name="PostgreSQL Connection String",
                pattern=r'postgres(?:ql)?://[^\s<>"\']+:[^\s<>"\']+@[^\s<>"\']+',
                severity=Severity.CRITICAL,
                description="PostgreSQL connection string with credentials detected",
                fix="Use environment variables: process.env.DATABASE_URL"
            ),
            SecretPattern(
                name="MySQL Connection String",
                pattern=r'mysql://[^\s<>"\']+:[^\s<>"\']+@[^\s<>"\']+',
                severity=Severity.CRITICAL,
                description="MySQL connection string with credentials detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Redis Connection String",
                pattern=r'redis://[^\s<>"\']+:[^\s<>"\']+@[^\s<>"\']+',
                severity=Severity.HIGH,
                description="Redis connection string with credentials detected",
                fix="Use environment variables"
            ),
            
            # Private Keys
            SecretPattern(
                name="RSA Private Key",
                pattern=r'-----BEGIN RSA PRIVATE KEY-----',
                severity=Severity.CRITICAL,
                description="RSA Private Key detected in source code",
                fix="Store private keys in secure key management, not in code"
            ),
            SecretPattern(
                name="SSH Private Key",
                pattern=r'-----BEGIN (?:DSA|EC|OPENSSH|PGP) PRIVATE KEY-----',
                severity=Severity.CRITICAL,
                description="SSH/PGP Private Key detected",
                fix="Store private keys securely, not in source code"
            ),
            
            # JWT
            SecretPattern(
                name="JWT Token",
                pattern=r'eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
                severity=Severity.MEDIUM,
                description="JWT token detected in code",
                fix="Never hardcode JWT tokens"
            ),
            SecretPattern(
                name="JWT Secret",
                pattern=r'(?i)jwt[_\-\.]?secret[\s]*[=:]\s*["\']?([^\s"\']{16,})["\']?',
                severity=Severity.CRITICAL,
                description="JWT signing secret detected",
                fix="Use environment variables: process.env.JWT_SECRET"
            ),
            
            # Generic
            SecretPattern(
                name="Generic API Key",
                pattern=r'(?i)(?:api[_\-\.]?key|apikey)[\s]*[=:]\s*["\']?([A-Za-z0-9\-_]{20,})["\']?',
                severity=Severity.HIGH,
                description="Generic API Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Generic Secret",
                pattern=r'(?i)(?:secret[_\-\.]?key|client[_\-\.]?secret|app[_\-\.]?secret)[\s]*[=:]\s*["\']?([A-Za-z0-9\-_]{16,})["\']?',
                severity=Severity.HIGH,
                description="Generic secret key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Password in Code",
                pattern=r'(?i)(?:password|passwd|pwd)[\s]*[=:]\s*["\']([^"\']{8,})["\']',
                severity=Severity.HIGH,
                description="Hardcoded password detected",
                fix="Use environment variables or secrets manager"
            ),
            SecretPattern(
                name="Bearer Token",
                pattern=r'(?i)bearer[\s]+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
                severity=Severity.HIGH,
                description="Bearer token (possibly JWT) detected",
                fix="Never hardcode authentication tokens"
            ),
        ]
        
        # Compile patterns
        self.compiled_patterns = [(p, re.compile(p.pattern)) for p in self.patterns]
    
    def scan(self, source_code: str, filepath: str) -> List[Vulnerability]:
        """
        Scan source code for hardcoded secrets.
        
        Args:
            source_code: The source code to scan
            filepath: Path to the file being scanned
            
        Returns:
            List of detected vulnerabilities
        """
        vulnerabilities = []
        
        # Only scan relevant files
        ext = Path(filepath).suffix.lower()
        if ext not in ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.json', '.env', '.yaml', '.yml']:
            return vulnerabilities
        
        # Skip certain files
        if self._should_skip_file(filepath):
            return vulnerabilities
        
        lines = source_code.split('\n')
        
        # Pattern-based detection
        for pattern_def, compiled in self.compiled_patterns:
            for line_num, line in enumerate(lines, 1):
                # Skip comments
                if self._is_comment(line):
                    continue
                
                # Skip example values
                if self._is_example_value(line):
                    continue
                
                matches = compiled.finditer(line)
                for match in matches:
                    if self._is_likely_secret(match.group(), pattern_def.name):
                        vuln = Vulnerability(
                            id=str(uuid.uuid4())[:8],
                            type=VulnerabilityType.HARDCODED_SECRET,
                            severity=pattern_def.severity,
                            title=f"Hardcoded {pattern_def.name}",
                            description=pattern_def.description,
                            file=filepath,
                            line=line_num,
                            code_snippet=self._mask_secret(line),
                            cwe="CWE-798",
                            owasp="A07:2021-Identification and Authentication Failures",
                            fix_recommendation=pattern_def.fix,
                            confidence=self._calculate_confidence(match.group(), pattern_def.name)
                        )
                        vulnerabilities.append(vuln)
        
        # Entropy-based detection for unknown secrets
        entropy_vulns = self._scan_high_entropy(source_code, filepath)
        vulnerabilities.extend(entropy_vulns)
        
        return vulnerabilities
    
    def _should_skip_file(self, filepath: str) -> bool:
        """Check if file should be skipped (minified, lock files, etc.)"""
        skip_patterns = [
            '.min.js', '.min.css', '.map',
            'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
            'node_modules', '.svg', '.png', '.jpg',
            'LICENSE', 'CHANGELOG', '__snapshots__',
            '.test.', '.spec.', '_test.', '_spec.'
        ]
        return any(p in filepath for p in skip_patterns)
    
    def _is_comment(self, line: str) -> bool:
        """Check if line is a comment"""
        stripped = line.strip()
        return stripped.startswith('//') or stripped.startswith('/*') or stripped.startswith('*')
    
    def _is_example_value(self, line: str) -> bool:
        """Check if value is likely a placeholder/example"""
        example_indicators = [
            'example', 'sample', 'test', 'demo', 'placeholder',
            'your_', 'your-', 'my_', 'my-', 'xxx', 'abc123',
            'dummy', 'mock', 'fake', 'TODO', 'FIXME', 'changeme',
            '<your', '<api', '<secret', '<password', 'INSERT_',
            'REPLACE_', 'YOUR_', 'MY_', 'ENTER_'
        ]
        line_lower = line.lower()
        return any(indicator in line_lower for indicator in example_indicators)
    
    def _is_likely_secret(self, value: str, pattern_name: str) -> bool:
        """Additional validation to confirm likely secret"""
        if len(value) < 8:
            return False
        
        # Check character variety
        unique_chars = len(set(value.replace('-', '').replace('_', '').replace('=', '')))
        if unique_chars < 4:
            return False
        
        return True
    
    def _calculate_confidence(self, value: str, pattern_name: str) -> float:
        """Calculate confidence score for the detection"""
        base_confidence = 0.7
        
        # Higher confidence for specific patterns
        high_confidence = ['AWS', 'GitHub', 'RSA', 'SSH', 'Stripe', 'MongoDB', 'PostgreSQL']
        if any(hc in pattern_name for hc in high_confidence):
            base_confidence = 0.95
        
        # Increase for longer secrets
        if len(value) > 30:
            base_confidence = min(1.0, base_confidence + 0.1)
        
        # Increase for high entropy
        entropy = self._calculate_entropy(value)
        if entropy > 4.5:
            base_confidence = min(1.0, base_confidence + 0.1)
        
        return round(base_confidence, 2)
    
    def _calculate_entropy(self, data: str) -> float:
        """
        Calculate Shannon entropy of a string.
        Higher entropy = more random = more likely to be a secret.
        
        Formula: H = -Σ(p(x) * log2(p(x)))
        """
        if not data:
            return 0
        
        freq = {}
        for char in data:
            freq[char] = freq.get(char, 0) + 1
        
        entropy = 0
        for count in freq.values():
            p = count / len(data)
            entropy -= p * math.log2(p)
        
        return entropy
    
    def _scan_high_entropy(self, source_code: str, filepath: str) -> List[Vulnerability]:
        """
        Scan for high entropy strings that might be unknown secrets.
        Uses Shannon entropy to detect random-looking strings.
        """
        vulnerabilities = []
        lines = source_code.split('\n')
        
        # Pattern for long strings in quotes
        string_pattern = re.compile(r'["\']([A-Za-z0-9+/=\-_]{32,})["\']')
        
        for line_num, line in enumerate(lines, 1):
            if self._is_comment(line) or self._is_example_value(line):
                continue
            
            matches = string_pattern.finditer(line)
            for match in matches:
                value = match.group(1)
                entropy = self._calculate_entropy(value)
                
                # High entropy threshold
                if entropy > 5.0 and len(value) >= 32:
                    if not self._is_known_hash(value) and '/' not in value:
                        vuln = Vulnerability(
                            id=str(uuid.uuid4())[:8],
                            type=VulnerabilityType.HARDCODED_SECRET,
                            severity=Severity.MEDIUM,
                            title="High Entropy String (Possible Secret)",
                            description=f"High entropy string detected (entropy: {entropy:.2f}). "
                                       f"This may be a hardcoded secret or token.",
                            file=filepath,
                            line=line_num,
                            code_snippet=self._mask_secret(line),
                            cwe="CWE-798",
                            fix_recommendation="If this is a secret, move it to environment variables",
                            confidence=0.5
                        )
                        vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _is_known_hash(self, value: str) -> bool:
        """Check if value looks like a known hash format"""
        hash_lengths = [32, 40, 64, 128]  # MD5, SHA1, SHA256, SHA512
        
        if len(value) in hash_lengths:
            if all(c in '0123456789abcdefABCDEF' for c in value):
                return True
        
        return False
    
    def _mask_secret(self, line: str) -> str:
        """Mask potential secrets for safe display"""
        return re.sub(
            r'(["\'])([A-Za-z0-9\-_+/=]{8,})(["\'])',
            r'\1***MASKED***\3',
            line
        )

