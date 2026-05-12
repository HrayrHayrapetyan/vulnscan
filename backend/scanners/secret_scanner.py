"""
Secret Scanner
Detects hardcoded secrets, API keys, passwords, and sensitive data
"""
import re
import uuid
from typing import List, Tuple
from dataclasses import dataclass

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class SecretPattern:
    """Defines a pattern for detecting secrets"""
    name: str
    pattern: str
    severity: Severity
    description: str
    fix: str


class SecretScanner:
    """
    Scans source code for hardcoded secrets and sensitive data.
    Uses pattern matching and entropy analysis.
    """
    
    def __init__(self):
        self._init_patterns()
    
    def _init_patterns(self):
        """Initialize secret detection patterns"""
        self.patterns = [
            # API Keys
            SecretPattern(
                name="AWS Access Key",
                pattern=r'AKIA[0-9A-Z]{16}',
                severity=Severity.CRITICAL,
                description="AWS Access Key ID detected",
                fix="Use environment variables or AWS Secrets Manager"
            ),
            SecretPattern(
                name="AWS Secret Key",
                pattern=r'(?i)aws[_\-\.]?secret[_\-\.]?(?:access[_\-\.]?)?key[\s]*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
                severity=Severity.CRITICAL,
                description="AWS Secret Access Key detected",
                fix="Use environment variables or AWS Secrets Manager"
            ),
            SecretPattern(
                name="Google API Key",
                pattern=r'AIza[0-9A-Za-z\-_]{35}',
                severity=Severity.HIGH,
                description="Google API Key detected",
                fix="Use environment variables or Google Secret Manager"
            ),
            SecretPattern(
                name="GitHub Token",
                pattern=r'gh[pousr]_[A-Za-z0-9_]{36,}',
                severity=Severity.CRITICAL,
                description="GitHub Personal Access Token detected",
                fix="Use environment variables or GitHub Secrets"
            ),
            SecretPattern(
                name="GitHub OAuth",
                pattern=r'gho_[A-Za-z0-9_]{36,}',
                severity=Severity.CRITICAL,
                description="GitHub OAuth Token detected",
                fix="Use environment variables or secure token storage"
            ),
            SecretPattern(
                name="Slack Token",
                pattern=r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*',
                severity=Severity.HIGH,
                description="Slack API Token detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Slack Webhook",
                pattern=r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+',
                severity=Severity.MEDIUM,
                description="Slack Webhook URL detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Stripe API Key",
                pattern=r'sk_live_[0-9a-zA-Z]{24,}',
                severity=Severity.CRITICAL,
                description="Stripe Live Secret Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Stripe Test Key",
                pattern=r'sk_test_[0-9a-zA-Z]{24,}',
                severity=Severity.LOW,
                description="Stripe Test Secret Key detected",
                fix="Remove test keys from production code"
            ),
            SecretPattern(
                name="Twilio API Key",
                pattern=r'SK[a-f0-9]{32}',
                severity=Severity.HIGH,
                description="Twilio API Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="SendGrid API Key",
                pattern=r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',
                severity=Severity.HIGH,
                description="SendGrid API Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Mailchimp API Key",
                pattern=r'[a-f0-9]{32}-us[0-9]{1,2}',
                severity=Severity.HIGH,
                description="Mailchimp API Key detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Firebase API Key",
                pattern=r'AIza[0-9A-Za-z\-_]{35}',
                severity=Severity.HIGH,
                description="Firebase API Key detected",
                fix="Restrict API key in Firebase Console"
            ),
            SecretPattern(
                name="Square Access Token",
                pattern=r'sq0atp-[0-9A-Za-z\-_]{22}',
                severity=Severity.HIGH,
                description="Square Access Token detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Square OAuth Secret",
                pattern=r'sq0csp-[0-9A-Za-z\-_]{43}',
                severity=Severity.CRITICAL,
                description="Square OAuth Secret detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="PayPal/Braintree Token",
                pattern=r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}',
                severity=Severity.CRITICAL,
                description="PayPal/Braintree Access Token detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="Heroku API Key",
                pattern=r'(?i)heroku[_\-\.]?api[_\-\.]?key[\s]*[=:]\s*["\']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["\']?',
                severity=Severity.HIGH,
                description="Heroku API Key detected",
                fix="Use environment variables"
            ),
            
            # Private Keys
            SecretPattern(
                name="RSA Private Key",
                pattern=r'-----BEGIN RSA PRIVATE KEY-----',
                severity=Severity.CRITICAL,
                description="RSA Private Key detected",
                fix="Store private keys in secure key management systems"
            ),
            SecretPattern(
                name="SSH Private Key",
                pattern=r'-----BEGIN (?:DSA|EC|OPENSSH|PGP) PRIVATE KEY-----',
                severity=Severity.CRITICAL,
                description="SSH/PGP Private Key detected",
                fix="Store private keys in secure key management systems"
            ),
            SecretPattern(
                name="PEM Certificate",
                pattern=r'-----BEGIN CERTIFICATE-----',
                severity=Severity.MEDIUM,
                description="PEM Certificate detected in code",
                fix="Store certificates in secure configuration"
            ),
            
            # Database Credentials
            SecretPattern(
                name="Database Connection String",
                pattern=r'(?i)(?:mongodb|postgres|mysql|redis|amqp):\/\/[^\s<>"\']+:[^\s<>"\']+@[^\s<>"\']+',
                severity=Severity.CRITICAL,
                description="Database connection string with credentials detected",
                fix="Use environment variables for connection strings"
            ),
            SecretPattern(
                name="MySQL Password",
                pattern=r'(?i)mysql[_\-\.]?(?:pass(?:word)?|pwd)[\s]*[=:]\s*["\']?[^\s"\']{8,}["\']?',
                severity=Severity.CRITICAL,
                description="MySQL password detected",
                fix="Use environment variables"
            ),
            SecretPattern(
                name="PostgreSQL Password",
                pattern=r'(?i)(?:postgres|pg)[_\-\.]?(?:pass(?:word)?|pwd)[\s]*[=:]\s*["\']?[^\s"\']{8,}["\']?',
                severity=Severity.CRITICAL,
                description="PostgreSQL password detected",
                fix="Use environment variables"
            ),
            
            # Generic Secrets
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
                name="Generic Password",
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
            SecretPattern(
                name="Basic Auth",
                pattern=r'(?i)basic[\s]+[A-Za-z0-9+/=]{20,}',
                severity=Severity.HIGH,
                description="Basic authentication credentials detected",
                fix="Use secure authentication methods"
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
                fix="Use environment variables for JWT secrets"
            ),
            
            # Cloud Provider Credentials
            SecretPattern(
                name="Azure Client Secret",
                pattern=r'(?i)azure[_\-\.]?(?:client[_\-\.]?)?secret[\s]*[=:]\s*["\']?([A-Za-z0-9\-_~.]{34,})["\']?',
                severity=Severity.CRITICAL,
                description="Azure Client Secret detected",
                fix="Use Azure Key Vault"
            ),
            SecretPattern(
                name="GCP Service Account",
                pattern=r'"type":\s*"service_account"',
                severity=Severity.CRITICAL,
                description="GCP Service Account JSON detected",
                fix="Use GCP Secret Manager"
            ),
            
            # OAuth Credentials
            SecretPattern(
                name="OAuth Client Secret",
                pattern=r'(?i)(?:client[_\-\.]?secret|oauth[_\-\.]?secret)[\s]*[=:]\s*["\']?([A-Za-z0-9\-_]{20,})["\']?',
                severity=Severity.HIGH,
                description="OAuth Client Secret detected",
                fix="Use environment variables"
            ),
        ]
        
        # Compile all patterns
        self.compiled_patterns = [
            (p, re.compile(p.pattern)) for p in self.patterns
        ]
    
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
        lines = source_code.split('\n')
        
        # Skip common false positive files
        if self._should_skip_file(filepath):
            return vulnerabilities
        
        for pattern_def, compiled in self.compiled_patterns:
            for line_num, line in enumerate(lines, 1):
                # Skip comments
                if self._is_comment(line, filepath):
                    continue
                
                # Skip example/test values
                if self._is_example_value(line):
                    continue
                
                matches = compiled.finditer(line)
                for match in matches:
                    # Additional validation to reduce false positives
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
                            confidence=self._calculate_confidence(match.group(), pattern_def.name),
                            references=[
                                "https://cwe.mitre.org/data/definitions/798.html",
                                "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"
                            ]
                        )
                        vulnerabilities.append(vuln)
        
        # Check for high entropy strings (potential secrets)
        entropy_vulns = self._scan_high_entropy(source_code, filepath)
        vulnerabilities.extend(entropy_vulns)
        
        return vulnerabilities
    
    def _should_skip_file(self, filepath: str) -> bool:
        """Check if file should be skipped"""
        skip_patterns = [
            '.min.js', '.min.css', '.map',
            'package-lock.json', 'yarn.lock', 'poetry.lock',
            '.svg', '.png', '.jpg', '.gif',
            'LICENSE', 'CHANGELOG',
            '__snapshots__', '.test.', '.spec.',
        ]
        return any(p in filepath for p in skip_patterns)
    
    def _is_comment(self, line: str, filepath: str) -> bool:
        """Check if line is a comment"""
        stripped = line.strip()
        
        if filepath.endswith('.py'):
            return stripped.startswith('#') or stripped.startswith('"""') or stripped.startswith("'''")
        elif filepath.endswith(('.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.cs')):
            return stripped.startswith('//') or stripped.startswith('/*') or stripped.startswith('*')
        elif filepath.endswith('.php'):
            return stripped.startswith('//') or stripped.startswith('#') or stripped.startswith('/*')
        
        return False
    
    def _is_example_value(self, line: str) -> bool:
        """Check if the value is likely an example/placeholder"""
        example_indicators = [
            'example', 'sample', 'test', 'demo', 'placeholder',
            'your_', 'my_', 'xxx', 'abc', '123', 'fake',
            'dummy', 'mock', 'TODO', 'FIXME', 'changeme',
            '<your', '<api', '<secret', '<password',
            'INSERT_', 'REPLACE_', 'YOUR_'
        ]
        line_lower = line.lower()
        return any(indicator in line_lower for indicator in example_indicators)
    
    def _is_likely_secret(self, value: str, pattern_name: str) -> bool:
        """Additional validation to confirm likely secret"""
        # Very short matches are likely false positives
        if len(value) < 10:
            return False
        
        # All same character is not a secret
        if len(set(value.replace('-', '').replace('_', ''))) < 4:
            return False
        
        return True
    
    def _calculate_confidence(self, value: str, pattern_name: str) -> float:
        """Calculate confidence score for the detection"""
        base_confidence = 0.7
        
        # Higher confidence for specific patterns
        high_confidence_patterns = [
            'AWS Access Key', 'AWS Secret Key', 'GitHub Token',
            'RSA Private Key', 'SSH Private Key', 'Stripe API Key'
        ]
        if pattern_name in high_confidence_patterns:
            base_confidence = 0.95
        
        # Increase confidence for longer secrets
        if len(value) > 30:
            base_confidence = min(1.0, base_confidence + 0.1)
        
        # Increase confidence for high entropy
        entropy = self._calculate_entropy(value)
        if entropy > 4.5:
            base_confidence = min(1.0, base_confidence + 0.1)
        
        return round(base_confidence, 2)
    
    def _calculate_entropy(self, data: str) -> float:
        """Calculate Shannon entropy of a string"""
        import math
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
        """Scan for high entropy strings that might be secrets"""
        vulnerabilities = []
        lines = source_code.split('\n')
        
        # Pattern to match string assignments
        string_pattern = re.compile(r'["\']([A-Za-z0-9+/=\-_]{32,})["\']')
        
        for line_num, line in enumerate(lines, 1):
            if self._is_comment(line, filepath) or self._is_example_value(line):
                continue
            
            matches = string_pattern.finditer(line)
            for match in matches:
                value = match.group(1)
                entropy = self._calculate_entropy(value)
                
                # High entropy strings (> 5.0) are suspicious
                if entropy > 5.0 and len(value) >= 32:
                    # Skip if it looks like a hash or encoded data path
                    if not self._looks_like_hash_or_path(value):
                        vuln = Vulnerability(
                            id=str(uuid.uuid4())[:8],
                            type=VulnerabilityType.HARDCODED_SECRET,
                            severity=Severity.MEDIUM,
                            title="High Entropy String (Possible Secret)",
                            description=f"High entropy string detected (entropy: {entropy:.2f}). This may be a hardcoded secret.",
                            file=filepath,
                            line=line_num,
                            code_snippet=self._mask_secret(line),
                            cwe="CWE-798",
                            fix_recommendation="If this is a secret, move it to environment variables",
                            confidence=0.5,
                            references=["https://cwe.mitre.org/data/definitions/798.html"]
                        )
                        vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _looks_like_hash_or_path(self, value: str) -> bool:
        """Check if value looks like a hash or file path"""
        # Common hash lengths
        hash_lengths = [32, 40, 64, 128]  # MD5, SHA1, SHA256, SHA512
        
        # If it's hex and a common hash length, probably a hash
        if len(value) in hash_lengths and all(c in '0123456789abcdefABCDEF' for c in value):
            return True
        
        # If it contains path separators
        if '/' in value or '\\' in value:
            return True
        
        return False
    
    def _mask_secret(self, line: str) -> str:
        """Mask potential secrets in the line for safe display"""
        # Mask anything that looks like a secret value
        masked = re.sub(
            r'(["\'])([A-Za-z0-9\-_+/=]{8,})(["\'])',
            r'\1***MASKED***\3',
            line
        )
        return masked

