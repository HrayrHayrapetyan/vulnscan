"""
VulnScan Data Models
"""
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from enum import Enum
from datetime import datetime


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VulnerabilityType(str, Enum):
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting (XSS)"
    COMMAND_INJECTION = "Command Injection"
    PATH_TRAVERSAL = "Path Traversal"
    SSRF = "Server-Side Request Forgery"
    HARDCODED_SECRET = "Hardcoded Secret"
    INSECURE_DESERIALIZATION = "Insecure Deserialization"
    BROKEN_AUTH = "Broken Authentication"
    SECURITY_MISCONFIGURATION = "Security Misconfiguration"
    DEPENDENCY_VULNERABILITY = "Vulnerable Dependency"
    MISSING_SECURITY_HEADER = "Missing Security Header"
    OPEN_REDIRECT = "Open Redirect"
    CSRF = "Cross-Site Request Forgery"
    INSECURE_CRYPTO = "Insecure Cryptography"
    CODE_INJECTION = "Code Injection"
    # New types from SonarCloud-inspired analyzers
    DEAD_CODE = "Dead Code"
    CODE_DUPLICATION = "Code Duplication"
    HIGH_COMPLEXITY = "High Complexity"


class DataFlowNode(BaseModel):
    """Represents a node in the data flow path"""
    line: int
    column: int
    code: str
    file: str
    node_type: str  # source, propagation, sink


class Vulnerability(BaseModel):
    """Represents a detected vulnerability"""
    id: str
    type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    file: str
    line: int
    column: int = 0
    code_snippet: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    cvss_score: Optional[float] = None
    data_flow: Optional[List[DataFlowNode]] = None
    fix_recommendation: str
    fix_code: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    confidence: float = 0.8  # 0.0 to 1.0
    

class DependencyVulnerability(BaseModel):
    """Represents a vulnerability in a dependency"""
    id: str
    package_name: str
    installed_version: str
    vulnerable_versions: str
    fixed_version: Optional[str] = None
    severity: Severity
    cve_id: Optional[str] = None
    description: str
    references: List[str] = Field(default_factory=list)


class WebVulnerability(BaseModel):
    """Represents a web application vulnerability found via dynamic scanning"""
    id: str
    type: VulnerabilityType
    severity: Severity
    url: str
    method: str = "GET"
    parameter: Optional[str] = None
    payload: Optional[str] = None
    evidence: str
    description: str
    fix_recommendation: str
    request: Optional[str] = None
    response: Optional[str] = None


class SecurityHeader(BaseModel):
    """Represents a security header check result"""
    name: str
    present: bool
    value: Optional[str] = None
    expected: str
    severity: Severity
    description: str


class HotspotStatus(str, Enum):
    TO_REVIEW = "TO_REVIEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    SAFE = "SAFE"


class SecurityHotspot(BaseModel):
    """
    Represents a security-sensitive code location that needs human review.
    Inspired by SonarCloud's Security Hotspot concept — these are NOT confirmed
    vulnerabilities, but code patterns that *could* be vulnerable depending on context.
    """
    id: str
    title: str
    description: str
    file: str
    line: int
    code_snippet: str
    category: str  # e.g., "Cryptography", "Authentication", "File I/O"
    review_guidance: str  # What the reviewer should check
    status: HotspotStatus = HotspotStatus.TO_REVIEW
    cwe: Optional[str] = None
    confidence: float = 0.5


class ComplexityMetrics(BaseModel):
    """Complexity metrics for a single function"""
    function_name: str
    file: str
    line: int
    end_line: int
    cyclomatic: int
    cognitive: int


class CodeQualityMetrics(BaseModel):
    """Project-wide code quality metrics (SonarCloud-style)"""
    total_lines: int = 0
    total_functions: int = 0
    avg_cyclomatic: float = 0.0
    avg_cognitive: float = 0.0
    max_cyclomatic: int = 0
    max_cognitive: int = 0
    functions_above_threshold: int = 0
    duplication_percentage: float = 0.0
    dead_code_count: int = 0
    hotspot_count: int = 0


class ScanRequest(BaseModel):
    """Request to start a security scan"""
    project_path: Optional[str] = None
    github_url: Optional[str] = None
    website_url: Optional[str] = None
    scan_options: Dict[str, bool] = Field(default_factory=lambda: {
        "static_analysis": True,
        "taint_analysis": True,
        "dependency_scan": True,
        "secret_detection": True,
        "web_scan": True,
        "security_headers": True,
        "ast_analysis": True,
        "complexity_analysis": True,
        "dead_code_detection": True,
        "duplication_detection": True,
    })


class ActivityLogEntry(BaseModel):
    """A single entry in the live activity feed"""
    timestamp: str
    scanner: str  # taint_analysis, secret_scanner, rule_engine, dependency_scanner, web_scanner
    action: str
    detail: Optional[str] = None
    log_type: str = "info"  # info, finding, warning, step


class ScanProgress(BaseModel):
    """Progress update during scanning"""
    scan_id: str
    status: str  # scanning, completed, failed
    progress: float  # 0.0 to 1.0
    current_file: Optional[str] = None
    files_scanned: int = 0
    total_files: int = 0
    issues_found: int = 0
    message: str = ""
    activity_log: List[ActivityLogEntry] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Summary of scan results"""
    total_issues: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    security_score: float  # 0 to 100
    grade: str  # A, B, C, D, F


class ScanResult(BaseModel):
    """Complete scan results"""
    scan_id: str
    project_name: str
    scan_date: datetime
    duration_seconds: float
    summary: ScanSummary
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    dependency_vulnerabilities: List[DependencyVulnerability] = Field(default_factory=list)
    web_vulnerabilities: List[WebVulnerability] = Field(default_factory=list)
    security_headers: List[SecurityHeader] = Field(default_factory=list)
    security_hotspots: List[SecurityHotspot] = Field(default_factory=list)
    code_quality: Optional[CodeQualityMetrics] = None
    files_scanned: int
    lines_of_code: int

