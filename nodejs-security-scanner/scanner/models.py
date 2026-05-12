"""
Data Models for NodeSecScan
"""
from dataclasses import dataclass, field
from typing import List, Optional
from enum import Enum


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
    CODE_INJECTION = "Code Injection"
    PROTOTYPE_POLLUTION = "Prototype Pollution"
    OPEN_REDIRECT = "Open Redirect"
    HARDCODED_SECRET = "Hardcoded Secret"
    INSECURE_CONFIG = "Insecure Configuration"
    VULNERABLE_DEPENDENCY = "Vulnerable Dependency"
    NOSQL_INJECTION = "NoSQL Injection"


@dataclass
class DataFlowNode:
    """Represents a node in the data flow path"""
    line: int
    code: str
    file: str
    node_type: str  # source, propagation, sink


@dataclass
class Vulnerability:
    """Represents a detected vulnerability"""
    id: str
    type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    file: str
    line: int
    code_snippet: str
    cwe: str
    owasp: Optional[str] = None
    data_flow: Optional[List[DataFlowNode]] = None
    fix_recommendation: str = ""
    fix_code: Optional[str] = None
    confidence: float = 0.8


@dataclass
class DependencyVulnerability:
    """Represents a vulnerability in an npm package"""
    id: str
    package_name: str
    installed_version: str
    vulnerable_versions: str
    fixed_version: Optional[str]
    severity: Severity
    cve_id: Optional[str]
    description: str
    references: List[str] = field(default_factory=list)


@dataclass
class ScanSummary:
    """Summary of scan results"""
    total_issues: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    security_score: float
    grade: str


@dataclass
class ScanResult:
    """Complete scan results"""
    project_name: str
    files_scanned: int
    lines_of_code: int
    summary: ScanSummary
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    dependency_vulnerabilities: List[DependencyVulnerability] = field(default_factory=list)

