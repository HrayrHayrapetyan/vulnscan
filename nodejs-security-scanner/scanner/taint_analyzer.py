"""
Taint Analysis Engine for Node.js/Express Applications
Tracks data flow from untrusted sources to dangerous sinks
"""
import re
import uuid
from typing import List, Dict, Optional
from dataclasses import dataclass, field

from models import Vulnerability, DataFlowNode, Severity, VulnerabilityType


@dataclass
class TaintedVariable:
    """Represents a variable carrying tainted (untrusted) data"""
    name: str
    source: str
    source_line: int
    source_file: str
    taint_type: str
    propagation_path: List[DataFlowNode] = field(default_factory=list)


@dataclass
class Source:
    """Represents a source of untrusted data in Node.js"""
    pattern: str
    description: str
    taint_type: str


@dataclass
class Sink:
    """Represents a dangerous function (sink) in Node.js"""
    pattern: str
    vulnerability_type: VulnerabilityType
    severity: Severity
    description: str
    cwe: str
    fix: str


@dataclass
class Sanitizer:
    """Represents a sanitization function"""
    pattern: str
    sanitizes: List[str]


class NodeJSTaintAnalyzer:
    """
    Performs taint analysis on Node.js/Express source code.
    Tracks data flow from sources (user input) to sinks (dangerous functions).
    
    Algorithm:
    1. Identify SOURCES - where untrusted data enters (req.body, req.query, etc.)
    2. Track PROPAGATION - how tainted data flows through variables
    3. Detect SINKS - dangerous operations (SQL queries, exec, etc.)
    4. Check SANITIZERS - functions that clean the data
    5. Report vulnerabilities where tainted data reaches sinks unsanitized
    """
    
    def __init__(self):
        self._init_sources()
        self._init_sinks()
        self._init_sanitizers()
    
    def _init_sources(self):
        """Initialize known sources of untrusted data in Node.js/Express"""
        self.sources = [
            # Express.js request properties
            Source(r'req\.query', 'Express URL query parameters (?foo=bar)', 'user_input'),
            Source(r'req\.body', 'Express request body (POST data)', 'user_input'),
            Source(r'req\.params', 'Express URL path parameters (/:id)', 'user_input'),
            Source(r'req\.cookies', 'Express cookies', 'user_input'),
            Source(r'req\.headers', 'Express HTTP headers', 'user_input'),
            Source(r'req\.files', 'Express file uploads', 'file_input'),
            Source(r'req\.file', 'Express single file upload (multer)', 'file_input'),
            Source(r'req\.get\s*\(', 'Express header getter', 'user_input'),
            
            # Koa.js
            Source(r'ctx\.query', 'Koa query parameters', 'user_input'),
            Source(r'ctx\.request\.body', 'Koa request body', 'user_input'),
            Source(r'ctx\.params', 'Koa URL parameters', 'user_input'),
            Source(r'ctx\.cookies\.get', 'Koa cookies', 'user_input'),
            
            # Fastify
            Source(r'request\.query', 'Fastify query parameters', 'user_input'),
            Source(r'request\.body', 'Fastify request body', 'user_input'),
            Source(r'request\.params', 'Fastify URL parameters', 'user_input'),
            
            # Node.js core
            Source(r'process\.env', 'Environment variables', 'env_var'),
            Source(r'process\.argv', 'Command line arguments', 'cli_input'),
            
            # Browser-side (if analyzing client JS)
            Source(r'window\.location', 'Browser URL', 'user_input'),
            Source(r'document\.URL', 'Document URL', 'user_input'),
            Source(r'document\.location', 'Document location', 'user_input'),
            Source(r'document\.referrer', 'Document referrer', 'user_input'),
            Source(r'localStorage\.getItem', 'Local storage', 'storage_input'),
            Source(r'sessionStorage\.getItem', 'Session storage', 'storage_input'),
            Source(r'document\.cookie', 'Document cookies', 'user_input'),
            
            # URL parsing
            Source(r'url\.parse\s*\(', 'URL parsing', 'user_input'),
            Source(r'new\s+URL\s*\(', 'URL constructor', 'user_input'),
            Source(r'URLSearchParams', 'URL search params', 'user_input'),
        ]
    
    def _init_sinks(self):
        """Initialize dangerous sinks in Node.js"""
        self.sinks = [
            # SQL Injection
            Sink(r'\.query\s*\(\s*[`"\'].*\$\{', VulnerabilityType.SQL_INJECTION,
                 Severity.CRITICAL, 'SQL query with template literal interpolation',
                 'CWE-89', 'Use parameterized queries with placeholders'),
            Sink(r'\.query\s*\(\s*["\'].*\+', VulnerabilityType.SQL_INJECTION,
                 Severity.CRITICAL, 'SQL query with string concatenation',
                 'CWE-89', 'Use parameterized queries: db.query("SELECT * FROM users WHERE id = ?", [userId])'),
            Sink(r'\$queryRaw', VulnerabilityType.SQL_INJECTION,
                 Severity.HIGH, 'Prisma raw SQL query',
                 'CWE-89', 'Use Prisma ORM methods or $queryRaw with template literals'),
            Sink(r'sequelize\.query\s*\(', VulnerabilityType.SQL_INJECTION,
                 Severity.HIGH, 'Sequelize raw query',
                 'CWE-89', 'Use Sequelize model methods or replacements parameter'),
            Sink(r'knex\.raw\s*\(', VulnerabilityType.SQL_INJECTION,
                 Severity.HIGH, 'Knex raw SQL',
                 'CWE-89', 'Use Knex query builder methods'),
            
            # NoSQL Injection (MongoDB)
            Sink(r'\.find\s*\(\s*\{.*\$where', VulnerabilityType.NOSQL_INJECTION,
                 Severity.CRITICAL, 'MongoDB $where operator with user input',
                 'CWE-943', 'Avoid $where, use standard query operators'),
            Sink(r'\.find\s*\(\s*\{[^}]*\$regex', VulnerabilityType.NOSQL_INJECTION,
                 Severity.HIGH, 'MongoDB $regex with user input',
                 'CWE-943', 'Sanitize regex input or use literal matching'),
            Sink(r'\.aggregate\s*\(', VulnerabilityType.NOSQL_INJECTION,
                 Severity.MEDIUM, 'MongoDB aggregation pipeline',
                 'CWE-943', 'Validate user input in aggregation stages'),
            
            # Command Injection
            Sink(r'child_process\.exec\s*\(', VulnerabilityType.COMMAND_INJECTION,
                 Severity.CRITICAL, 'child_process.exec() executes shell commands',
                 'CWE-78', 'Use child_process.execFile() with arguments array'),
            Sink(r'child_process\.execSync\s*\(', VulnerabilityType.COMMAND_INJECTION,
                 Severity.CRITICAL, 'child_process.execSync() executes shell commands',
                 'CWE-78', 'Use child_process.execFileSync() with arguments array'),
            Sink(r'child_process\.spawn\s*\([^,)]*,\s*\{[^}]*shell\s*:\s*true', 
                 VulnerabilityType.COMMAND_INJECTION,
                 Severity.CRITICAL, 'child_process.spawn() with shell=true',
                 'CWE-78', 'Remove shell: true option'),
            Sink(r'require\s*\(\s*["\']child_process["\']\s*\)\.exec', 
                 VulnerabilityType.COMMAND_INJECTION,
                 Severity.CRITICAL, 'Direct require and exec',
                 'CWE-78', 'Use execFile instead'),
            
            # Code Injection
            Sink(r'\beval\s*\(', VulnerabilityType.CODE_INJECTION,
                 Severity.CRITICAL, 'eval() executes arbitrary JavaScript',
                 'CWE-95', 'Avoid eval() - use JSON.parse() for data, or safer alternatives'),
            Sink(r'new\s+Function\s*\(', VulnerabilityType.CODE_INJECTION,
                 Severity.CRITICAL, 'new Function() creates function from string',
                 'CWE-95', 'Avoid creating functions from strings'),
            Sink(r'setTimeout\s*\(\s*["\']', VulnerabilityType.CODE_INJECTION,
                 Severity.HIGH, 'setTimeout with string argument executes code',
                 'CWE-95', 'Pass a function reference instead of string'),
            Sink(r'setInterval\s*\(\s*["\']', VulnerabilityType.CODE_INJECTION,
                 Severity.HIGH, 'setInterval with string argument executes code',
                 'CWE-95', 'Pass a function reference instead of string'),
            Sink(r'vm\.runInContext', VulnerabilityType.CODE_INJECTION,
                 Severity.HIGH, 'vm module code execution',
                 'CWE-95', 'Carefully sandbox vm contexts'),
            
            # XSS (Cross-Site Scripting)
            Sink(r'\.innerHTML\s*=', VulnerabilityType.XSS,
                 Severity.HIGH, 'innerHTML assignment can execute scripts',
                 'CWE-79', 'Use textContent for text, or sanitize HTML with DOMPurify'),
            Sink(r'\.outerHTML\s*=', VulnerabilityType.XSS,
                 Severity.HIGH, 'outerHTML assignment can execute scripts',
                 'CWE-79', 'Use textContent or sanitize HTML'),
            Sink(r'document\.write\s*\(', VulnerabilityType.XSS,
                 Severity.HIGH, 'document.write() can inject scripts',
                 'CWE-79', 'Use DOM methods like createElement/appendChild'),
            Sink(r'dangerouslySetInnerHTML', VulnerabilityType.XSS,
                 Severity.HIGH, 'React dangerouslySetInnerHTML bypasses escaping',
                 'CWE-79', 'Use DOMPurify to sanitize: dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(data)}}'),
            Sink(r'res\.send\s*\([^)]*\+', VulnerabilityType.XSS,
                 Severity.MEDIUM, 'Express response with concatenated user input',
                 'CWE-79', 'Use a template engine with auto-escaping'),
            
            # Path Traversal
            Sink(r'fs\.readFile\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'File read with potential path traversal',
                 'CWE-22', 'Use path.basename() and validate against allowed directory'),
            Sink(r'fs\.readFileSync\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'Sync file read with potential path traversal',
                 'CWE-22', 'Validate file paths against allowed directory'),
            Sink(r'fs\.createReadStream\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'File stream with potential path traversal',
                 'CWE-22', 'Validate file paths'),
            Sink(r'fs\.writeFile', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'File write with potential path traversal',
                 'CWE-22', 'Validate destination paths'),
            Sink(r'fs\.unlink', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'File deletion with potential path traversal',
                 'CWE-22', 'Validate file paths'),
            Sink(r'path\.join\s*\([^)]*req\.', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'path.join with user input (../ bypass possible)',
                 'CWE-22', 'Use path.basename() to strip directory components'),
            Sink(r'res\.sendFile\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                 Severity.HIGH, 'Express sendFile with potential traversal',
                 'CWE-22', 'Use root option and validate paths'),
            
            # SSRF (Server-Side Request Forgery)
            Sink(r'\bfetch\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'fetch() with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist of domains'),
            Sink(r'axios\.\w+\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'axios request with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist'),
            Sink(r'http\.get\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'Node http.get with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist'),
            Sink(r'https\.get\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'Node https.get with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist'),
            Sink(r'request\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'request library with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist'),
            Sink(r'got\s*\(', VulnerabilityType.SSRF,
                 Severity.HIGH, 'got library with user-controlled URL',
                 'CWE-918', 'Validate URLs against allowlist'),
            
            # Open Redirect
            Sink(r'res\.redirect\s*\(', VulnerabilityType.OPEN_REDIRECT,
                 Severity.MEDIUM, 'Express redirect with user-controlled URL',
                 'CWE-601', 'Validate redirect URLs against allowlist'),
            Sink(r'window\.location\s*=', VulnerabilityType.OPEN_REDIRECT,
                 Severity.MEDIUM, 'Client-side redirect',
                 'CWE-601', 'Validate URLs before redirect'),
            Sink(r'window\.location\.href\s*=', VulnerabilityType.OPEN_REDIRECT,
                 Severity.MEDIUM, 'Client-side redirect via href',
                 'CWE-601', 'Validate URLs before redirect'),
        ]
    
    def _init_sanitizers(self):
        """Initialize known sanitization functions"""
        self.sanitizers = [
            # XSS sanitizers
            Sanitizer(r'encodeURIComponent\s*\(', ['xss', 'open_redirect']),
            Sanitizer(r'encodeURI\s*\(', ['xss', 'open_redirect']),
            Sanitizer(r'DOMPurify\.sanitize\s*\(', ['xss']),
            Sanitizer(r'sanitize-html', ['xss']),
            Sanitizer(r'\.textContent\s*=', ['xss']),
            Sanitizer(r'escape-html', ['xss']),
            Sanitizer(r'he\.encode\s*\(', ['xss']),
            Sanitizer(r'validator\.escape\s*\(', ['xss']),
            
            # SQL Injection sanitizers
            Sanitizer(r'parseInt\s*\(', ['sql_injection', 'nosql_injection']),
            Sanitizer(r'Number\s*\(', ['sql_injection', 'nosql_injection']),
            Sanitizer(r'\.escape\s*\(', ['sql_injection']),
            Sanitizer(r'mysql\.escape', ['sql_injection']),
            
            # Path traversal sanitizers
            Sanitizer(r'path\.basename\s*\(', ['path_traversal']),
            Sanitizer(r'path\.normalize\s*\(', ['path_traversal']),
            
            # Command injection sanitizers
            Sanitizer(r'shell-escape', ['command_injection']),
            Sanitizer(r'escapeshellarg', ['command_injection']),
        ]
    
    def analyze(self, source_code: str, filepath: str) -> List[Vulnerability]:
        """
        Analyze Node.js source code for taint-based vulnerabilities.
        
        Algorithm:
        1. Find all tainted variables (variables assigned from sources)
        2. Propagate taint through assignments (fixed-point iteration)
        3. Check if tainted data reaches sinks without sanitization
        4. Report vulnerabilities with full data flow path
        """
        vulnerabilities = []
        lines = source_code.split('\n')
        
        # Step 1 & 2: Find tainted variables and propagate
        tainted_vars = self._find_tainted_variables(source_code, filepath)
        tainted_vars = self._propagate_taint(tainted_vars, source_code, filepath)
        
        # Step 3 & 4: Check sinks for tainted data
        for sink in self.sinks:
            for line_num, line in enumerate(lines, 1):
                if re.search(sink.pattern, line):
                    # Check if any tainted variable is used
                    for var_name, tainted_var in tainted_vars.items():
                        if var_name in line:
                            # Check if sanitized
                            if not self._is_sanitized(line, source_code[:source_code.find(line)],
                                                      sink.vulnerability_type.value):
                                vuln = self._create_vulnerability(
                                    sink, tainted_var, line, line_num, filepath
                                )
                                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _find_tainted_variables(self, source_code: str, filepath: str) -> Dict[str, TaintedVariable]:
        """Find all variables that receive data from untrusted sources"""
        tainted_vars = {}
        lines = source_code.split('\n')
        
        for source in self.sources:
            for line_num, line in enumerate(lines, 1):
                if re.search(source.pattern, line):
                    # Extract variable names from assignments
                    var_names = self._extract_assigned_vars(line)
                    for var_name in var_names:
                        tainted_vars[var_name] = TaintedVariable(
                            name=var_name,
                            source=source.pattern,
                            source_line=line_num,
                            source_file=filepath,
                            taint_type=source.taint_type,
                            propagation_path=[DataFlowNode(
                                line=line_num,
                                code=line.strip(),
                                file=filepath,
                                node_type="source"
                            )]
                        )
        
        return tainted_vars
    
    def _extract_assigned_vars(self, line: str) -> List[str]:
        """Extract variable names from JavaScript assignment statements"""
        vars_found = []
        
        # const/let/var name = value
        match = re.match(r'^\s*(?:const|let|var)\s+(\w+)\s*=', line)
        if match:
            vars_found.append(match.group(1))
        
        # Destructuring: const { a, b } = value
        match = re.search(r'(?:const|let|var)\s*\{\s*([^}]+)\s*\}', line)
        if match:
            vars_found.extend([v.strip().split(':')[0].strip() 
                             for v in match.group(1).split(',')])
        
        # Destructuring: const [a, b] = value
        match = re.search(r'(?:const|let|var)\s*\[\s*([^\]]+)\s*\]', line)
        if match:
            vars_found.extend([v.strip() for v in match.group(1).split(',') if v.strip()])
        
        return vars_found
    
    def _propagate_taint(self, tainted_vars: Dict[str, TaintedVariable],
                         source_code: str, filepath: str) -> Dict[str, TaintedVariable]:
        """
        Track taint propagation through variable assignments.
        Uses fixed-point iteration until no new variables become tainted.
        """
        lines = source_code.split('\n')
        changed = True
        
        while changed:
            changed = False
            for line_num, line in enumerate(lines, 1):
                assigned_vars = self._extract_assigned_vars(line)
                for var_name in assigned_vars:
                    if var_name not in tainted_vars:
                        # Check if any tainted variable is used in this assignment
                        for tainted_name, tainted_var in list(tainted_vars.items()):
                            if tainted_name in line and var_name != tainted_name:
                                # Propagate taint to new variable
                                new_tainted = TaintedVariable(
                                    name=var_name,
                                    source=tainted_var.source,
                                    source_line=tainted_var.source_line,
                                    source_file=tainted_var.source_file,
                                    taint_type=tainted_var.taint_type,
                                    propagation_path=tainted_var.propagation_path + [
                                        DataFlowNode(
                                            line=line_num,
                                            code=line.strip(),
                                            file=filepath,
                                            node_type="propagation"
                                        )
                                    ]
                                )
                                tainted_vars[var_name] = new_tainted
                                changed = True
        
        return tainted_vars
    
    def _is_sanitized(self, sink_line: str, code_before: str, vuln_type: str) -> bool:
        """Check if data has been sanitized before reaching the sink"""
        for sanitizer in self.sanitizers:
            vuln_normalized = vuln_type.lower().replace(' ', '_').replace('-', '_')
            sanitizes = [s.lower().replace(' ', '_') for s in sanitizer.sanitizes]
            
            if vuln_normalized in sanitizes or any(v in vuln_normalized for v in sanitizes):
                if re.search(sanitizer.pattern, sink_line) or \
                   re.search(sanitizer.pattern, code_before):
                    return True
        return False
    
    def _create_vulnerability(self, sink: Sink, tainted_var: TaintedVariable,
                             line: str, line_num: int, filepath: str) -> Vulnerability:
        """Create a vulnerability object with full data flow information"""
        data_flow = tainted_var.propagation_path + [
            DataFlowNode(
                line=line_num,
                code=line.strip(),
                file=filepath,
                node_type="sink"
            )
        ]
        
        return Vulnerability(
            id=str(uuid.uuid4())[:8],
            type=sink.vulnerability_type,
            severity=sink.severity,
            title=f"{sink.vulnerability_type.value} via {tainted_var.taint_type}",
            description=f"{sink.description}. Tainted data from {tainted_var.taint_type} "
                       f"(line {tainted_var.source_line}) flows to dangerous sink.",
            file=filepath,
            line=line_num,
            code_snippet=line.strip(),
            cwe=sink.cwe,
            owasp="A03:2021-Injection" if "injection" in sink.vulnerability_type.value.lower() else None,
            data_flow=data_flow,
            fix_recommendation=sink.fix,
            confidence=0.85
        )
