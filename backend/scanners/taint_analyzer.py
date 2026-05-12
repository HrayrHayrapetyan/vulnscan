"""
Taint Analysis Engine
Tracks data flow from untrusted sources to sensitive sinks
"""
import ast
import re
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum
import uuid

from models import Vulnerability, DataFlowNode, Severity, VulnerabilityType


class TaintState(Enum):
    CLEAN = "clean"
    TAINTED = "tainted"
    SANITIZED = "sanitized"


@dataclass
class TaintedVariable:
    """Represents a variable that carries tainted data"""
    name: str
    source: str
    source_line: int
    source_file: str
    taint_type: str
    propagation_path: List[DataFlowNode] = field(default_factory=list)


@dataclass
class Source:
    """Represents a source of untrusted data"""
    pattern: str
    description: str
    taint_type: str


@dataclass  
class Sink:
    """Represents a dangerous function (sink)"""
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
    sanitizes: List[str]  # List of vulnerability types it prevents


class TaintAnalyzer:
    """
    Performs taint analysis on source code to detect security vulnerabilities.
    Tracks data flow from sources (user input) to sinks (dangerous functions).
    """
    
    def __init__(self):
        self._init_sources()
        self._init_sinks()
        self._init_sanitizers()
    
    def _init_sources(self):
        """Initialize known sources of untrusted data by language"""
        self.sources = {
            'python': [
                Source(r'request\.args', 'Flask URL parameters', 'user_input'),
                Source(r'request\.form', 'Flask form data', 'user_input'),
                Source(r'request\.json', 'Flask JSON body', 'user_input'),
                Source(r'request\.data', 'Flask raw data', 'user_input'),
                Source(r'request\.cookies', 'Flask cookies', 'user_input'),
                Source(r'request\.headers', 'Flask headers', 'user_input'),
                Source(r'request\.files', 'Flask file uploads', 'file_input'),
                Source(r'request\.get_json\(\)', 'Flask JSON data', 'user_input'),
                Source(r'os\.environ', 'Environment variables', 'env_var'),
                Source(r'sys\.argv', 'Command line arguments', 'cli_input'),
                Source(r'input\s*\(', 'User input function', 'user_input'),
                Source(r'raw_input\s*\(', 'User input function (Python 2)', 'user_input'),
                Source(r'open\s*\([^)]+\)\.read', 'File read', 'file_input'),
                Source(r'urllib\.parse\.parse_qs', 'URL query string', 'user_input'),
                Source(r'cgi\.FieldStorage', 'CGI form data', 'user_input'),
            ],
            'javascript': [
                Source(r'req\.query', 'Express query parameters', 'user_input'),
                Source(r'req\.body', 'Express request body', 'user_input'),
                Source(r'req\.params', 'Express URL parameters', 'user_input'),
                Source(r'req\.cookies', 'Express cookies', 'user_input'),
                Source(r'req\.headers', 'Express headers', 'user_input'),
                Source(r'req\.files', 'Express file uploads', 'file_input'),
                Source(r'process\.env', 'Environment variables', 'env_var'),
                Source(r'process\.argv', 'Command line arguments', 'cli_input'),
                Source(r'window\.location', 'Browser URL', 'user_input'),
                Source(r'document\.URL', 'Document URL', 'user_input'),
                Source(r'document\.location', 'Document location', 'user_input'),
                Source(r'document\.referrer', 'Document referrer', 'user_input'),
                Source(r'localStorage\.getItem', 'Local storage', 'storage_input'),
                Source(r'sessionStorage\.getItem', 'Session storage', 'storage_input'),
                Source(r'document\.cookie', 'Document cookies', 'user_input'),
            ],
            'php': [
                Source(r'\$_GET', 'GET parameters', 'user_input'),
                Source(r'\$_POST', 'POST parameters', 'user_input'),
                Source(r'\$_REQUEST', 'Request parameters', 'user_input'),
                Source(r'\$_COOKIE', 'Cookies', 'user_input'),
                Source(r'\$_SERVER', 'Server variables', 'server_input'),
                Source(r'\$_FILES', 'File uploads', 'file_input'),
                Source(r'\$_SESSION', 'Session data', 'session_input'),
                Source(r'file_get_contents\s*\(\s*["\']php://input', 'PHP input stream', 'user_input'),
                Source(r'getenv\s*\(', 'Environment variable', 'env_var'),
            ]
        }
    
    def _init_sinks(self):
        """Initialize dangerous sinks by vulnerability type"""
        self.sinks = {
            'python': [
                # SQL Injection
                Sink(r'cursor\.execute\s*\(\s*[^,)]*\%', VulnerabilityType.SQL_INJECTION, 
                     Severity.CRITICAL, 'SQL query with string formatting',
                     'CWE-89', 'Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
                Sink(r'cursor\.execute\s*\(\s*f["\']', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'SQL query with f-string',
                     'CWE-89', 'Use parameterized queries instead of f-strings'),
                Sink(r'\.execute\s*\(\s*["\'].*\+', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'SQL query with string concatenation',
                     'CWE-89', 'Use parameterized queries instead of string concatenation'),
                Sink(r'\.raw\s*\(', VulnerabilityType.SQL_INJECTION,
                     Severity.HIGH, 'Django raw SQL query',
                     'CWE-89', 'Use Django ORM or parameterized queries'),
                
                # Command Injection
                Sink(r'os\.system\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'OS system command execution',
                     'CWE-78', 'Use subprocess with shell=False and list arguments'),
                Sink(r'subprocess\.call\s*\([^)]*shell\s*=\s*True', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Subprocess with shell=True',
                     'CWE-78', 'Use subprocess with shell=False'),
                Sink(r'subprocess\.run\s*\([^)]*shell\s*=\s*True', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Subprocess run with shell=True',
                     'CWE-78', 'Use subprocess with shell=False'),
                Sink(r'subprocess\.Popen\s*\([^)]*shell\s*=\s*True', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Subprocess Popen with shell=True',
                     'CWE-78', 'Use subprocess with shell=False'),
                
                # Code Injection
                Sink(r'\beval\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Eval function execution',
                     'CWE-95', 'Avoid eval() - use ast.literal_eval() for safe parsing'),
                Sink(r'\bexec\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Exec function execution',
                     'CWE-95', 'Avoid exec() - find safer alternatives'),
                Sink(r'compile\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.HIGH, 'Dynamic code compilation',
                     'CWE-95', 'Avoid compiling user-provided code'),
                
                # XSS
                Sink(r'render_template_string\s*\(', VulnerabilityType.XSS,
                     Severity.HIGH, 'Dynamic template rendering',
                     'CWE-79', 'Use render_template() with predefined templates'),
                Sink(r'Markup\s*\(', VulnerabilityType.XSS,
                     Severity.MEDIUM, 'Marking content as safe HTML',
                     'CWE-79', 'Ensure content is properly sanitized before marking as Markup'),
                Sink(r'\|\s*safe\b', VulnerabilityType.XSS,
                     Severity.MEDIUM, 'Jinja2 safe filter',
                     'CWE-79', 'Avoid |safe filter with user input'),
                
                # Path Traversal
                Sink(r'open\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'File open operation',
                     'CWE-22', 'Validate and sanitize file paths'),
                Sink(r'send_file\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'File sending operation',
                     'CWE-22', 'Validate file paths against allowed directories'),
                
                # SSRF
                Sink(r'requests\.get\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'HTTP GET request',
                     'CWE-918', 'Validate URLs against allowed list'),
                Sink(r'requests\.post\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'HTTP POST request',
                     'CWE-918', 'Validate URLs against allowed list'),
                Sink(r'urllib\.request\.urlopen\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'URL open operation',
                     'CWE-918', 'Validate URLs against allowed list'),
                
                # Insecure Deserialization
                Sink(r'pickle\.loads?\s*\(', VulnerabilityType.INSECURE_DESERIALIZATION,
                     Severity.CRITICAL, 'Pickle deserialization',
                     'CWE-502', 'Use JSON or other safe serialization formats'),
                Sink(r'yaml\.load\s*\([^)]*(?!Loader)', VulnerabilityType.INSECURE_DESERIALIZATION,
                     Severity.HIGH, 'Unsafe YAML loading',
                     'CWE-502', 'Use yaml.safe_load() instead'),
            ],
            'javascript': [
                # SQL Injection
                Sink(r'\.query\s*\(\s*[`"\'].*\$\{', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'SQL query with template literal',
                     'CWE-89', 'Use parameterized queries'),
                Sink(r'\.query\s*\(\s*["\'].*\+', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'SQL query with string concatenation',
                     'CWE-89', 'Use parameterized queries'),
                Sink(r'\$queryRaw', VulnerabilityType.SQL_INJECTION,
                     Severity.HIGH, 'Prisma raw query',
                     'CWE-89', 'Use Prisma ORM methods or $queryRaw with template literals'),
                
                # Command Injection
                Sink(r'child_process\.exec\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Child process exec',
                     'CWE-78', 'Use child_process.execFile with arguments array'),
                Sink(r'child_process\.execSync\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Child process execSync',
                     'CWE-78', 'Use child_process.execFileSync with arguments array'),
                
                # Code Injection
                Sink(r'\beval\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Eval function',
                     'CWE-95', 'Avoid eval() - use JSON.parse() for data'),
                Sink(r'new\s+Function\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Dynamic function creation',
                     'CWE-95', 'Avoid creating functions from strings'),
                Sink(r'setTimeout\s*\(\s*["\']', VulnerabilityType.CODE_INJECTION,
                     Severity.HIGH, 'setTimeout with string',
                     'CWE-95', 'Pass function reference instead of string'),
                Sink(r'setInterval\s*\(\s*["\']', VulnerabilityType.CODE_INJECTION,
                     Severity.HIGH, 'setInterval with string',
                     'CWE-95', 'Pass function reference instead of string'),
                
                # XSS
                Sink(r'\.innerHTML\s*=', VulnerabilityType.XSS,
                     Severity.HIGH, 'innerHTML assignment',
                     'CWE-79', 'Use textContent or sanitize HTML'),
                Sink(r'\.outerHTML\s*=', VulnerabilityType.XSS,
                     Severity.HIGH, 'outerHTML assignment',
                     'CWE-79', 'Use textContent or sanitize HTML'),
                Sink(r'document\.write\s*\(', VulnerabilityType.XSS,
                     Severity.HIGH, 'document.write',
                     'CWE-79', 'Use DOM methods instead'),
                Sink(r'dangerouslySetInnerHTML', VulnerabilityType.XSS,
                     Severity.HIGH, 'React dangerouslySetInnerHTML',
                     'CWE-79', 'Use DOMPurify to sanitize HTML'),
                
                # Path Traversal
                Sink(r'fs\.readFile\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'File read operation',
                     'CWE-22', 'Validate file paths'),
                Sink(r'fs\.readFileSync\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'Sync file read operation',
                     'CWE-22', 'Validate file paths'),
                Sink(r'fs\.createReadStream\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'File stream creation',
                     'CWE-22', 'Validate file paths'),
                
                # SSRF
                Sink(r'\bfetch\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'Fetch API',
                     'CWE-918', 'Validate URLs against allowed list'),
                Sink(r'axios\.\w+\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'Axios HTTP request',
                     'CWE-918', 'Validate URLs against allowed list'),
                Sink(r'http\.get\s*\(', VulnerabilityType.SSRF,
                     Severity.HIGH, 'Node HTTP request',
                     'CWE-918', 'Validate URLs against allowed list'),
                
                # Open Redirect
                Sink(r'res\.redirect\s*\(', VulnerabilityType.OPEN_REDIRECT,
                     Severity.MEDIUM, 'Response redirect',
                     'CWE-601', 'Validate redirect URLs'),
                Sink(r'window\.location\s*=', VulnerabilityType.OPEN_REDIRECT,
                     Severity.MEDIUM, 'Window location assignment',
                     'CWE-601', 'Validate redirect URLs'),
            ],
            'php': [
                # SQL Injection
                Sink(r'mysql_query\s*\(', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'MySQL query (deprecated)',
                     'CWE-89', 'Use PDO with prepared statements'),
                Sink(r'mysqli_query\s*\(', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'MySQLi query',
                     'CWE-89', 'Use prepared statements'),
                Sink(r'pg_query\s*\(', VulnerabilityType.SQL_INJECTION,
                     Severity.CRITICAL, 'PostgreSQL query',
                     'CWE-89', 'Use pg_query_params()'),
                
                # Command Injection
                Sink(r'\bexec\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Exec function',
                     'CWE-78', 'Use escapeshellarg() and escapeshellcmd()'),
                Sink(r'shell_exec\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Shell exec',
                     'CWE-78', 'Avoid shell execution with user input'),
                Sink(r'\bsystem\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'System function',
                     'CWE-78', 'Avoid system() with user input'),
                Sink(r'passthru\s*\(', VulnerabilityType.COMMAND_INJECTION,
                     Severity.CRITICAL, 'Passthru function',
                     'CWE-78', 'Avoid passthru() with user input'),
                
                # Code Injection
                Sink(r'\beval\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Eval function',
                     'CWE-95', 'Avoid eval()'),
                Sink(r'create_function\s*\(', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Create function',
                     'CWE-95', 'Use anonymous functions instead'),
                Sink(r'preg_replace\s*\([^,]*["\'][^"\']*e[^"\']*["\']', VulnerabilityType.CODE_INJECTION,
                     Severity.CRITICAL, 'Preg replace with e modifier',
                     'CWE-95', 'Use preg_replace_callback()'),
                
                # XSS
                Sink(r'\becho\s+\$', VulnerabilityType.XSS,
                     Severity.HIGH, 'Echo statement',
                     'CWE-79', 'Use htmlspecialchars()'),
                Sink(r'\bprint\s+\$', VulnerabilityType.XSS,
                     Severity.HIGH, 'Print statement',
                     'CWE-79', 'Use htmlspecialchars()'),
                
                # Path Traversal
                Sink(r'\binclude\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.CRITICAL, 'Include statement',
                     'CWE-22', 'Validate file paths'),
                Sink(r'require\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.CRITICAL, 'Require statement',
                     'CWE-22', 'Validate file paths'),
                Sink(r'file_get_contents\s*\(', VulnerabilityType.PATH_TRAVERSAL,
                     Severity.HIGH, 'File get contents',
                     'CWE-22', 'Validate file paths'),
                
                # Insecure Deserialization
                Sink(r'unserialize\s*\(', VulnerabilityType.INSECURE_DESERIALIZATION,
                     Severity.CRITICAL, 'Unserialize function',
                     'CWE-502', 'Use JSON encoding instead'),
            ]
        }
    
    def _init_sanitizers(self):
        """Initialize known sanitization functions"""
        self.sanitizers = {
            'python': [
                Sanitizer(r'escape\s*\(', ['xss']),
                Sanitizer(r'html\.escape\s*\(', ['xss']),
                Sanitizer(r'bleach\.clean\s*\(', ['xss']),
                Sanitizer(r'quote\s*\(', ['sql_injection']),
                Sanitizer(r'shlex\.quote\s*\(', ['command_injection']),
                Sanitizer(r'int\s*\(', ['sql_injection', 'command_injection']),
                Sanitizer(r'float\s*\(', ['sql_injection']),
                Sanitizer(r'os\.path\.basename\s*\(', ['path_traversal']),
                Sanitizer(r'secure_filename\s*\(', ['path_traversal']),
            ],
            'javascript': [
                Sanitizer(r'encodeURIComponent\s*\(', ['xss', 'open_redirect']),
                Sanitizer(r'encodeURI\s*\(', ['xss', 'open_redirect']),
                Sanitizer(r'DOMPurify\.sanitize\s*\(', ['xss']),
                Sanitizer(r'\.textContent\s*=', ['xss']),
                Sanitizer(r'parseInt\s*\(', ['sql_injection']),
                Sanitizer(r'Number\s*\(', ['sql_injection']),
                Sanitizer(r'path\.basename\s*\(', ['path_traversal']),
            ],
            'php': [
                Sanitizer(r'htmlspecialchars\s*\(', ['xss']),
                Sanitizer(r'htmlentities\s*\(', ['xss']),
                Sanitizer(r'strip_tags\s*\(', ['xss']),
                Sanitizer(r'mysqli_real_escape_string\s*\(', ['sql_injection']),
                Sanitizer(r'PDO::quote\s*\(', ['sql_injection']),
                Sanitizer(r'escapeshellarg\s*\(', ['command_injection']),
                Sanitizer(r'escapeshellcmd\s*\(', ['command_injection']),
                Sanitizer(r'intval\s*\(', ['sql_injection']),
                Sanitizer(r'basename\s*\(', ['path_traversal']),
                Sanitizer(r'realpath\s*\(', ['path_traversal']),
            ]
        }
    
    def analyze(self, source_code: str, filepath: str, language: str) -> List[Vulnerability]:
        """
        Analyze source code for taint-based vulnerabilities.
        """
        vulnerabilities = []
        lines = source_code.split('\n')
        
        # Find all tainted variables (from sources)
        tainted_vars = self._find_tainted_variables(source_code, filepath, language)
        
        # Check if tainted data flows to sinks
        for sink in self.sinks.get(language, []):
            for line_num, line in enumerate(lines, 1):
                if re.search(sink.pattern, line):
                    # Check if any tainted variable is used in this sink
                    for var_name, tainted_var in tainted_vars.items():
                        if var_name in line:
                            # Check if sanitized
                            if not self._is_sanitized(line, source_code[:source_code.find(line)], 
                                                      sink.vulnerability_type.value, language):
                                vuln = self._create_vulnerability(
                                    sink, tainted_var, line, line_num, filepath
                                )
                                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _find_tainted_variables(self, source_code: str, filepath: str, 
                                 language: str) -> Dict[str, TaintedVariable]:
        """Find all variables that receive data from untrusted sources"""
        tainted_vars = {}
        lines = source_code.split('\n')
        
        for source in self.sources.get(language, []):
            for line_num, line in enumerate(lines, 1):
                if re.search(source.pattern, line):
                    # Extract variable name from assignment
                    var_names = self._extract_assigned_vars(line, language)
                    for var_name in var_names:
                        tainted_vars[var_name] = TaintedVariable(
                            name=var_name,
                            source=source.pattern,
                            source_line=line_num,
                            source_file=filepath,
                            taint_type=source.taint_type,
                            propagation_path=[DataFlowNode(
                                line=line_num,
                                column=0,
                                code=line.strip(),
                                file=filepath,
                                node_type="source"
                            )]
                        )
        
        # Track propagation through assignments
        tainted_vars = self._propagate_taint(tainted_vars, source_code, filepath, language)
        
        return tainted_vars
    
    def _extract_assigned_vars(self, line: str, language: str) -> List[str]:
        """Extract variable names from assignment statements"""
        vars_found = []
        
        if language in ['python']:
            # Python: var = value or var: type = value
            match = re.match(r'^\s*(\w+)\s*(?::\s*\w+)?\s*=', line)
            if match:
                vars_found.append(match.group(1))
        
        elif language in ['javascript', 'typescript']:
            # JS: const/let/var name = value
            match = re.match(r'^\s*(?:const|let|var)\s+(\w+)\s*=', line)
            if match:
                vars_found.append(match.group(1))
            # Also check destructuring: const { a, b } = value
            match = re.search(r'(?:const|let|var)\s*\{\s*([^}]+)\s*\}', line)
            if match:
                vars_found.extend([v.strip().split(':')[0].strip() 
                                 for v in match.group(1).split(',')])
        
        elif language == 'php':
            # PHP: $var = value
            match = re.match(r'^\s*\$(\w+)\s*=', line)
            if match:
                vars_found.append('$' + match.group(1))
        
        return vars_found
    
    def _propagate_taint(self, tainted_vars: Dict[str, TaintedVariable], 
                         source_code: str, filepath: str, 
                         language: str) -> Dict[str, TaintedVariable]:
        """Track taint propagation through variable assignments"""
        lines = source_code.split('\n')
        changed = True
        
        while changed:
            changed = False
            for line_num, line in enumerate(lines, 1):
                assigned_vars = self._extract_assigned_vars(line, language)
                for var_name in assigned_vars:
                    if var_name not in tainted_vars:
                        # Check if any tainted variable is used in this assignment
                        for tainted_name, tainted_var in list(tainted_vars.items()):
                            if tainted_name in line and var_name != tainted_name:
                                # Propagate taint
                                new_tainted = TaintedVariable(
                                    name=var_name,
                                    source=tainted_var.source,
                                    source_line=tainted_var.source_line,
                                    source_file=tainted_var.source_file,
                                    taint_type=tainted_var.taint_type,
                                    propagation_path=tainted_var.propagation_path + [
                                        DataFlowNode(
                                            line=line_num,
                                            column=0,
                                            code=line.strip(),
                                            file=filepath,
                                            node_type="propagation"
                                        )
                                    ]
                                )
                                tainted_vars[var_name] = new_tainted
                                changed = True
        
        return tainted_vars
    
    def _is_sanitized(self, sink_line: str, code_before_sink: str, 
                      vuln_type: str, language: str) -> bool:
        """Check if the data has been sanitized before reaching the sink"""
        for sanitizer in self.sanitizers.get(language, []):
            vuln_type_normalized = vuln_type.lower().replace(' ', '_').replace('-', '_')
            sanitizes = [s.lower().replace(' ', '_') for s in sanitizer.sanitizes]
            
            if vuln_type_normalized in sanitizes or any(v in vuln_type_normalized for v in sanitizes):
                if re.search(sanitizer.pattern, sink_line) or \
                   re.search(sanitizer.pattern, code_before_sink):
                    return True
        return False
    
    def _create_vulnerability(self, sink: Sink, tainted_var: TaintedVariable,
                             line: str, line_num: int, filepath: str) -> Vulnerability:
        """Create a vulnerability object"""
        # Add sink to propagation path
        data_flow = tainted_var.propagation_path + [
            DataFlowNode(
                line=line_num,
                column=0,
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
            confidence=0.85,
            references=[
                f"https://cwe.mitre.org/data/definitions/{sink.cwe.split('-')[1]}.html"
            ]
        )
    
    def detect_language(self, filepath: str) -> str:
        """Detect programming language from file extension"""
        ext_map = {
            '.py': 'python',
            '.js': 'javascript',
            '.jsx': 'javascript',
            '.ts': 'javascript',
            '.tsx': 'javascript',
            '.php': 'php',
            '.java': 'java',
            '.rb': 'ruby',
            '.go': 'go',
        }
        
        import os
        _, ext = os.path.splitext(filepath)
        return ext_map.get(ext.lower(), 'unknown')

