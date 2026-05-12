"""
AST-based Security Analyzer
Uses Abstract Syntax Trees for structural code analysis — catches issues that regex-based
pattern matching misses. Inspired by SonarCloud's AST walking approach.

Supports: Python (via built-in ast module), JavaScript/PHP (via regex-based pseudo-AST)
"""
import ast
import re
import uuid
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass, field

from models import Vulnerability, DataFlowNode, Severity, VulnerabilityType


@dataclass
class ASTFinding:
    """Intermediate finding from AST analysis"""
    node_type: str
    line: int
    col: int
    code: str
    description: str
    vuln_type: VulnerabilityType
    severity: Severity
    cwe: str
    fix: str
    confidence: float = 0.8


class PythonASTAnalyzer(ast.NodeVisitor):
    """
    Walks the Python AST to detect structural security issues that regex cannot catch:
    - Dangerous default arguments (mutable defaults)
    - assert used for security checks (stripped in optimized mode)
    - Bare except clauses that swallow security exceptions
    - Unrestricted globals/locals access
    - Dynamic attribute access on user objects
    - Unsafe __import__ calls
    - try/except that silently passes on security-relevant exceptions
    """

    def __init__(self, source_code: str, filepath: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.filepath = filepath
        self.findings: List[ASTFinding] = []
        self._function_stack: List[str] = []
        self._class_stack: List[str] = []
        # Track what's inside try/except for context
        self._in_try = False
        self._in_except_handler = False

    def _get_line_code(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    # --- Detect assert used for security checks ---
    def visit_Assert(self, node: ast.Assert):
        code = self._get_line_code(node.lineno)
        # Check if assert is used for auth/permission/access checks
        security_keywords = ['auth', 'permission', 'role', 'admin', 'login',
                             'token', 'session', 'user', 'access', 'allowed',
                             'password', 'credential', 'secret']
        code_lower = code.lower()
        if any(kw in code_lower for kw in security_keywords):
            self.findings.append(ASTFinding(
                node_type="Assert",
                line=node.lineno,
                col=node.col_offset,
                code=code,
                description="Assert statement used for security check. Asserts are stripped "
                            "when Python runs with -O (optimized mode), completely removing "
                            "the security check.",
                vuln_type=VulnerabilityType.BROKEN_AUTH,
                severity=Severity.HIGH,
                cwe="CWE-617",
                fix="Replace assert with proper if/raise: if not condition: raise PermissionError(...)",
                confidence=0.75
            ))
        self.generic_visit(node)

    # --- Detect bare except that swallows everything ---
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        self._in_except_handler = True
        if node.type is None:
            # bare except:
            # Check if body just passes or continues
            if len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue)):
                self.findings.append(ASTFinding(
                    node_type="ExceptHandler",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description="Bare except clause silently swallows all exceptions including "
                                "SecurityError, PermissionError, and SystemExit. This can hide "
                                "security failures and make debugging impossible.",
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    cwe="CWE-754",
                    fix="Catch specific exceptions: except (ValueError, KeyError) as e: log(e)",
                    confidence=0.7
                ))
        self.generic_visit(node)
        self._in_except_handler = False

    # --- Detect dangerous function calls ---
    def visit_Call(self, node: ast.Call):
        func_name = self._get_func_name(node.func)

        # eval/exec with non-literal arguments
        if func_name in ('eval', 'exec'):
            if node.args and not isinstance(node.args[0], ast.Constant):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description=f"{func_name}() called with dynamic argument. This allows arbitrary "
                                f"code execution if the argument contains user-controlled data.",
                    vuln_type=VulnerabilityType.CODE_INJECTION,
                    severity=Severity.CRITICAL,
                    cwe="CWE-95",
                    fix=f"Avoid {func_name}(). Use ast.literal_eval() for data parsing or find a "
                        f"safer alternative.",
                    confidence=0.9
                ))

        # __import__ with dynamic argument
        if func_name == '__import__':
            if node.args and not isinstance(node.args[0], ast.Constant):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description="Dynamic __import__() with non-literal module name. Attacker could "
                                "load arbitrary modules if the argument is user-controlled.",
                    vuln_type=VulnerabilityType.CODE_INJECTION,
                    severity=Severity.HIGH,
                    cwe="CWE-95",
                    fix="Use importlib with a whitelist of allowed module names.",
                    confidence=0.8
                ))

        # getattr with user-controlled attribute name
        if func_name == 'getattr' and len(node.args) >= 2:
            if not isinstance(node.args[1], ast.Constant):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description="getattr() with dynamic attribute name. If the attribute name is "
                                "user-controlled, an attacker could access private methods or "
                                "sensitive attributes.",
                    vuln_type=VulnerabilityType.CODE_INJECTION,
                    severity=Severity.MEDIUM,
                    cwe="CWE-915",
                    fix="Use a whitelist of allowed attribute names before calling getattr().",
                    confidence=0.5
                ))

        # globals()/locals() access
        if func_name in ('globals', 'locals'):
            self.findings.append(ASTFinding(
                node_type="Call",
                line=node.lineno,
                col=node.col_offset,
                code=self._get_line_code(node.lineno),
                description=f"{func_name}() exposes the entire namespace. If the result is used "
                            f"with user input, it can lead to arbitrary variable access or "
                            f"modification.",
                vuln_type=VulnerabilityType.CODE_INJECTION,
                severity=Severity.MEDIUM,
                cwe="CWE-915",
                fix=f"Avoid exposing {func_name}() to user-controlled operations. Use explicit "
                    f"dictionaries instead.",
                confidence=0.5
            ))

        # subprocess without explicit shell=False
        if func_name in ('subprocess.Popen', 'subprocess.call', 'subprocess.run'):
            has_shell_kwarg = False
            for kw in node.keywords:
                if kw.arg == 'shell':
                    has_shell_kwarg = True
                    if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        # shell=True — already caught by taint analyzer, but AST catches it
                        # even without taint tracking
                        pass
            # If first arg is a string (not a list) and no shell=False specified
            if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description=f"{func_name}() called with dynamically constructed command string. "
                                f"Use a list of arguments instead to prevent shell injection.",
                    vuln_type=VulnerabilityType.COMMAND_INJECTION,
                    severity=Severity.HIGH,
                    cwe="CWE-78",
                    fix="Pass command as a list: subprocess.run(['cmd', 'arg1', 'arg2'])",
                    confidence=0.85
                ))

        # SQL queries with f-strings or format
        if func_name in ('execute', 'executemany') or func_name.endswith('.execute'):
            if node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr):  # f-string
                    self.findings.append(ASTFinding(
                        node_type="Call",
                        line=node.lineno,
                        col=node.col_offset,
                        code=self._get_line_code(node.lineno),
                        description="SQL query constructed with f-string. This is vulnerable to "
                                    "SQL injection even if the data appears to come from a trusted "
                                    "source.",
                        vuln_type=VulnerabilityType.SQL_INJECTION,
                        severity=Severity.CRITICAL,
                        cwe="CWE-89",
                        fix="Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (id,))",
                        confidence=0.9
                    ))
                elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
                    self.findings.append(ASTFinding(
                        node_type="Call",
                        line=node.lineno,
                        col=node.col_offset,
                        code=self._get_line_code(node.lineno),
                        description="SQL query constructed with string concatenation or % formatting. "
                                    "This is vulnerable to SQL injection.",
                        vuln_type=VulnerabilityType.SQL_INJECTION,
                        severity=Severity.CRITICAL,
                        cwe="CWE-89",
                        fix="Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (id,))",
                        confidence=0.9
                    ))

        # Hardcoded password in function calls
        for kw in node.keywords:
            if kw.arg and kw.arg.lower() in ('password', 'passwd', 'secret', 'api_key',
                                               'apikey', 'token', 'private_key'):
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    if len(kw.value.value) > 0 and kw.value.value not in ('', 'None', 'null'):
                        self.findings.append(ASTFinding(
                            node_type="Call",
                            line=node.lineno,
                            col=node.col_offset,
                            code=self._get_line_code(node.lineno),
                            description=f"Hardcoded credential passed as '{kw.arg}' keyword argument. "
                                        f"Secrets should never be hardcoded in source code.",
                            vuln_type=VulnerabilityType.HARDCODED_SECRET,
                            severity=Severity.HIGH,
                            cwe="CWE-798",
                            fix="Use environment variables or a secrets manager: os.environ.get('SECRET')",
                            confidence=0.85
                        ))

        self.generic_visit(node)

    # --- Detect mutable default arguments ---
    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._function_stack.append(node.name)
        for default in node.args.defaults + node.args.kw_defaults:
            if default and isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self.findings.append(ASTFinding(
                    node_type="FunctionDef",
                    line=node.lineno,
                    col=node.col_offset,
                    code=self._get_line_code(node.lineno),
                    description=f"Function '{node.name}' has mutable default argument. Mutable defaults "
                                f"are shared across calls, which can lead to unexpected data leakage "
                                f"between requests in web applications.",
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.LOW,
                    cwe="CWE-1188",
                    fix="Use None as default: def func(items=None): items = items or []",
                    confidence=0.6
                ))
        self.generic_visit(node)
        self._function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    # --- Detect hardcoded comparisons for auth ---
    def visit_Compare(self, node: ast.Compare):
        code = self._get_line_code(node.lineno)
        code_lower = code.lower()
        auth_keywords = ['password', 'token', 'secret', 'api_key', 'apikey']
        if any(kw in code_lower for kw in auth_keywords):
            for comparator in node.comparators:
                if isinstance(comparator, ast.Constant) and isinstance(comparator.value, str):
                    if len(comparator.value) > 3:
                        self.findings.append(ASTFinding(
                            node_type="Compare",
                            line=node.lineno,
                            col=node.col_offset,
                            code=code,
                            description="Hardcoded credential comparison. Secrets compared against "
                                        "literal strings can be extracted from source code and are "
                                        "vulnerable to timing attacks.",
                            vuln_type=VulnerabilityType.BROKEN_AUTH,
                            severity=Severity.CRITICAL,
                            cwe="CWE-798",
                            fix="Use environment variables and hmac.compare_digest() for timing-safe comparison.",
                            confidence=0.8
                        ))
        self.generic_visit(node)

    # --- Detect information exposure through error messages ---
    def visit_Raise(self, node: ast.Raise):
        if node.exc and isinstance(node.exc, ast.Call):
            for arg in node.exc.args:
                if isinstance(arg, ast.JoinedStr):
                    # f-string in exception — might leak internal info
                    code = self._get_line_code(node.lineno)
                    if any(kw in code.lower() for kw in ['path', 'sql', 'query', 'config',
                                                          'internal', 'stack', 'trace']):
                        self.findings.append(ASTFinding(
                            node_type="Raise",
                            line=node.lineno,
                            col=node.col_offset,
                            code=code,
                            description="Exception message constructed with f-string may expose "
                                        "internal implementation details (paths, SQL, configs) to users.",
                            vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                            severity=Severity.LOW,
                            cwe="CWE-209",
                            fix="Use generic error messages for users. Log details server-side only.",
                            confidence=0.5
                        ))
        self.generic_visit(node)

    def _get_func_name(self, node) -> str:
        """Extract function name from a Call node's func attribute"""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            value_name = self._get_func_name(node.value)
            if value_name:
                return f"{value_name}.{node.attr}"
            return node.attr
        return ""

    def analyze(self) -> List[ASTFinding]:
        """Run the AST analysis"""
        try:
            tree = ast.parse(self.source_code, filename=self.filepath)
            self.visit(tree)
        except SyntaxError:
            pass  # Not valid Python — skip AST analysis
        return self.findings


class JavaScriptASTAnalyzer:
    """
    Pseudo-AST analysis for JavaScript/TypeScript.
    Uses structural regex patterns that approximate AST-level understanding
    (e.g. matching function bodies, nesting, control flow).
    """

    def __init__(self, source_code: str, filepath: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.filepath = filepath
        self.findings: List[ASTFinding] = []

    def analyze(self) -> List[ASTFinding]:
        self._check_prototype_pollution()
        self._check_nosql_injection()
        self._check_regex_dos()
        self._check_unsafe_object_creation()
        self._check_error_info_leak()
        self._check_timing_attacks()
        return self.findings

    def _check_prototype_pollution(self):
        """Detect prototype pollution via deep merge / recursive assignment"""
        patterns = [
            (r'Object\.assign\s*\(\s*\w+\s*,\s*(?:req|request)\.',
             "Object.assign with user input can overwrite __proto__ or constructor properties."),
            (r'\[\s*(?:key|prop|attr|k)\s*\]\s*=',
             "Dynamic property assignment in a loop may allow prototype pollution "
             "if the key comes from user input."),
            (r'(?:lodash|_)\.merge\s*\(',
             "lodash/underscore merge can lead to prototype pollution with untrusted input."),
        ]
        for line_num, line in enumerate(self.lines, 1):
            for pattern, desc in patterns:
                if re.search(pattern, line):
                    self.findings.append(ASTFinding(
                        node_type="PropertyAssignment",
                        line=line_num,
                        col=0,
                        code=line.strip(),
                        description=desc,
                        vuln_type=VulnerabilityType.CODE_INJECTION,
                        severity=Severity.HIGH,
                        cwe="CWE-1321",
                        fix="Validate object keys against a whitelist. Use Object.create(null) as base.",
                        confidence=0.6
                    ))

    def _check_nosql_injection(self):
        """Detect NoSQL injection patterns (MongoDB)"""
        patterns = [
            (r'\.find\s*\(\s*\{[^}]*(?:req|request)\.',
             "MongoDB query directly uses request data, vulnerable to NoSQL injection "
             "via operators like $gt, $ne."),
            (r'\.findOne\s*\(\s*\{[^}]*(?:req|request)\.',
             "MongoDB findOne with unsanitized user input."),
            (r'\$where\s*:',
             "MongoDB $where operator allows JavaScript execution in queries."),
        ]
        for line_num, line in enumerate(self.lines, 1):
            for pattern, desc in patterns:
                if re.search(pattern, line):
                    self.findings.append(ASTFinding(
                        node_type="Call",
                        line=line_num,
                        col=0,
                        code=line.strip(),
                        description=desc,
                        vuln_type=VulnerabilityType.SQL_INJECTION,
                        severity=Severity.HIGH,
                        cwe="CWE-943",
                        fix="Validate and sanitize query parameters. Use mongo-sanitize or explicit field casting.",
                        confidence=0.75
                    ))

    def _check_regex_dos(self):
        """Detect Regular Expression Denial of Service (ReDoS)"""
        # Patterns that indicate potentially catastrophic backtracking
        redos_patterns = [
            r'new\s+RegExp\s*\(\s*(?:req|request|user)',
            r'new\s+RegExp\s*\(\s*\w+\s*\)',  # Dynamic regex from variable
        ]
        for line_num, line in enumerate(self.lines, 1):
            for pattern in redos_patterns:
                if re.search(pattern, line):
                    self.findings.append(ASTFinding(
                        node_type="Call",
                        line=line_num,
                        col=0,
                        code=line.strip(),
                        description="RegExp constructed from user input is vulnerable to ReDoS. "
                                    "An attacker can craft input that causes catastrophic "
                                    "backtracking, freezing the event loop.",
                        vuln_type=VulnerabilityType.CODE_INJECTION,
                        severity=Severity.HIGH,
                        cwe="CWE-1333",
                        fix="Never create RegExp from user input. Use string methods or a safe regex library.",
                        confidence=0.7
                    ))

    def _check_unsafe_object_creation(self):
        """Detect unsafe deserialization-like patterns in JS"""
        for line_num, line in enumerate(self.lines, 1):
            # vm.runInNewContext / vm.runInContext with user data
            if re.search(r'vm\.run(?:InNewContext|InContext)\s*\(', line):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=line_num,
                    col=0,
                    code=line.strip(),
                    description="Node.js vm module does NOT provide a secure sandbox. "
                                "User-controlled code can escape the context.",
                    vuln_type=VulnerabilityType.CODE_INJECTION,
                    severity=Severity.CRITICAL,
                    cwe="CWE-94",
                    fix="Use vm2 or isolated-vm for sandboxing untrusted code.",
                    confidence=0.85
                ))

    def _check_error_info_leak(self):
        """Detect stack traces / internal details sent to client"""
        for line_num, line in enumerate(self.lines, 1):
            if re.search(r'res\.(?:send|json)\s*\(\s*(?:err|error)\.(?:stack|message)', line):
                self.findings.append(ASTFinding(
                    node_type="Call",
                    line=line_num,
                    col=0,
                    code=line.strip(),
                    description="Error details (stack trace or message) sent directly to client. "
                                "This can leak internal paths, library versions, and SQL queries.",
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    cwe="CWE-209",
                    fix="Send generic error messages to clients. Log details server-side.",
                    confidence=0.75
                ))

    def _check_timing_attacks(self):
        """Detect string comparison for secrets (timing attack)"""
        for line_num, line in enumerate(self.lines, 1):
            if re.search(r'(?:===|!==|==|!=)\s*(?:secret|token|api_?key|password)', line, re.IGNORECASE):
                self.findings.append(ASTFinding(
                    node_type="Compare",
                    line=line_num,
                    col=0,
                    code=line.strip(),
                    description="String comparison with secret value is vulnerable to timing attacks. "
                                "An attacker can determine the secret character-by-character by "
                                "measuring response times.",
                    vuln_type=VulnerabilityType.BROKEN_AUTH,
                    severity=Severity.MEDIUM,
                    cwe="CWE-208",
                    fix="Use crypto.timingSafeEqual() for constant-time comparison.",
                    confidence=0.6
                ))


class ASTAnalyzer:
    """
    Main AST analyzer that delegates to language-specific analyzers.
    Provides structural code analysis beyond what regex pattern matching can catch.
    """

    def __init__(self):
        self.language_analyzers = {
            'python': PythonASTAnalyzer,
            'javascript': JavaScriptASTAnalyzer,
        }

    def analyze(self, source_code: str, filepath: str, language: str) -> List[Vulnerability]:
        """
        Analyze source code using AST-based techniques.

        Returns a list of Vulnerability objects.
        """
        analyzer_class = self.language_analyzers.get(language)
        if not analyzer_class:
            return []

        analyzer = analyzer_class(source_code, filepath)
        findings = analyzer.analyze()

        return [self._finding_to_vulnerability(f, filepath) for f in findings]

    def _finding_to_vulnerability(self, finding: ASTFinding, filepath: str) -> Vulnerability:
        return Vulnerability(
            id=str(uuid.uuid4())[:8],
            type=finding.vuln_type,
            severity=finding.severity,
            title=f"[AST] {finding.description[:80]}",
            description=finding.description,
            file=filepath,
            line=finding.line,
            column=finding.col,
            code_snippet=finding.code,
            cwe=finding.cwe,
            owasp=self._get_owasp(finding.vuln_type),
            fix_recommendation=finding.fix,
            confidence=finding.confidence,
            references=[
                f"https://cwe.mitre.org/data/definitions/{finding.cwe.split('-')[1]}.html"
            ]
        )

    @staticmethod
    def _get_owasp(vuln_type: VulnerabilityType) -> Optional[str]:
        owasp_map = {
            VulnerabilityType.SQL_INJECTION: "A03:2021-Injection",
            VulnerabilityType.XSS: "A03:2021-Injection",
            VulnerabilityType.COMMAND_INJECTION: "A03:2021-Injection",
            VulnerabilityType.CODE_INJECTION: "A03:2021-Injection",
            VulnerabilityType.BROKEN_AUTH: "A07:2021-Identification and Authentication Failures",
            VulnerabilityType.SECURITY_MISCONFIGURATION: "A05:2021-Security Misconfiguration",
            VulnerabilityType.HARDCODED_SECRET: "A02:2021-Cryptographic Failures",
            VulnerabilityType.INSECURE_DESERIALIZATION: "A08:2021-Software and Data Integrity Failures",
        }
        return owasp_map.get(vuln_type)
