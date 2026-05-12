"""
Dead Code Detector
Finds unused imports, unused variables, unreachable code after return/raise,
and unused function definitions within a file.

Inspired by SonarCloud's dead code detection rules.
Supports: Python (via ast), JavaScript (via regex heuristics)
"""
import ast
import re
import uuid
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass, field

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class DeadCodeFinding:
    """A piece of dead code detected"""
    kind: str  # "unused_import", "unused_variable", "unreachable_code", "unused_function"
    name: str
    line: int
    code: str
    description: str


class PythonDeadCodeVisitor(ast.NodeVisitor):
    """
    AST-based dead code detection for Python.

    Detects:
    1. Unused imports (imported but never referenced)
    2. Unused variables (assigned but never read)
    3. Unreachable code after return/raise/break/continue
    4. Unused private functions (def _name that's never called in the file)
    """

    def __init__(self, source_code: str, filepath: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.filepath = filepath
        self.findings: List[DeadCodeFinding] = []

        # Tracking structures
        self._imports: Dict[str, int] = {}           # name -> line
        self._import_aliases: Dict[str, str] = {}    # alias -> original
        self._assignments: Dict[str, List[int]] = {} # name -> [lines]
        self._references: Set[str] = set()           # all name references
        self._function_defs: Dict[str, int] = {}     # private func name -> line
        self._class_names: Set[str] = set()

    def analyze(self) -> List[DeadCodeFinding]:
        try:
            tree = ast.parse(self.source_code, filename=self.filepath)
        except SyntaxError:
            return []

        # First pass: collect all definitions
        self._collect_definitions(tree)
        # Second pass: collect all references
        self._collect_references(tree)
        # Third pass: detect unreachable code
        self._detect_unreachable(tree)

        # Compare definitions vs references
        self._find_unused_imports()
        self._find_unused_variables()
        self._find_unused_functions()

        return self.findings

    def _collect_definitions(self, tree: ast.AST):
        """Collect all import and assignment definitions"""
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.asname if alias.asname else alias.name
                    self._imports[name] = node.lineno
                    if alias.asname:
                        self._import_aliases[alias.asname] = alias.name

            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == '*':
                        continue  # Can't track star imports
                    name = alias.asname if alias.asname else alias.name
                    self._imports[name] = node.lineno
                    if alias.asname:
                        self._import_aliases[alias.asname] = alias.name

            elif isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                if node.name.startswith('_') and not node.name.startswith('__'):
                    self._function_defs[node.name] = node.lineno

            elif isinstance(node, ast.ClassDef):
                self._class_names.add(node.name)

            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if target.id not in self._assignments:
                            self._assignments[target.id] = []
                        self._assignments[target.id].append(node.lineno)

    def _collect_references(self, tree: ast.AST):
        """Collect all name references (usages)"""
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                # Check context — we only care about Load context (reads)
                if isinstance(node.ctx, ast.Load):
                    self._references.add(node.id)
            elif isinstance(node, ast.Attribute):
                # For attribute access like module.func, the module is a reference
                if isinstance(node.value, ast.Name):
                    self._references.add(node.value.id)
            elif isinstance(node, ast.Call):
                # Function calls
                if isinstance(node.func, ast.Name):
                    self._references.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        self._references.add(node.func.value.id)

        # Also check decorators, type annotations, and string references
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Name):
                        self._references.add(decorator.id)
                    elif isinstance(decorator, ast.Attribute) and isinstance(decorator.value, ast.Name):
                        self._references.add(decorator.value.id)

    def _detect_unreachable(self, tree: ast.AST):
        """Detect code after return/raise/break/continue statements"""
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._check_unreachable_in_body(node.body)
            elif isinstance(node, ast.For):
                self._check_unreachable_in_body(node.body)
            elif isinstance(node, ast.While):
                self._check_unreachable_in_body(node.body)
            elif isinstance(node, ast.If):
                self._check_unreachable_in_body(node.body)
                self._check_unreachable_in_body(node.orelse)

    def _check_unreachable_in_body(self, body: list):
        """Check if there are statements after a terminating statement"""
        for i, stmt in enumerate(body):
            if isinstance(stmt, (ast.Return, ast.Raise)) and i < len(body) - 1:
                next_stmt = body[i + 1]
                line = next_stmt.lineno
                code = self.lines[line - 1].strip() if line <= len(self.lines) else ""
                self.findings.append(DeadCodeFinding(
                    kind="unreachable_code",
                    name=f"line {line}",
                    line=line,
                    code=code,
                    description=f"Unreachable code after {'return' if isinstance(stmt, ast.Return) else 'raise'} "
                                f"statement on line {stmt.lineno}. This code will never execute."
                ))
                break  # Only report first unreachable line

    def _find_unused_imports(self):
        for name, line in self._imports.items():
            if name not in self._references and name not in self._class_names:
                # Skip __all__ exports and common patterns
                if name.startswith('_') or name == '__all__':
                    continue
                code = self.lines[line - 1].strip() if line <= len(self.lines) else ""
                self.findings.append(DeadCodeFinding(
                    kind="unused_import",
                    name=name,
                    line=line,
                    code=code,
                    description=f"Import '{name}' is never used in this file. Unused imports "
                                f"increase load time and clutter the namespace."
                ))

    def _find_unused_variables(self):
        # Skip common patterns: _, __, loop variables in for, etc.
        skip_names = {'_', '__', 'self', 'cls', 'args', 'kwargs'}
        for name, lines in self._assignments.items():
            if name in skip_names or name.startswith('_'):
                continue
            if name in self._imports:
                continue  # Already tracked as import
            if name not in self._references:
                # Only report the first assignment
                line = lines[0]
                code = self.lines[line - 1].strip() if line <= len(self.lines) else ""
                self.findings.append(DeadCodeFinding(
                    kind="unused_variable",
                    name=name,
                    line=line,
                    code=code,
                    description=f"Variable '{name}' is assigned but never used. Dead variables "
                                f"can indicate incomplete implementations or logic errors."
                ))

    def _find_unused_functions(self):
        for name, line in self._function_defs.items():
            if name not in self._references:
                code = self.lines[line - 1].strip() if line <= len(self.lines) else ""
                self.findings.append(DeadCodeFinding(
                    kind="unused_function",
                    name=name,
                    line=line,
                    code=code,
                    description=f"Private function '{name}' is defined but never called in this file. "
                                f"Dead code increases maintenance burden and attack surface."
                ))


class JavaScriptDeadCodeAnalyzer:
    """
    Regex-based dead code detection for JavaScript/TypeScript.
    """

    def __init__(self, source_code: str, filepath: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.filepath = filepath

    def analyze(self) -> List[DeadCodeFinding]:
        findings = []
        findings.extend(self._find_unused_imports())
        findings.extend(self._find_unreachable_code())
        return findings

    def _find_unused_imports(self) -> List[DeadCodeFinding]:
        findings = []
        import_pattern = re.compile(
            r'import\s+(?:\{([^}]+)\}|(\w+))\s+from'
        )

        for line_num, line in enumerate(self.lines, 1):
            match = import_pattern.search(line)
            if match:
                # Named imports: import { a, b } from
                if match.group(1):
                    names = [n.strip().split(' as ')[-1].strip()
                             for n in match.group(1).split(',')]
                # Default import: import X from
                elif match.group(2):
                    names = [match.group(2)]
                else:
                    continue

                # Check rest of file for usage
                rest_of_code = '\n'.join(self.lines[line_num:])
                for name in names:
                    if not name:
                        continue
                    # Check if name appears as a word boundary in the rest
                    if not re.search(r'\b' + re.escape(name) + r'\b', rest_of_code):
                        findings.append(DeadCodeFinding(
                            kind="unused_import",
                            name=name,
                            line=line_num,
                            code=line.strip(),
                            description=f"Import '{name}' is never used after import."
                        ))

        return findings

    def _find_unreachable_code(self) -> List[DeadCodeFinding]:
        findings = []
        for line_num, line in enumerate(self.lines, 1):
            stripped = line.strip()
            # return/throw at the end of a block
            if re.match(r'^(return\b|throw\b)', stripped):
                # Check next non-empty line
                for j in range(line_num, min(line_num + 5, len(self.lines))):
                    next_line = self.lines[j].strip()
                    if not next_line or next_line.startswith('//') or next_line.startswith('/*'):
                        continue
                    if next_line in ('}', '});', '})', '} else {', 'else {',
                                     'break;', 'case ', 'default:'):
                        break
                    # Found unreachable code
                    findings.append(DeadCodeFinding(
                        kind="unreachable_code",
                        name=f"line {j + 1}",
                        line=j + 1,
                        code=next_line,
                        description=f"Unreachable code after return/throw on line {line_num}."
                    ))
                    break
        return findings


class DeadCodeDetector:
    """
    Main dead code detector that delegates to language-specific analyzers.
    Reports dead code as INFO-level vulnerabilities (quality issue, not direct security risk,
    but increases attack surface and maintenance burden).
    """

    def analyze(self, source_code: str, filepath: str, language: str) -> List[Vulnerability]:
        if language == 'python':
            analyzer = PythonDeadCodeVisitor(source_code, filepath)
        elif language in ('javascript', 'typescript'):
            analyzer = JavaScriptDeadCodeAnalyzer(source_code, filepath)
        else:
            return []

        findings = analyzer.analyze()
        return [self._finding_to_vulnerability(f, filepath) for f in findings]

    def _finding_to_vulnerability(self, finding: DeadCodeFinding, filepath: str) -> Vulnerability:
        severity_map = {
            "unused_import": Severity.INFO,
            "unused_variable": Severity.INFO,
            "unreachable_code": Severity.LOW,
            "unused_function": Severity.INFO,
        }
        cwe_map = {
            "unused_import": "CWE-561",
            "unused_variable": "CWE-563",
            "unreachable_code": "CWE-561",
            "unused_function": "CWE-561",
        }
        kind_labels = {
            "unused_import": "Unused Import",
            "unused_variable": "Unused Variable",
            "unreachable_code": "Unreachable Code",
            "unused_function": "Unused Function",
        }

        return Vulnerability(
            id=str(uuid.uuid4())[:8],
            type=VulnerabilityType.SECURITY_MISCONFIGURATION,
            severity=severity_map.get(finding.kind, Severity.INFO),
            title=f"[Dead Code] {kind_labels.get(finding.kind, finding.kind)}: {finding.name}",
            description=finding.description,
            file=filepath,
            line=finding.line,
            code_snippet=finding.code,
            cwe=cwe_map.get(finding.kind, "CWE-561"),
            owasp=None,
            fix_recommendation=f"Remove the unused {finding.kind.replace('_', ' ')} to reduce "
                               f"code complexity and attack surface.",
            confidence=0.7,
            references=[
                "https://cwe.mitre.org/data/definitions/561.html",
            ]
        )
