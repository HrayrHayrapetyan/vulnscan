"""
Complexity Analyzer
Calculates cyclomatic and cognitive complexity for functions/methods.
Inspired by SonarCloud's complexity metrics — high complexity correlates with bugs
and security vulnerabilities because complex code is harder to review and test.

Supports: Python (via ast), JavaScript (via regex heuristics)
"""
import ast
import re
import uuid
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field

from models import Vulnerability, Severity, VulnerabilityType


@dataclass
class ComplexityResult:
    """Complexity measurement for a single function/method"""
    function_name: str
    line: int
    end_line: int
    cyclomatic: int
    cognitive: int
    file: str


# Thresholds (aligned with SonarCloud defaults)
CYCLOMATIC_THRESHOLD = 10   # SonarCloud default
COGNITIVE_THRESHOLD = 15    # SonarCloud default
CYCLOMATIC_CRITICAL = 25    # Very high
COGNITIVE_CRITICAL = 30     # Very high


class PythonComplexityVisitor(ast.NodeVisitor):
    """
    Calculates cyclomatic and cognitive complexity for Python functions.

    Cyclomatic complexity counts:
    - Each function starts at 1
    - +1 for each: if, elif, for, while, except, and, or, assert, with
    - +1 for each boolean operator in conditions

    Cognitive complexity counts (SonarCloud algorithm):
    - +1 for each break in linear flow (if, for, while, except, etc.)
    - +1 nesting increment for nested structures
    - +1 for each break/continue to a label
    - NOT incremented for elif (treated as flat structure)
    """

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.results: List[ComplexityResult] = []
        self._nesting_level = 0

    def visit_FunctionDef(self, node: ast.FunctionDef):
        cyclomatic = self._calc_cyclomatic(node)
        cognitive = self._calc_cognitive(node, nesting=0)

        end_line = node.end_lineno if hasattr(node, 'end_lineno') and node.end_lineno else node.lineno
        self.results.append(ComplexityResult(
            function_name=node.name,
            line=node.lineno,
            end_line=end_line,
            cyclomatic=cyclomatic,
            cognitive=cognitive,
            file=self.filepath,
        ))
        # Don't generic_visit — we handle nested functions ourselves
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.visit(child)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _calc_cyclomatic(self, node: ast.AST) -> int:
        """Calculate McCabe cyclomatic complexity"""
        complexity = 1  # Base complexity

        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.IfExp)):
                complexity += 1
            elif isinstance(child, ast.For):
                complexity += 1
            elif isinstance(child, ast.While):
                complexity += 1
            elif isinstance(child, ast.ExceptHandler):
                complexity += 1
            elif isinstance(child, ast.With):
                complexity += 1
            elif isinstance(child, ast.Assert):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                # Each 'and'/'or' adds a branch
                complexity += len(child.values) - 1
            elif isinstance(child, ast.comprehension):
                complexity += 1
                if child.ifs:
                    complexity += len(child.ifs)

        return complexity

    def _calc_cognitive(self, node: ast.AST, nesting: int) -> int:
        """
        Calculate cognitive complexity using SonarCloud's algorithm.
        """
        total = 0

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.If):
                total += 1 + nesting  # base increment + nesting
                total += self._calc_cognitive(child, nesting + 1)
                # Don't count elif chains extra — walk orelse
                for else_child in child.orelse:
                    if isinstance(else_child, ast.If):
                        total += 1  # elif: +1 but no nesting penalty
                        total += self._calc_cognitive(else_child, nesting + 1)
                    else:
                        total += self._calc_cognitive_for_else(child.orelse, nesting + 1)
                        break
            elif isinstance(child, (ast.For, ast.AsyncFor)):
                total += 1 + nesting
                total += self._calc_cognitive(child, nesting + 1)
            elif isinstance(child, ast.While):
                total += 1 + nesting
                total += self._calc_cognitive(child, nesting + 1)
            elif isinstance(child, ast.ExceptHandler):
                total += 1 + nesting
                total += self._calc_cognitive(child, nesting + 1)
            elif isinstance(child, ast.BoolOp):
                total += len(child.values) - 1  # sequences of and/or
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Nested function — increment nesting
                total += self._calc_cognitive(child, nesting + 1)
            elif isinstance(child, ast.Lambda):
                total += self._calc_cognitive(child, nesting + 1)
            elif isinstance(child, (ast.Break, ast.Continue)):
                total += 1
            else:
                total += self._calc_cognitive(child, nesting)

        return total

    def _calc_cognitive_for_else(self, orelse_body: list, nesting: int) -> int:
        """Handle else clause"""
        if not orelse_body:
            return 0
        total = 1  # else adds +1
        for child in orelse_body:
            total += self._calc_cognitive(child, nesting)
        return total


class JavaScriptComplexityAnalyzer:
    """
    Heuristic-based complexity analysis for JavaScript/TypeScript.
    Uses regex to identify function boundaries and control flow statements.
    """

    def __init__(self, source_code: str, filepath: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.filepath = filepath

    def analyze(self) -> List[ComplexityResult]:
        results = []
        functions = self._find_functions()

        for func_name, start, end in functions:
            body = '\n'.join(self.lines[start - 1:end])
            cyclomatic = self._calc_cyclomatic(body)
            cognitive = self._calc_cognitive(body)

            results.append(ComplexityResult(
                function_name=func_name,
                line=start,
                end_line=end,
                cyclomatic=cyclomatic,
                cognitive=cognitive,
                file=self.filepath,
            ))

        return results

    def _find_functions(self) -> List[Tuple[str, int, int]]:
        """Find function boundaries using regex heuristics"""
        functions = []
        patterns = [
            r'function\s+(\w+)\s*\(',           # function name(
            r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)',  # const name = () =>
            r'(\w+)\s*\([^)]*\)\s*\{',          # method(params) {
        ]

        for line_num, line in enumerate(self.lines, 1):
            for pat in patterns:
                match = re.search(pat, line)
                if match:
                    func_name = match.group(1)
                    end = self._find_closing_brace(line_num)
                    if end > line_num:
                        functions.append((func_name, line_num, end))
                    break

        return functions

    def _find_closing_brace(self, start_line: int) -> int:
        """Find the closing brace of a function starting at start_line"""
        depth = 0
        for i in range(start_line - 1, len(self.lines)):
            depth += self.lines[i].count('{') - self.lines[i].count('}')
            if depth <= 0 and i > start_line - 1:
                return i + 1
        return min(start_line + 50, len(self.lines))

    def _calc_cyclomatic(self, body: str) -> int:
        complexity = 1
        # Control flow keywords
        patterns = [
            r'\bif\s*\(', r'\belse\s+if\s*\(', r'\bfor\s*\(', r'\bwhile\s*\(',
            r'\bcatch\s*\(', r'\bcase\s+', r'\b\?\s*',  # ternary
            r'\&\&', r'\|\|', r'\?\?',  # logical operators
        ]
        for pat in patterns:
            complexity += len(re.findall(pat, body))
        return complexity

    def _calc_cognitive(self, body: str) -> int:
        """Simplified cognitive complexity for JS"""
        cognitive = 0
        nesting = 0
        for line in body.split('\n'):
            stripped = line.strip()
            # Increment + nesting for control structures
            if re.search(r'\b(if|for|while|switch)\s*\(', stripped):
                cognitive += 1 + nesting
                nesting += 1
            elif re.search(r'\belse\s*{', stripped):
                cognitive += 1
            elif re.search(r'\bcatch\s*\(', stripped):
                cognitive += 1 + nesting
                nesting += 1
            # Logical operators
            cognitive += len(re.findall(r'\&\&|\|\|', stripped))
            # Track nesting via braces (simplified)
            nesting += stripped.count('{') - stripped.count('}')
            nesting = max(0, nesting)
        return cognitive


class ComplexityAnalyzer:
    """
    Main complexity analyzer. Reports functions that exceed complexity thresholds
    as vulnerabilities (high complexity = higher likelihood of bugs/vulnerabilities).
    """

    def analyze(self, source_code: str, filepath: str, language: str) -> List[Vulnerability]:
        """Analyze source code complexity and return violations as vulnerabilities"""
        results = self._get_complexity_results(source_code, filepath, language)
        vulnerabilities = []

        for result in results:
            if result.cyclomatic > CYCLOMATIC_THRESHOLD or result.cognitive > COGNITIVE_THRESHOLD:
                vuln = self._create_vulnerability(result)
                vulnerabilities.append(vuln)

        return vulnerabilities

    def analyze_metrics(self, source_code: str, filepath: str, language: str) -> List[ComplexityResult]:
        """Return raw complexity metrics (for reporting, not just violations)"""
        return self._get_complexity_results(source_code, filepath, language)

    def _get_complexity_results(self, source_code: str, filepath: str,
                                 language: str) -> List[ComplexityResult]:
        if language == 'python':
            try:
                tree = ast.parse(source_code, filename=filepath)
                visitor = PythonComplexityVisitor(filepath)
                visitor.visit(tree)
                return visitor.results
            except SyntaxError:
                return []
        elif language in ('javascript', 'typescript'):
            analyzer = JavaScriptComplexityAnalyzer(source_code, filepath)
            return analyzer.analyze()
        return []

    def _create_vulnerability(self, result: ComplexityResult) -> Vulnerability:
        is_critical = (result.cyclomatic > CYCLOMATIC_CRITICAL or
                       result.cognitive > COGNITIVE_CRITICAL)
        severity = Severity.HIGH if is_critical else Severity.MEDIUM

        details = []
        if result.cyclomatic > CYCLOMATIC_THRESHOLD:
            details.append(f"cyclomatic={result.cyclomatic} (threshold {CYCLOMATIC_THRESHOLD})")
        if result.cognitive > COGNITIVE_THRESHOLD:
            details.append(f"cognitive={result.cognitive} (threshold {COGNITIVE_THRESHOLD})")

        return Vulnerability(
            id=str(uuid.uuid4())[:8],
            type=VulnerabilityType.SECURITY_MISCONFIGURATION,
            severity=severity,
            title=f"High complexity in '{result.function_name}' — {', '.join(details)}",
            description=f"Function '{result.function_name}' has excessive complexity: "
                        f"cyclomatic={result.cyclomatic}, cognitive={result.cognitive}. "
                        f"High complexity makes code harder to review, test, and maintain, "
                        f"increasing the risk of security vulnerabilities hiding in hard-to-reach "
                        f"code paths. SonarCloud flags functions above cyclomatic={CYCLOMATIC_THRESHOLD} "
                        f"or cognitive={COGNITIVE_THRESHOLD}.",
            file=result.file,
            line=result.line,
            code_snippet=f"def {result.function_name}(...)  # lines {result.line}-{result.end_line}",
            cwe="CWE-1121",
            owasp=None,
            fix_recommendation=f"Refactor '{result.function_name}' into smaller functions. Extract "
                               f"complex conditions into well-named helper functions. Aim for "
                               f"cyclomatic < {CYCLOMATIC_THRESHOLD} and cognitive < {COGNITIVE_THRESHOLD}.",
            confidence=0.9,
            references=[
                "https://cwe.mitre.org/data/definitions/1121.html",
            ]
        )
