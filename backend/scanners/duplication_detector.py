"""
Code Duplication Detector
Finds duplicate and near-duplicate code blocks across files in a project.
Uses line-based fingerprinting with normalization (whitespace, variable names)
to detect copy-pasted code.

Inspired by SonarCloud's CPD (Copy-Paste Detection) engine.
"""
import re
import hashlib
import uuid
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

from models import Vulnerability, Severity, VulnerabilityType


# Minimum number of consecutive matching lines to report as duplication
MIN_DUPLICATE_LINES = 6
# Minimum number of tokens in a block to consider it significant
MIN_TOKENS = 30


@dataclass
class CodeBlock:
    """Represents a block of code in a file"""
    file: str
    start_line: int
    end_line: int
    raw_lines: List[str]
    normalized: str
    fingerprint: str


@dataclass
class DuplicationMatch:
    """A pair of duplicated code blocks"""
    block_a: CodeBlock
    block_b: CodeBlock
    duplicate_lines: int
    similarity: float  # 0.0 to 1.0


class DuplicationDetector:
    """
    Detects code duplication using line-based fingerprinting.

    Algorithm:
    1. Normalize each line (strip whitespace, generalize variable names)
    2. Create fingerprints for sliding windows of N consecutive lines
    3. Group matching fingerprints across files
    4. Merge adjacent matches into larger duplicate blocks
    5. Report blocks above the minimum threshold
    """

    def __init__(self, min_lines: int = MIN_DUPLICATE_LINES):
        self.min_lines = min_lines
        self._fingerprints: Dict[str, List[Tuple[str, int]]] = defaultdict(list)

    def analyze_project(self, file_contents: Dict[str, str]) -> List[Vulnerability]:
        """
        Analyze an entire project for code duplication.

        Args:
            file_contents: Dict mapping filepath -> source code content

        Returns:
            List of Vulnerability objects for duplicate code blocks
        """
        self._fingerprints.clear()
        matches = []

        # Build fingerprint index across all files
        for filepath, content in file_contents.items():
            self._index_file(filepath, content)

        # Find matches
        matches = self._find_matches()

        # Convert to vulnerabilities
        return [self._match_to_vulnerability(m) for m in matches]

    def analyze_file(self, source_code: str, filepath: str,
                     project_contents: Dict[str, str] = None) -> List[Vulnerability]:
        """
        Analyze a single file for internal duplication.
        If project_contents is provided, also check cross-file duplication.
        """
        self._fingerprints.clear()
        self._index_file(filepath, source_code)

        if project_contents:
            for other_path, other_content in project_contents.items():
                if other_path != filepath:
                    self._index_file(other_path, other_content)

        matches = self._find_matches()
        # Only return matches involving our target file
        relevant = [m for m in matches
                    if m.block_a.file == filepath or m.block_b.file == filepath]
        return [self._match_to_vulnerability(m) for m in relevant]

    def _normalize_line(self, line: str) -> str:
        """
        Normalize a line for comparison:
        - Strip whitespace
        - Replace string literals with placeholder
        - Replace number literals with placeholder
        - Normalize variable names to generic form
        """
        normalized = line.strip()
        if not normalized or normalized.startswith('#') or normalized.startswith('//'):
            return ''

        # Replace string literals
        normalized = re.sub(r'"[^"]*"', '"STR"', normalized)
        normalized = re.sub(r"'[^']*'", "'STR'", normalized)
        normalized = re.sub(r'`[^`]*`', '`STR`', normalized)

        # Replace number literals
        normalized = re.sub(r'\b\d+\.?\d*\b', 'NUM', normalized)

        # Normalize whitespace
        normalized = re.sub(r'\s+', ' ', normalized)

        return normalized

    def _index_file(self, filepath: str, content: str):
        """Create fingerprints for all windows in a file"""
        lines = content.split('\n')
        normalized_lines = []

        for line in lines:
            norm = self._normalize_line(line)
            normalized_lines.append(norm)

        # Create sliding window fingerprints
        for start in range(len(normalized_lines) - self.min_lines + 1):
            window = normalized_lines[start:start + self.min_lines]

            # Skip windows that are mostly empty
            non_empty = [l for l in window if l]
            if len(non_empty) < self.min_lines // 2:
                continue

            # Skip trivial blocks (just closing braces, etc.)
            total_tokens = sum(len(l.split()) for l in window)
            if total_tokens < MIN_TOKENS:
                continue

            fingerprint = hashlib.md5('\n'.join(window).encode()).hexdigest()
            self._fingerprints[fingerprint].append((filepath, start + 1))  # 1-indexed

    def _find_matches(self) -> List[DuplicationMatch]:
        """Find all duplicate blocks from the fingerprint index"""
        matches = []
        seen_pairs: Set[Tuple[str, int, str, int]] = set()

        for fingerprint, locations in self._fingerprints.items():
            if len(locations) < 2:
                continue

            # Compare all pairs at this fingerprint
            for i in range(len(locations)):
                for j in range(i + 1, len(locations)):
                    file_a, line_a = locations[i]
                    file_b, line_b = locations[j]

                    # Skip self-overlapping matches
                    if file_a == file_b and abs(line_a - line_b) < self.min_lines:
                        continue

                    # Deduplicate
                    pair_key = (file_a, line_a, file_b, line_b)
                    reverse_key = (file_b, line_b, file_a, line_a)
                    if pair_key in seen_pairs or reverse_key in seen_pairs:
                        continue
                    seen_pairs.add(pair_key)

                    matches.append(DuplicationMatch(
                        block_a=CodeBlock(
                            file=file_a,
                            start_line=line_a,
                            end_line=line_a + self.min_lines - 1,
                            raw_lines=[],
                            normalized="",
                            fingerprint=fingerprint,
                        ),
                        block_b=CodeBlock(
                            file=file_b,
                            start_line=line_b,
                            end_line=line_b + self.min_lines - 1,
                            raw_lines=[],
                            normalized="",
                            fingerprint=fingerprint,
                        ),
                        duplicate_lines=self.min_lines,
                        similarity=1.0,
                    ))

        # Merge adjacent matches (extend duplicate blocks)
        return self._merge_adjacent(matches)

    def _merge_adjacent(self, matches: List[DuplicationMatch]) -> List[DuplicationMatch]:
        """Merge adjacent duplicate blocks into larger blocks"""
        if not matches:
            return []

        # Sort by file pair and starting line
        matches.sort(key=lambda m: (m.block_a.file, m.block_b.file,
                                     m.block_a.start_line, m.block_b.start_line))

        merged = []
        current = matches[0]

        for m in matches[1:]:
            # Check if this match is adjacent to current
            if (m.block_a.file == current.block_a.file and
                m.block_b.file == current.block_b.file and
                m.block_a.start_line <= current.block_a.end_line + 1 and
                m.block_b.start_line <= current.block_b.end_line + 1):
                # Extend current block
                current = DuplicationMatch(
                    block_a=CodeBlock(
                        file=current.block_a.file,
                        start_line=current.block_a.start_line,
                        end_line=max(current.block_a.end_line, m.block_a.end_line),
                        raw_lines=[], normalized="", fingerprint="",
                    ),
                    block_b=CodeBlock(
                        file=current.block_b.file,
                        start_line=current.block_b.start_line,
                        end_line=max(current.block_b.end_line, m.block_b.end_line),
                        raw_lines=[], normalized="", fingerprint="",
                    ),
                    duplicate_lines=max(current.block_a.end_line, m.block_a.end_line) - current.block_a.start_line + 1,
                    similarity=1.0,
                )
            else:
                merged.append(current)
                current = m

        merged.append(current)
        return merged

    def _match_to_vulnerability(self, match: DuplicationMatch) -> Vulnerability:
        is_cross_file = match.block_a.file != match.block_b.file
        location_b = (f"{match.block_b.file}:{match.block_b.start_line}-{match.block_b.end_line}"
                      if is_cross_file
                      else f"lines {match.block_b.start_line}-{match.block_b.end_line}")

        return Vulnerability(
            id=str(uuid.uuid4())[:8],
            type=VulnerabilityType.SECURITY_MISCONFIGURATION,
            severity=Severity.INFO,
            title=f"[Duplication] {match.duplicate_lines} duplicate lines "
                  f"({'cross-file' if is_cross_file else 'same file'})",
            description=f"Code block at lines {match.block_a.start_line}-{match.block_a.end_line} "
                        f"is duplicated at {location_b}. "
                        f"Duplicated code means security fixes must be applied in multiple places, "
                        f"increasing the risk of inconsistent patching.",
            file=match.block_a.file,
            line=match.block_a.start_line,
            code_snippet=f"Lines {match.block_a.start_line}-{match.block_a.end_line} "
                         f"duplicated at {location_b}",
            cwe="CWE-1041",
            owasp=None,
            fix_recommendation="Extract the duplicated code into a shared function or module "
                               "to ensure consistent behavior and easier security patching.",
            confidence=0.7,
            references=[
                "https://cwe.mitre.org/data/definitions/1041.html",
            ]
        )
