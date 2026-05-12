#!/usr/bin/env python3
"""
NodeSecScan - Security Vulnerability Scanner for Node.js Backend Systems

This scanner detects security vulnerabilities in Node.js applications using:
1. TAINT ANALYSIS - Tracks untrusted data from sources (req.body, etc.) to sinks (SQL, exec, etc.)
2. DEPENDENCY SCANNING - Checks npm packages against the OSV vulnerability database
3. RULE ENGINE - Pattern-based detection of insecure configurations
4. SECRET DETECTION - Finds hardcoded credentials using patterns + entropy analysis

Usage:
    python main.py /path/to/nodejs/project
    python main.py /path/to/nodejs/project --output report.json
"""
import os
import sys
import json
import asyncio
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from models import (
    Vulnerability, DependencyVulnerability, ScanSummary, 
    ScanResult, Severity
)
from taint_analyzer import NodeJSTaintAnalyzer
from dependency_scanner import NpmDependencyScanner
from rule_engine import NodeJSRuleEngine
from secret_scanner import SecretScanner
from report_generator import generate_html_report


# File extensions to scan
SCANNABLE_EXTENSIONS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']

# Directories to exclude
EXCLUDED_DIRS = [
    'node_modules', '.git', 'dist', 'build', '.next', 
    'coverage', '.nyc_output', '__tests__', '__mocks__'
]


def print_banner():
    """Print the scanner banner"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║     _   _           _      ____            ____                ║
║    | \\ | | ___   __| | ___/ ___|  ___  ___|  _ \\ ___ _   _ ___ ║
║    |  \\| |/ _ \\ / _` |/ _ \\___ \\ / _ \\/ __| |_) / _ \\ | | / __|║
║    | |\\  | (_) | (_| |  __/___) |  __/ (__|  __/  __/ |_| \\__ \\║
║    |_| \\_|\\___/ \\__,_|\\___|____/ \\___|\\___|_|   \\___|\\__,_|___/║
║                                                                 ║
║    Security Vulnerability Scanner for Node.js Backend Systems  ║
║    Version 1.0.0                                                ║
╚═══════════════════════════════════════════════════════════════╝
"""
    print(banner)


def collect_files(project_path: Path) -> List[Path]:
    """
    Recursively collect all JavaScript/TypeScript files to scan.
    Excludes node_modules, build directories, etc.
    """
    files = []
    
    for root, dirs, filenames in os.walk(project_path):
        # Remove excluded directories from traversal
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS and not d.startswith('.')]
        
        for filename in filenames:
            ext = Path(filename).suffix.lower()
            if ext in SCANNABLE_EXTENSIONS:
                filepath = Path(root) / filename
                # Skip large files (>1MB)
                if filepath.stat().st_size < 1_000_000:
                    files.append(filepath)
    
    return files


def calculate_summary(vulns: List[Vulnerability], 
                     dep_vulns: List[DependencyVulnerability]) -> ScanSummary:
    """
    Calculate security summary and grade from vulnerabilities.
    
    Scoring Algorithm:
    - Start with 100 points
    - Deduct based on severity:
      - CRITICAL: -25 points each
      - HIGH: -15 points each
      - MEDIUM: -5 points each
      - LOW: -2 points each
    - Minimum score is 0
    
    Grading:
    - A: 90-100
    - B: 80-89
    - C: 70-79
    - D: 60-69
    - F: 0-59
    """
    all_issues = vulns + dep_vulns
    
    critical = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.CRITICAL)
    high = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.HIGH)
    medium = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.MEDIUM)
    low = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.LOW)
    
    total = len(all_issues)
    
    # Calculate score
    penalty = (critical * 25) + (high * 15) + (medium * 5) + (low * 2)
    score = max(0, min(100, 100 - penalty))
    
    # Assign grade
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    
    return ScanSummary(
        total_issues=total,
        critical_count=critical,
        high_count=high,
        medium_count=medium,
        low_count=low,
        security_score=round(score, 1),
        grade=grade
    )


def print_results(result: ScanResult):
    """Print scan results to console with colors"""
    
    # ANSI color codes
    RED = '\033[91m'
    ORANGE = '\033[93m'
    YELLOW = '\033[33m'
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    BOLD = '\033[1m'
    RESET = '\033[0m'
    
    severity_colors = {
        Severity.CRITICAL: RED,
        Severity.HIGH: ORANGE,
        Severity.MEDIUM: YELLOW,
        Severity.LOW: GREEN,
        Severity.INFO: BLUE,
    }
    
    grade_colors = {
        'A': GREEN, 'B': GREEN, 'C': YELLOW, 'D': ORANGE, 'F': RED
    }
    
    print(f"\n{'='*70}")
    print(f"{BOLD}SCAN RESULTS{RESET}")
    print(f"{'='*70}")
    
    # Summary
    s = result.summary
    grade_color = grade_colors.get(s.grade, RESET)
    
    print(f"\n{BOLD}Project:{RESET} {result.project_name}")
    print(f"{BOLD}Files Scanned:{RESET} {result.files_scanned}")
    print(f"{BOLD}Lines of Code:{RESET} {result.lines_of_code:,}")
    
    print(f"\n{BOLD}Security Grade:{RESET} {grade_color}{BOLD}{s.grade}{RESET} ({s.security_score}/100)")
    
    print(f"\n{BOLD}Issues Found:{RESET} {s.total_issues}")
    if s.critical_count:
        print(f"  {RED}● CRITICAL:{RESET} {s.critical_count}")
    if s.high_count:
        print(f"  {ORANGE}● HIGH:{RESET} {s.high_count}")
    if s.medium_count:
        print(f"  {YELLOW}● MEDIUM:{RESET} {s.medium_count}")
    if s.low_count:
        print(f"  {GREEN}● LOW:{RESET} {s.low_count}")
    
    # Code vulnerabilities
    if result.vulnerabilities:
        print(f"\n{'-'*70}")
        print(f"{BOLD}CODE VULNERABILITIES ({len(result.vulnerabilities)}){RESET}")
        print(f"{'-'*70}")
        
        for vuln in result.vulnerabilities:
            color = severity_colors.get(vuln.severity, RESET)
            print(f"\n{color}[{vuln.severity.value}]{RESET} {BOLD}{vuln.title}{RESET}")
            print(f"  File: {vuln.file}:{vuln.line}")
            print(f"  {vuln.description}")
            print(f"  Code: {vuln.code_snippet[:80]}...")
            if vuln.cwe:
                print(f"  CWE: {vuln.cwe}")
            print(f"  {BLUE}Fix:{RESET} {vuln.fix_recommendation}")
            
            if vuln.data_flow:
                print(f"  {BOLD}Data Flow:{RESET}")
                for node in vuln.data_flow:
                    print(f"    → [{node.node_type}] Line {node.line}: {node.code[:60]}...")
    
    # Dependency vulnerabilities
    if result.dependency_vulnerabilities:
        print(f"\n{'-'*70}")
        print(f"{BOLD}VULNERABLE DEPENDENCIES ({len(result.dependency_vulnerabilities)}){RESET}")
        print(f"{'-'*70}")
        
        for vuln in result.dependency_vulnerabilities:
            color = severity_colors.get(vuln.severity, RESET)
            print(f"\n{color}[{vuln.severity.value}]{RESET} {BOLD}{vuln.package_name}@{vuln.installed_version}{RESET}")
            if vuln.cve_id:
                print(f"  CVE: {vuln.cve_id}")
            print(f"  Vulnerable: {vuln.vulnerable_versions}")
            print(f"  {vuln.description}")
            if vuln.fixed_version:
                print(f"  {GREEN}Fix:{RESET} Upgrade to version {vuln.fixed_version} or later")
    
    if not result.vulnerabilities and not result.dependency_vulnerabilities:
        print(f"\n{GREEN}✓ No vulnerabilities found!{RESET}")
    
    print(f"\n{'='*70}")


def save_report(result: ScanResult, output_path: str):
    """Save scan results to JSON file"""
    
    def serialize(obj):
        if hasattr(obj, '__dict__'):
            d = {}
            for k, v in obj.__dict__.items():
                if isinstance(v, list):
                    d[k] = [serialize(item) for item in v]
                elif hasattr(v, 'value'):  # Enum
                    d[k] = v.value
                else:
                    d[k] = serialize(v)
            return d
        return obj
    
    data = serialize(result)
    data['scan_date'] = datetime.now().isoformat()
    
    with open(output_path, 'w') as f:
        json.dump(data, f, indent=2, default=str)
    
    print(f"\nReport saved to: {output_path}")


async def run_scan(project_path: Path, skip_deps: bool = False) -> ScanResult:
    """
    Execute the full security scan.
    
    Steps:
    1. Collect all JavaScript/TypeScript files
    2. For each file, run:
       - Taint analysis (data flow tracking)
       - Rule engine (pattern matching)
       - Secret detection
    3. Run npm dependency scanning on package.json files
    4. Aggregate results and calculate security score
    """
    print(f"\nScanning: {project_path}")
    
    all_vulnerabilities: List[Vulnerability] = []
    dep_vulnerabilities: List[DependencyVulnerability] = []
    
    # Initialize scanners
    taint_analyzer = NodeJSTaintAnalyzer()
    rule_engine = NodeJSRuleEngine()
    secret_scanner = SecretScanner()
    
    # Collect files
    files = collect_files(project_path)
    print(f"Found {len(files)} JavaScript/TypeScript files to scan")
    
    total_lines = 0
    
    # Scan each file
    for idx, filepath in enumerate(files):
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            total_lines += len(content.split('\n'))
            rel_path = str(filepath.relative_to(project_path))
            
            # Progress indicator
            if (idx + 1) % 10 == 0 or idx == 0:
                print(f"  Scanning: {idx + 1}/{len(files)} files...")
            
            # Taint analysis
            taint_vulns = taint_analyzer.analyze(content, rel_path)
            all_vulnerabilities.extend(taint_vulns)
            
            # Rule engine
            rule_vulns = rule_engine.scan(content, rel_path)
            all_vulnerabilities.extend(rule_vulns)
            
            # Secret detection
            secret_vulns = secret_scanner.scan(content, rel_path)
            all_vulnerabilities.extend(secret_vulns)
            
        except Exception as e:
            print(f"  Warning: Error scanning {filepath}: {e}")
    
    # Dependency scanning
    if not skip_deps:
        print("\nScanning npm dependencies...")
        dep_scanner = NpmDependencyScanner()
        try:
            dep_vulnerabilities = await dep_scanner.scan(project_path)
            print(f"  Found {len(dep_vulnerabilities)} vulnerable packages")
        except Exception as e:
            print(f"  Warning: Dependency scan failed: {e}")
    
    # Calculate summary
    summary = calculate_summary(all_vulnerabilities, dep_vulnerabilities)
    
    # Create result
    result = ScanResult(
        project_name=project_path.name,
        files_scanned=len(files),
        lines_of_code=total_lines,
        summary=summary,
        vulnerabilities=all_vulnerabilities,
        dependency_vulnerabilities=dep_vulnerabilities
    )
    
    return result


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='NodeSecScan - Security Scanner for Node.js Backend Systems'
    )
    parser.add_argument(
        'project_path',
        help='Path to the Node.js project to scan'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output file for JSON report (optional)'
    )
    parser.add_argument(
        '--skip-deps',
        action='store_true',
        help='Skip npm dependency scanning (faster, offline)'
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Quiet mode - minimal output'
    )
    parser.add_argument(
        '--html',
        help='Generate HTML report to specified file'
    )
    
    args = parser.parse_args()
    
    project_path = Path(args.project_path).resolve()
    
    if not project_path.exists():
        print(f"Error: Path does not exist: {project_path}")
        sys.exit(1)
    
    if not args.quiet:
        print_banner()
    
    # Run the scan
    result = asyncio.run(run_scan(project_path, args.skip_deps))
    
    # Print results
    if not args.quiet:
        print_results(result)
    
    # Save report if requested
    if args.output:
        save_report(result, args.output)
    
    # Generate HTML report if requested
    if args.html:
        html_path = generate_html_report(result, args.html)
        print(f"\n🌐 HTML Report generated: {html_path}")
        print(f"   Open in browser: file://{Path(html_path).resolve()}")
    
    # Exit with appropriate code
    if result.summary.critical_count > 0:
        sys.exit(2)  # Critical issues found
    elif result.summary.high_count > 0:
        sys.exit(1)  # High severity issues found
    else:
        sys.exit(0)  # Success


if __name__ == "__main__":
    main()
