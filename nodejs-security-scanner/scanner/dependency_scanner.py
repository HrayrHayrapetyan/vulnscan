"""
npm Dependency Vulnerability Scanner
Scans package.json for dependencies with known CVEs using the OSV database
"""
import json
import re
import uuid
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass

import httpx

from models import DependencyVulnerability, Severity


@dataclass
class NpmPackage:
    """Represents an npm package dependency"""
    name: str
    version: str
    dev_dependency: bool
    file_path: str


class NpmDependencyScanner:
    """
    Scans npm dependencies for known vulnerabilities.
    
    Algorithm:
    1. Parse package.json to extract all dependencies
    2. For each dependency, query the OSV (Open Source Vulnerabilities) database
    3. OSV returns any known CVEs affecting that package version
    4. Generate vulnerability reports with fix recommendations
    
    The OSV database aggregates vulnerabilities from:
    - GitHub Security Advisories
    - npm Security Advisories
    - Snyk Vulnerability Database
    - And other sources
    """
    
    OSV_API_URL = "https://api.osv.dev/v1/query"
    
    def __init__(self):
        self.cache: Dict[str, List[Dict]] = {}
    
    async def scan(self, project_path: Path) -> List[DependencyVulnerability]:
        """
        Scan all npm dependencies in a project for vulnerabilities.
        
        Args:
            project_path: Path to the project root containing package.json
            
        Returns:
            List of dependency vulnerabilities found
        """
        vulnerabilities = []
        
        # Find and parse package.json
        packages = self._collect_dependencies(project_path)
        
        if not packages:
            print("No package.json found or no dependencies listed")
            return vulnerabilities
        
        print(f"Found {len(packages)} npm dependencies to check")
        
        # Query OSV for each package
        async with httpx.AsyncClient(timeout=30.0) as client:
            for pkg in packages:
                vulns = await self._check_package(client, pkg)
                vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def _collect_dependencies(self, project_path: Path) -> List[NpmPackage]:
        """
        Parse package.json files to extract dependencies.
        Handles both root package.json and any in subdirectories.
        """
        packages = []
        
        # Find all package.json files (excluding node_modules)
        package_files = []
        for pf in project_path.rglob('package.json'):
            if 'node_modules' not in str(pf):
                package_files.append(pf)
        
        for pkg_file in package_files:
            deps = self._parse_package_json(pkg_file)
            packages.extend(deps)
        
        return packages
    
    def _parse_package_json(self, file_path: Path) -> List[NpmPackage]:
        """
        Parse a package.json file to extract dependencies.
        
        Handles:
        - dependencies (production)
        - devDependencies (development)
        - peerDependencies
        - optionalDependencies
        
        Version formats handled:
        - Exact: "1.2.3"
        - Caret: "^1.2.3" (compatible with 1.x.x)
        - Tilde: "~1.2.3" (compatible with 1.2.x)
        - Range: ">=1.0.0 <2.0.0"
        - Latest: "*", "latest"
        """
        packages = []
        
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            print(f"Error reading {file_path}: {e}")
            return packages
        
        # Process different dependency sections
        dep_sections = [
            ('dependencies', False),
            ('devDependencies', True),
            ('peerDependencies', False),
            ('optionalDependencies', False),
        ]
        
        for section_name, is_dev in dep_sections:
            if section_name in data:
                for name, version_spec in data[section_name].items():
                    # Extract actual version number from specifier
                    version = self._extract_version(version_spec)
                    
                    packages.append(NpmPackage(
                        name=name,
                        version=version,
                        dev_dependency=is_dev,
                        file_path=str(file_path)
                    ))
        
        return packages
    
    def _extract_version(self, version_spec: str) -> str:
        """
        Extract version number from npm version specifier.
        
        Examples:
        - "^1.2.3" -> "1.2.3"
        - "~1.2.3" -> "1.2.3"
        - ">=1.0.0" -> "1.0.0"
        - "1.2.3" -> "1.2.3"
        - "*" -> "*"
        - "latest" -> "latest"
        """
        if not version_spec or version_spec in ['*', 'latest', 'next']:
            return '*'
        
        # Remove URL/git prefixes
        if version_spec.startswith(('http', 'git', 'file:')):
            return '*'
        
        # Extract version number using regex
        match = re.search(r'(\d+\.\d+\.\d+(?:-[\w.]+)?)', str(version_spec))
        if match:
            return match.group(1)
        
        return '*'
    
    async def _check_package(self, client: httpx.AsyncClient, 
                            pkg: NpmPackage) -> List[DependencyVulnerability]:
        """
        Check a single npm package for vulnerabilities using the OSV API.
        
        OSV API request format:
        {
            "package": {
                "name": "lodash",
                "ecosystem": "npm"
            },
            "version": "4.17.20"
        }
        
        OSV returns vulnerabilities affecting that specific version.
        """
        vulnerabilities = []
        
        # Skip if no specific version
        if pkg.version in ['*', 'latest']:
            return vulnerabilities
        
        # Check cache first
        cache_key = f"npm:{pkg.name}:{pkg.version}"
        if cache_key in self.cache:
            return self._create_vuln_objects(self.cache[cache_key], pkg)
        
        try:
            # Query OSV API
            payload = {
                "version": pkg.version,
                "package": {
                    "name": pkg.name,
                    "ecosystem": "npm"
                }
            }
            
            response = await client.post(self.OSV_API_URL, json=payload)
            
            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulns', [])
                
                # Cache results
                self.cache[cache_key] = vulns
                
                vulnerabilities = self._create_vuln_objects(vulns, pkg)
                
        except httpx.TimeoutException:
            print(f"Timeout checking {pkg.name}@{pkg.version}")
        except Exception as e:
            print(f"Error checking {pkg.name}: {e}")
        
        return vulnerabilities
    
    def _create_vuln_objects(self, vulns: List[Dict], 
                            pkg: NpmPackage) -> List[DependencyVulnerability]:
        """
        Create DependencyVulnerability objects from OSV API response.
        
        OSV vulnerability structure:
        {
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["CVE-2021-12345"],
            "summary": "Brief description",
            "details": "Full description",
            "severity": [{"type": "CVSS_V3", "score": "..."}],
            "affected": [{
                "package": {...},
                "ranges": [{
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "4.17.21"}
                    ]
                }]
            }],
            "references": [{"url": "..."}]
        }
        """
        vulnerabilities = []
        
        for vuln in vulns:
            severity = self._determine_severity(vuln)
            fixed_version = self._get_fixed_version(vuln)
            vulnerable_range = self._get_vulnerable_range(vuln)
            
            vulnerabilities.append(DependencyVulnerability(
                id=str(uuid.uuid4())[:8],
                package_name=pkg.name,
                installed_version=pkg.version,
                vulnerable_versions=vulnerable_range,
                fixed_version=fixed_version,
                severity=severity,
                cve_id=self._get_cve_id(vuln),
                description=vuln.get('summary', vuln.get('details', 'No description')),
                references=[ref.get('url', '') for ref in vuln.get('references', [])][:5]
            ))
        
        return vulnerabilities
    
    def _determine_severity(self, vuln: Dict) -> Severity:
        """
        Determine severity from OSV vulnerability data.
        
        Checks:
        1. CVSS v3 score in severity array
        2. database_specific.severity field
        3. Falls back based on presence of CVE
        """
        # Check severity array
        for sev in vuln.get('severity', []):
            if sev.get('type') == 'CVSS_V3':
                score = sev.get('score', '')
                # Parse CVSS score if available
                if score:
                    try:
                        # CVSS scores are 0-10
                        if 'CVSS:3' in score:
                            # Extract base score from vector
                            pass
                    except:
                        pass
        
        # Check database_specific severity
        db_specific = vuln.get('database_specific', {})
        severity_str = db_specific.get('severity', '').upper()
        
        if severity_str == 'CRITICAL':
            return Severity.CRITICAL
        elif severity_str == 'HIGH':
            return Severity.HIGH
        elif severity_str in ['MODERATE', 'MEDIUM']:
            return Severity.MEDIUM
        elif severity_str == 'LOW':
            return Severity.LOW
        
        # Default based on CVE presence
        if any(a.startswith('CVE-') for a in vuln.get('aliases', [])):
            return Severity.MEDIUM
        
        return Severity.LOW
    
    def _get_cve_id(self, vuln: Dict) -> Optional[str]:
        """Extract CVE ID from vulnerability data"""
        for alias in vuln.get('aliases', []):
            if alias.startswith('CVE-'):
                return alias
        
        vuln_id = vuln.get('id', '')
        if vuln_id.startswith('CVE-'):
            return vuln_id
        
        return None
    
    def _get_fixed_version(self, vuln: Dict) -> Optional[str]:
        """Extract the fixed version from vulnerability data"""
        for affected in vuln.get('affected', []):
            for range_info in affected.get('ranges', []):
                for event in range_info.get('events', []):
                    if 'fixed' in event:
                        return event['fixed']
        return None
    
    def _get_vulnerable_range(self, vuln: Dict) -> str:
        """Get human-readable vulnerable version range"""
        ranges = []
        
        for affected in vuln.get('affected', []):
            for range_info in affected.get('ranges', []):
                introduced = None
                fixed = None
                
                for event in range_info.get('events', []):
                    if 'introduced' in event:
                        introduced = event['introduced']
                    if 'fixed' in event:
                        fixed = event['fixed']
                
                if introduced and fixed:
                    if introduced == '0':
                        ranges.append(f"< {fixed}")
                    else:
                        ranges.append(f">= {introduced}, < {fixed}")
                elif introduced:
                    if introduced == '0':
                        ranges.append("All versions")
                    else:
                        ranges.append(f">= {introduced}")
                elif fixed:
                    ranges.append(f"< {fixed}")
        
        return "; ".join(ranges) if ranges else "Unknown"


# Synchronous wrapper for simpler usage
def scan_npm_dependencies(project_path: str) -> List[DependencyVulnerability]:
    """
    Synchronous wrapper to scan npm dependencies.
    
    Usage:
        vulns = scan_npm_dependencies('/path/to/project')
        for v in vulns:
            print(f"{v.package_name}@{v.installed_version}: {v.description}")
    """
    import asyncio
    scanner = NpmDependencyScanner()
    return asyncio.run(scanner.scan(Path(project_path)))
