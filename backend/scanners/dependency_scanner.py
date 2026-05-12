"""
Dependency Scanner
Scans project dependencies for known vulnerabilities using OSV and NVD databases
"""
import json
import re
import uuid
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
import asyncio

import httpx

from models import DependencyVulnerability, Severity
from config import settings


@dataclass
class Dependency:
    """Represents a project dependency"""
    name: str
    version: str
    ecosystem: str
    file_path: str


class DependencyScanner:
    """
    Scans project dependencies for known vulnerabilities.
    Uses OSV (Open Source Vulnerabilities) database for lookups.
    """
    
    def __init__(self):
        self.osv_api_url = settings.OSV_API_URL
        self.cache: Dict[str, List[Dict]] = {}
    
    async def scan(self, project_path: Path) -> List[DependencyVulnerability]:
        """
        Scan all dependency files in the project.
        
        Args:
            project_path: Path to the project root
            
        Returns:
            List of dependency vulnerabilities
        """
        vulnerabilities = []
        
        # Find and parse all dependency files
        dependencies = self._collect_dependencies(project_path)
        
        # Query OSV for vulnerabilities
        async with httpx.AsyncClient(timeout=30.0) as client:
            for dep in dependencies:
                vulns = await self._check_dependency(client, dep)
                vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def _collect_dependencies(self, project_path: Path) -> List[Dependency]:
        """Collect dependencies from all supported file types"""
        dependencies = []
        
        # Python - requirements.txt
        req_files = list(project_path.rglob('requirements*.txt'))
        for req_file in req_files:
            deps = self._parse_requirements_txt(req_file)
            dependencies.extend(deps)
        
        # Python - Pipfile
        pipfiles = list(project_path.rglob('Pipfile'))
        for pipfile in pipfiles:
            deps = self._parse_pipfile(pipfile)
            dependencies.extend(deps)
        
        # Python - pyproject.toml
        pyprojects = list(project_path.rglob('pyproject.toml'))
        for pyproject in pyprojects:
            deps = self._parse_pyproject(pyproject)
            dependencies.extend(deps)
        
        # Node.js - package.json
        package_files = list(project_path.rglob('package.json'))
        for pkg_file in package_files:
            # Skip node_modules
            if 'node_modules' not in str(pkg_file):
                deps = self._parse_package_json(pkg_file)
                dependencies.extend(deps)
        
        # Ruby - Gemfile.lock
        gemfiles = list(project_path.rglob('Gemfile.lock'))
        for gemfile in gemfiles:
            deps = self._parse_gemfile_lock(gemfile)
            dependencies.extend(deps)
        
        # PHP - composer.json
        composer_files = list(project_path.rglob('composer.json'))
        for composer_file in composer_files:
            if 'vendor' not in str(composer_file):
                deps = self._parse_composer_json(composer_file)
                dependencies.extend(deps)
        
        # Go - go.mod
        go_mods = list(project_path.rglob('go.mod'))
        for go_mod in go_mods:
            deps = self._parse_go_mod(go_mod)
            dependencies.extend(deps)
        
        return dependencies
    
    def _parse_requirements_txt(self, file_path: Path) -> List[Dependency]:
        """Parse Python requirements.txt"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or line.startswith('-'):
                        continue
                    
                    # Parse package==version, package>=version, etc.
                    match = re.match(r'^([a-zA-Z0-9\-_\.]+)(?:[=<>!~]+)?([0-9][a-zA-Z0-9\.\-]*)?', line)
                    if match:
                        name = match.group(1).lower()
                        version = match.group(2) or '*'
                        dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem='PyPI',
                            file_path=str(file_path)
                        ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_pipfile(self, file_path: Path) -> List[Dependency]:
        """Parse Python Pipfile"""
        dependencies = []
        try:
            # Simple TOML parsing for Pipfile
            with open(file_path, 'r') as f:
                content = f.read()
            
            # Extract packages section
            in_packages = False
            for line in content.split('\n'):
                if line.strip() == '[packages]' or line.strip() == '[dev-packages]':
                    in_packages = True
                    continue
                elif line.strip().startswith('['):
                    in_packages = False
                    continue
                
                if in_packages and '=' in line:
                    parts = line.split('=', 1)
                    name = parts[0].strip().strip('"\'').lower()
                    version_str = parts[1].strip().strip('"\'')
                    
                    # Extract version number
                    version_match = re.search(r'[0-9][0-9\.]*', version_str)
                    version = version_match.group() if version_match else '*'
                    
                    if name:
                        dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem='PyPI',
                            file_path=str(file_path)
                        ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_pyproject(self, file_path: Path) -> List[Dependency]:
        """Parse Python pyproject.toml"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                content = f.read()
            
            # Look for dependencies in poetry or standard format
            # Simple regex-based parsing
            dep_pattern = re.compile(r'([a-zA-Z0-9\-_]+)\s*=\s*["\']?\^?~?([0-9][0-9\.]*)')
            
            for match in dep_pattern.finditer(content):
                name = match.group(1).lower()
                version = match.group(2)
                
                # Skip common non-dependency keys
                if name not in ['python', 'version', 'name']:
                    dependencies.append(Dependency(
                        name=name,
                        version=version,
                        ecosystem='PyPI',
                        file_path=str(file_path)
                    ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_package_json(self, file_path: Path) -> List[Dependency]:
        """Parse Node.js package.json"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            for dep_type in ['dependencies', 'devDependencies', 'peerDependencies']:
                if dep_type in data:
                    for name, version_spec in data[dep_type].items():
                        # Extract version number
                        version_match = re.search(r'[0-9][0-9\.]*', str(version_spec))
                        version = version_match.group() if version_match else '*'
                        
                        dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem='npm',
                            file_path=str(file_path)
                        ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_gemfile_lock(self, file_path: Path) -> List[Dependency]:
        """Parse Ruby Gemfile.lock"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                content = f.read()
            
            # Parse specs section
            in_specs = False
            for line in content.split('\n'):
                if 'specs:' in line:
                    in_specs = True
                    continue
                elif line and not line.startswith(' '):
                    in_specs = False
                
                if in_specs:
                    # Match "    gem_name (version)"
                    match = re.match(r'^\s{4}([a-zA-Z0-9\-_]+)\s+\(([0-9][0-9\.]*)', line)
                    if match:
                        dependencies.append(Dependency(
                            name=match.group(1),
                            version=match.group(2),
                            ecosystem='RubyGems',
                            file_path=str(file_path)
                        ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_composer_json(self, file_path: Path) -> List[Dependency]:
        """Parse PHP composer.json"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            for dep_type in ['require', 'require-dev']:
                if dep_type in data:
                    for name, version_spec in data[dep_type].items():
                        # Skip php and ext- requirements
                        if name.startswith('php') or name.startswith('ext-'):
                            continue
                        
                        version_match = re.search(r'[0-9][0-9\.]*', str(version_spec))
                        version = version_match.group() if version_match else '*'
                        
                        dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem='Packagist',
                            file_path=str(file_path)
                        ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    def _parse_go_mod(self, file_path: Path) -> List[Dependency]:
        """Parse Go go.mod"""
        dependencies = []
        try:
            with open(file_path, 'r') as f:
                content = f.read()
            
            # Match require blocks and single requires
            require_pattern = re.compile(r'require\s+(\S+)\s+v?([0-9][0-9\.]*)')
            for match in require_pattern.finditer(content):
                dependencies.append(Dependency(
                    name=match.group(1),
                    version=match.group(2),
                    ecosystem='Go',
                    file_path=str(file_path)
                ))
            
            # Match require blocks
            block_pattern = re.compile(r'require\s*\(([\s\S]*?)\)', re.MULTILINE)
            for block_match in block_pattern.finditer(content):
                block = block_match.group(1)
                for line in block.split('\n'):
                    line = line.strip()
                    if line:
                        parts = line.split()
                        if len(parts) >= 2:
                            name = parts[0]
                            version_match = re.search(r'v?([0-9][0-9\.]*)', parts[1])
                            version = version_match.group(1) if version_match else '*'
                            dependencies.append(Dependency(
                                name=name,
                                version=version,
                                ecosystem='Go',
                                file_path=str(file_path)
                            ))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
        
        return dependencies
    
    async def _check_dependency(self, client: httpx.AsyncClient, 
                                dep: Dependency) -> List[DependencyVulnerability]:
        """Check a single dependency for vulnerabilities using OSV"""
        vulnerabilities = []
        
        # Check cache first
        cache_key = f"{dep.ecosystem}:{dep.name}:{dep.version}"
        if cache_key in self.cache:
            return self._create_vuln_objects(self.cache[cache_key], dep)
        
        try:
            # Query OSV API
            payload = {
                "version": dep.version,
                "package": {
                    "name": dep.name,
                    "ecosystem": dep.ecosystem
                }
            }
            
            response = await client.post(
                self.osv_api_url,
                json=payload
            )
            
            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulns', [])
                
                # Cache the results
                self.cache[cache_key] = vulns
                
                vulnerabilities = self._create_vuln_objects(vulns, dep)
        
        except httpx.TimeoutException:
            print(f"Timeout checking {dep.name}")
        except Exception as e:
            print(f"Error checking {dep.name}: {e}")
        
        return vulnerabilities
    
    def _create_vuln_objects(self, vulns: List[Dict], 
                             dep: Dependency) -> List[DependencyVulnerability]:
        """Create DependencyVulnerability objects from OSV response"""
        vulnerabilities = []
        
        for vuln in vulns:
            severity = self._determine_severity(vuln)
            
            # Get fixed version if available
            fixed_version = None
            for affected in vuln.get('affected', []):
                for range_info in affected.get('ranges', []):
                    for event in range_info.get('events', []):
                        if 'fixed' in event:
                            fixed_version = event['fixed']
                            break
            
            # Get vulnerable version range
            vulnerable_versions = self._get_vulnerable_range(vuln)
            
            vulnerabilities.append(DependencyVulnerability(
                id=str(uuid.uuid4())[:8],
                package_name=dep.name,
                installed_version=dep.version,
                vulnerable_versions=vulnerable_versions,
                fixed_version=fixed_version,
                severity=severity,
                cve_id=self._get_cve_id(vuln),
                description=vuln.get('summary', vuln.get('details', 'No description available')),
                references=[ref.get('url', '') for ref in vuln.get('references', [])][:5]
            ))
        
        return vulnerabilities
    
    def _determine_severity(self, vuln: Dict) -> Severity:
        """Determine severity from OSV vulnerability data"""
        # Check for CVSS score
        for severity_info in vuln.get('severity', []):
            if severity_info.get('type') == 'CVSS_V3':
                score_str = severity_info.get('score', '')
                # Extract base score from CVSS vector
                if score_str:
                    try:
                        # CVSS v3 vectors have base score
                        if 'CVSS:3' in score_str:
                            # Parse from vector or lookup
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
        elif severity_str == 'MODERATE' or severity_str == 'MEDIUM':
            return Severity.MEDIUM
        elif severity_str == 'LOW':
            return Severity.LOW
        
        # Default based on aliases (CVE presence suggests higher severity)
        if any(a.startswith('CVE-') for a in vuln.get('aliases', [])):
            return Severity.MEDIUM
        
        return Severity.LOW
    
    def _get_cve_id(self, vuln: Dict) -> Optional[str]:
        """Extract CVE ID from vulnerability data"""
        # Check aliases
        for alias in vuln.get('aliases', []):
            if alias.startswith('CVE-'):
                return alias
        
        # Check ID
        vuln_id = vuln.get('id', '')
        if vuln_id.startswith('CVE-'):
            return vuln_id
        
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
                    ranges.append(f">={introduced}, <{fixed}")
                elif introduced:
                    ranges.append(f">={introduced}")
                elif fixed:
                    ranges.append(f"<{fixed}")
        
        return "; ".join(ranges) if ranges else "Unknown"

