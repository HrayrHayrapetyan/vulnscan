"""
Web Scanner
Dynamic security scanner for web applications
"""
import re
import uuid
import asyncio
from typing import List, Dict, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from dataclasses import dataclass

import httpx
from bs4 import BeautifulSoup

from models import WebVulnerability, SecurityHeader, Severity, VulnerabilityType
from config import settings


@dataclass
class FormInfo:
    """Information about a web form"""
    action: str
    method: str
    inputs: List[Dict[str, str]]


class WebScanner:
    """
    Performs dynamic security scanning on web applications.
    Tests for common vulnerabilities like XSS, SQLi, and security headers.
    """
    
    def __init__(self):
        self.visited_urls: Set[str] = set()
        self.forms_tested: Set[str] = set()
        self.max_urls = settings.MAX_URLS_TO_CRAWL
        self.max_depth = settings.MAX_CRAWL_DEPTH
        
        # XSS payloads
        self.xss_payloads = [
            '<script>alert(1)</script>',
            '"><script>alert(1)</script>',
            "'-alert(1)-'",
            '<img src=x onerror=alert(1)>',
            '{{7*7}}',  # Template injection
            '${7*7}',   # Template injection
        ]
        
        # SQL injection payloads
        self.sqli_payloads = [
            "' OR '1'='1",
            "1' OR '1'='1' --",
            "1; DROP TABLE users--",
            "' UNION SELECT NULL--",
            "1' AND '1'='1",
            "admin'--",
        ]
        
        # SQL error patterns
        self.sql_error_patterns = [
            r'SQL syntax.*?MySQL',
            r'Warning.*?\Wmysqli?_',
            r'PostgreSQL.*?ERROR',
            r'Warning.*?\Wpg_',
            r'ORA-[0-9]{5}',
            r'Microsoft SQL Server',
            r'SQLite3::',
            r'sqlite_',
            r'SQLSTATE\[',
            r'syntax error.*?SQL',
        ]
        
        # Security headers to check
        self.security_headers = {
            'Strict-Transport-Security': {
                'expected': 'max-age=31536000; includeSubDomains',
                'severity': Severity.MEDIUM,
                'description': 'HSTS header prevents downgrade attacks and cookie hijacking'
            },
            'Content-Security-Policy': {
                'expected': "default-src 'self'",
                'severity': Severity.MEDIUM,
                'description': 'CSP helps prevent XSS and data injection attacks'
            },
            'X-Content-Type-Options': {
                'expected': 'nosniff',
                'severity': Severity.LOW,
                'description': 'Prevents MIME type sniffing'
            },
            'X-Frame-Options': {
                'expected': 'DENY or SAMEORIGIN',
                'severity': Severity.MEDIUM,
                'description': 'Prevents clickjacking attacks'
            },
            'X-XSS-Protection': {
                'expected': '1; mode=block',
                'severity': Severity.LOW,
                'description': 'Enables browser XSS filtering'
            },
            'Referrer-Policy': {
                'expected': 'strict-origin-when-cross-origin',
                'severity': Severity.LOW,
                'description': 'Controls referrer information sent with requests'
            },
            'Permissions-Policy': {
                'expected': 'geolocation=(), microphone=(), camera=()',
                'severity': Severity.LOW,
                'description': 'Controls browser features and APIs'
            },
        }
    
    async def scan(self, base_url: str) -> Tuple[List[WebVulnerability], List[SecurityHeader]]:
        """
        Perform a security scan on a web application.
        
        Args:
            base_url: The base URL to scan
            
        Returns:
            Tuple of (web vulnerabilities, security header results)
        """
        vulnerabilities = []
        
        async with httpx.AsyncClient(
            timeout=30.0,
            follow_redirects=True,
            verify=False  # Allow self-signed certs for testing
        ) as client:
            # Check security headers first
            header_results = await self._check_security_headers(client, base_url)
            
            # Crawl and collect URLs/forms
            urls_to_test, forms = await self._crawl(client, base_url, depth=0)
            
            # Test for XSS
            xss_vulns = await self._test_xss(client, urls_to_test, forms)
            vulnerabilities.extend(xss_vulns)
            
            # Test for SQL injection
            sqli_vulns = await self._test_sqli(client, urls_to_test, forms)
            vulnerabilities.extend(sqli_vulns)
            
            # Test for open redirects
            redirect_vulns = await self._test_open_redirect(client, urls_to_test)
            vulnerabilities.extend(redirect_vulns)
        
        return vulnerabilities, header_results
    
    async def _check_security_headers(self, client: httpx.AsyncClient, 
                                       url: str) -> List[SecurityHeader]:
        """Check for security headers"""
        results = []
        
        try:
            response = await client.get(url)
            headers = response.headers
            
            for header_name, info in self.security_headers.items():
                header_value = headers.get(header_name)
                
                results.append(SecurityHeader(
                    name=header_name,
                    present=header_value is not None,
                    value=header_value,
                    expected=info['expected'],
                    severity=info['severity'] if not header_value else Severity.INFO,
                    description=info['description']
                ))
        
        except Exception as e:
            print(f"Error checking security headers: {e}")
        
        return results
    
    async def _crawl(self, client: httpx.AsyncClient, url: str, 
                     depth: int) -> Tuple[Set[str], List[FormInfo]]:
        """Crawl the website to discover URLs and forms"""
        urls_found = set()
        forms_found = []
        
        if depth > self.max_depth or url in self.visited_urls or len(self.visited_urls) >= self.max_urls:
            return urls_found, forms_found
        
        self.visited_urls.add(url)
        base_domain = urlparse(url).netloc
        
        try:
            response = await client.get(url)
            if 'text/html' not in response.headers.get('content-type', ''):
                return urls_found, forms_found
            
            soup = BeautifulSoup(response.text, 'lxml')
            
            # Extract links
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(url, href)
                parsed = urlparse(full_url)
                
                # Only follow links on same domain
                if parsed.netloc == base_domain and full_url not in self.visited_urls:
                    urls_found.add(full_url)
            
            # Extract forms
            for form in soup.find_all('form'):
                action = form.get('action', '')
                method = form.get('method', 'GET').upper()
                full_action = urljoin(url, action)
                
                inputs = []
                for inp in form.find_all(['input', 'textarea', 'select']):
                    input_name = inp.get('name', '')
                    input_type = inp.get('type', 'text')
                    input_value = inp.get('value', '')
                    
                    if input_name:
                        inputs.append({
                            'name': input_name,
                            'type': input_type,
                            'value': input_value
                        })
                
                if inputs:
                    forms_found.append(FormInfo(
                        action=full_action,
                        method=method,
                        inputs=inputs
                    ))
            
            # Recursively crawl found URLs
            for found_url in list(urls_found):
                sub_urls, sub_forms = await self._crawl(client, found_url, depth + 1)
                urls_found.update(sub_urls)
                forms_found.extend(sub_forms)
        
        except Exception as e:
            print(f"Error crawling {url}: {e}")
        
        return urls_found, forms_found
    
    async def _test_xss(self, client: httpx.AsyncClient, urls: Set[str],
                        forms: List[FormInfo]) -> List[WebVulnerability]:
        """Test for XSS vulnerabilities"""
        vulnerabilities = []
        
        # Test URL parameters
        for url in urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            
            if not params:
                continue
            
            for param_name in params:
                for payload in self.xss_payloads[:3]:  # Limit payloads for speed
                    test_params = {k: v[0] for k, v in params.items()}
                    test_params[param_name] = payload
                    
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
                    
                    try:
                        response = await client.get(test_url)
                        if payload in response.text:
                            vulnerabilities.append(WebVulnerability(
                                id=str(uuid.uuid4())[:8],
                                type=VulnerabilityType.XSS,
                                severity=Severity.HIGH,
                                url=url,
                                method="GET",
                                parameter=param_name,
                                payload=payload,
                                evidence=f"Payload reflected in response",
                                description="Reflected XSS vulnerability detected",
                                fix_recommendation="Implement output encoding and input validation"
                            ))
                            break  # Found vuln for this param, move on
                    except:
                        continue
        
        # Test forms
        for form in forms:
            form_key = f"{form.action}:{form.method}"
            if form_key in self.forms_tested:
                continue
            self.forms_tested.add(form_key)
            
            for payload in self.xss_payloads[:2]:
                data = {}
                for inp in form.inputs:
                    if inp['type'] in ['text', 'search', 'email', 'textarea']:
                        data[inp['name']] = payload
                    elif inp['type'] != 'submit':
                        data[inp['name']] = inp['value'] or 'test'
                
                try:
                    if form.method == 'POST':
                        response = await client.post(form.action, data=data)
                    else:
                        response = await client.get(form.action, params=data)
                    
                    if payload in response.text:
                        vulnerabilities.append(WebVulnerability(
                            id=str(uuid.uuid4())[:8],
                            type=VulnerabilityType.XSS,
                            severity=Severity.HIGH,
                            url=form.action,
                            method=form.method,
                            parameter=str(list(data.keys())),
                            payload=payload,
                            evidence="Payload reflected in response",
                            description="Reflected XSS vulnerability in form",
                            fix_recommendation="Implement output encoding and input validation"
                        ))
                        break
                except:
                    continue
        
        return vulnerabilities
    
    async def _test_sqli(self, client: httpx.AsyncClient, urls: Set[str],
                         forms: List[FormInfo]) -> List[WebVulnerability]:
        """Test for SQL injection vulnerabilities"""
        vulnerabilities = []
        
        # Test URL parameters
        for url in urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            
            if not params:
                continue
            
            for param_name in params:
                for payload in self.sqli_payloads[:3]:
                    test_params = {k: v[0] for k, v in params.items()}
                    test_params[param_name] = payload
                    
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
                    
                    try:
                        response = await client.get(test_url)
                        
                        # Check for SQL errors
                        for pattern in self.sql_error_patterns:
                            if re.search(pattern, response.text, re.IGNORECASE):
                                vulnerabilities.append(WebVulnerability(
                                    id=str(uuid.uuid4())[:8],
                                    type=VulnerabilityType.SQL_INJECTION,
                                    severity=Severity.CRITICAL,
                                    url=url,
                                    method="GET",
                                    parameter=param_name,
                                    payload=payload,
                                    evidence="SQL error message in response",
                                    description="SQL injection vulnerability detected",
                                    fix_recommendation="Use parameterized queries"
                                ))
                                break
                    except:
                        continue
        
        # Test forms
        for form in forms:
            for payload in self.sqli_payloads[:2]:
                data = {}
                for inp in form.inputs:
                    if inp['type'] in ['text', 'search', 'email', 'textarea', 'password']:
                        data[inp['name']] = payload
                    elif inp['type'] != 'submit':
                        data[inp['name']] = inp['value'] or 'test'
                
                try:
                    if form.method == 'POST':
                        response = await client.post(form.action, data=data)
                    else:
                        response = await client.get(form.action, params=data)
                    
                    for pattern in self.sql_error_patterns:
                        if re.search(pattern, response.text, re.IGNORECASE):
                            vulnerabilities.append(WebVulnerability(
                                id=str(uuid.uuid4())[:8],
                                type=VulnerabilityType.SQL_INJECTION,
                                severity=Severity.CRITICAL,
                                url=form.action,
                                method=form.method,
                                parameter=str(list(data.keys())),
                                payload=payload,
                                evidence="SQL error message in response",
                                description="SQL injection vulnerability in form",
                                fix_recommendation="Use parameterized queries"
                            ))
                            break
                except:
                    continue
        
        return vulnerabilities
    
    async def _test_open_redirect(self, client: httpx.AsyncClient, 
                                   urls: Set[str]) -> List[WebVulnerability]:
        """Test for open redirect vulnerabilities"""
        vulnerabilities = []
        redirect_params = ['url', 'redirect', 'next', 'return', 'returnUrl', 
                          'goto', 'destination', 'redir', 'redirect_uri']
        evil_url = 'https://evil.com'
        
        for url in urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            
            for param_name in params:
                if param_name.lower() in redirect_params:
                    test_params = {k: v[0] for k, v in params.items()}
                    test_params[param_name] = evil_url
                    
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
                    
                    try:
                        response = await client.get(test_url, follow_redirects=False)
                        
                        # Check if redirected to evil domain
                        location = response.headers.get('location', '')
                        if evil_url in location or 'evil.com' in location:
                            vulnerabilities.append(WebVulnerability(
                                id=str(uuid.uuid4())[:8],
                                type=VulnerabilityType.OPEN_REDIRECT,
                                severity=Severity.MEDIUM,
                                url=url,
                                method="GET",
                                parameter=param_name,
                                payload=evil_url,
                                evidence=f"Redirect to: {location}",
                                description="Open redirect vulnerability detected",
                                fix_recommendation="Validate redirect URLs against allowlist"
                            ))
                    except:
                        continue
        
        return vulnerabilities

