"""
Report Generator
Generates HTML and JSON reports from scan results
"""
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
import json

# Ensure backend directory is on path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from jinja2 import Environment, BaseLoader

from models import ScanResult, Severity


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnScan Security Report - {{ result.project_name }}</title>
    <style>
        :root {
            --bg-primary: #0d1117;
            --bg-secondary: #161b22;
            --bg-tertiary: #21262d;
            --text-primary: #f0f6fc;
            --text-secondary: #8b949e;
            --border-color: #30363d;
            --critical: #f85149;
            --high: #db6d28;
            --medium: #d29922;
            --low: #3fb950;
            --info: #58a6ff;
            --accent: #7c3aed;
        }
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
        }
        
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 2rem;
        }
        
        header {
            background: linear-gradient(135deg, var(--accent) 0%, #4f46e5 100%);
            padding: 3rem 2rem;
            margin-bottom: 2rem;
            border-radius: 16px;
        }
        
        header h1 {
            font-size: 2.5rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
        }
        
        header .meta {
            color: rgba(255,255,255,0.8);
            font-size: 0.95rem;
        }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .summary-card {
            background: var(--bg-secondary);
            border-radius: 12px;
            padding: 1.5rem;
            border: 1px solid var(--border-color);
        }
        
        .summary-card.grade {
            text-align: center;
        }
        
        .grade-circle {
            width: 100px;
            height: 100px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 3rem;
            font-weight: 700;
            margin: 0 auto 1rem;
        }
        
        .grade-A { background: linear-gradient(135deg, #22c55e, #16a34a); }
        .grade-B { background: linear-gradient(135deg, #84cc16, #65a30d); }
        .grade-C { background: linear-gradient(135deg, #eab308, #ca8a04); }
        .grade-D { background: linear-gradient(135deg, #f97316, #ea580c); }
        .grade-F { background: linear-gradient(135deg, #ef4444, #dc2626); }
        
        .summary-card h3 {
            color: var(--text-secondary);
            font-size: 0.85rem;
            font-weight: 500;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 0.5rem;
        }
        
        .summary-card .value {
            font-size: 2rem;
            font-weight: 700;
        }
        
        .severity-breakdown {
            display: flex;
            gap: 1rem;
            flex-wrap: wrap;
            margin-top: 1rem;
        }
        
        .severity-item {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            font-size: 0.9rem;
        }
        
        .severity-dot {
            width: 12px;
            height: 12px;
            border-radius: 50%;
        }
        
        .severity-dot.critical { background: var(--critical); }
        .severity-dot.high { background: var(--high); }
        .severity-dot.medium { background: var(--medium); }
        .severity-dot.low { background: var(--low); }
        .severity-dot.info { background: var(--info); }
        
        .section {
            background: var(--bg-secondary);
            border-radius: 12px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
            border: 1px solid var(--border-color);
        }
        
        .section h2 {
            font-size: 1.25rem;
            margin-bottom: 1rem;
            padding-bottom: 0.75rem;
            border-bottom: 1px solid var(--border-color);
        }
        
        .vulnerability {
            background: var(--bg-tertiary);
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
            border-left: 4px solid;
        }
        
        .vulnerability.CRITICAL { border-left-color: var(--critical); }
        .vulnerability.HIGH { border-left-color: var(--high); }
        .vulnerability.MEDIUM { border-left-color: var(--medium); }
        .vulnerability.LOW { border-left-color: var(--low); }
        .vulnerability.INFO { border-left-color: var(--info); }
        
        .vuln-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.75rem;
        }
        
        .vuln-title {
            font-weight: 600;
            font-size: 1rem;
        }
        
        .severity-badge {
            font-size: 0.75rem;
            font-weight: 600;
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            text-transform: uppercase;
        }
        
        .severity-badge.CRITICAL { background: var(--critical); }
        .severity-badge.HIGH { background: var(--high); }
        .severity-badge.MEDIUM { background: var(--medium); color: #000; }
        .severity-badge.LOW { background: var(--low); color: #000; }
        .severity-badge.INFO { background: var(--info); }
        
        .vuln-location {
            color: var(--text-secondary);
            font-size: 0.875rem;
            margin-bottom: 0.5rem;
        }
        
        .vuln-description {
            font-size: 0.9rem;
            margin-bottom: 0.75rem;
        }
        
        .code-snippet {
            background: var(--bg-primary);
            border-radius: 6px;
            padding: 0.75rem 1rem;
            font-family: 'Fira Code', 'Consolas', monospace;
            font-size: 0.85rem;
            overflow-x: auto;
            margin-bottom: 0.75rem;
            border: 1px solid var(--border-color);
        }
        
        .vuln-fix {
            background: rgba(59, 130, 246, 0.1);
            border-radius: 6px;
            padding: 0.75rem 1rem;
            font-size: 0.875rem;
            border: 1px solid rgba(59, 130, 246, 0.3);
        }
        
        .vuln-fix strong {
            color: var(--info);
        }
        
        .data-flow {
            margin: 1rem 0;
            padding: 0.75rem;
            background: var(--bg-primary);
            border-radius: 6px;
        }
        
        .flow-node {
            padding: 0.5rem;
            margin: 0.25rem 0;
            border-left: 2px solid var(--accent);
            padding-left: 1rem;
        }
        
        .flow-node.source { border-left-color: var(--critical); }
        .flow-node.sink { border-left-color: var(--high); }
        .flow-node.propagation { border-left-color: var(--medium); }
        
        .no-issues {
            text-align: center;
            padding: 3rem;
            color: var(--text-secondary);
        }
        
        .no-issues .icon {
            font-size: 4rem;
            margin-bottom: 1rem;
        }
        
        footer {
            text-align: center;
            padding: 2rem;
            color: var(--text-secondary);
            font-size: 0.875rem;
        }
        
        @media (max-width: 768px) {
            .container {
                padding: 1rem;
            }
            
            header h1 {
                font-size: 1.75rem;
            }
            
            .summary-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ Security Scan Report</h1>
            <div class="meta">
                <strong>{{ result.project_name }}</strong> • 
                Scanned {{ result.scan_date.strftime('%B %d, %Y at %H:%M') }} • 
                Duration: {{ "%.1f"|format(result.duration_seconds) }}s
            </div>
        </header>
        
        <div class="summary-grid">
            <div class="summary-card grade">
                <div class="grade-circle grade-{{ result.summary.grade }}">
                    {{ result.summary.grade }}
                </div>
                <h3>Security Grade</h3>
                <div class="value" style="font-size: 1.5rem;">{{ result.summary.security_score }}/100</div>
            </div>
            
            <div class="summary-card">
                <h3>Total Issues</h3>
                <div class="value">{{ result.summary.total_issues }}</div>
                <div class="severity-breakdown">
                    <div class="severity-item">
                        <div class="severity-dot critical"></div>
                        {{ result.summary.critical_count }} Critical
                    </div>
                    <div class="severity-item">
                        <div class="severity-dot high"></div>
                        {{ result.summary.high_count }} High
                    </div>
                    <div class="severity-item">
                        <div class="severity-dot medium"></div>
                        {{ result.summary.medium_count }} Medium
                    </div>
                    <div class="severity-item">
                        <div class="severity-dot low"></div>
                        {{ result.summary.low_count }} Low
                    </div>
                </div>
            </div>
            
            <div class="summary-card">
                <h3>Files Scanned</h3>
                <div class="value">{{ result.files_scanned }}</div>
            </div>
            
            <div class="summary-card">
                <h3>Lines of Code</h3>
                <div class="value">{{ "{:,}".format(result.lines_of_code) }}</div>
            </div>
        </div>
        
        {% if result.vulnerabilities %}
        <div class="section">
            <h2>🔍 Code Vulnerabilities ({{ result.vulnerabilities|length }})</h2>
            {% for vuln in result.vulnerabilities %}
            <div class="vulnerability {{ vuln.severity.value }}">
                <div class="vuln-header">
                    <span class="vuln-title">{{ vuln.title }}</span>
                    <span class="severity-badge {{ vuln.severity.value }}">{{ vuln.severity.value }}</span>
                </div>
                <div class="vuln-location">
                    📄 {{ vuln.file }}:{{ vuln.line }}
                    {% if vuln.cwe %}• {{ vuln.cwe }}{% endif %}
                </div>
                <div class="vuln-description">{{ vuln.description }}</div>
                <div class="code-snippet">{{ vuln.code_snippet }}</div>
                {% if vuln.data_flow %}
                <div class="data-flow">
                    <strong>Data Flow:</strong>
                    {% for node in vuln.data_flow %}
                    <div class="flow-node {{ node.node_type }}">
                        <strong>{{ node.node_type|title }}</strong> (line {{ node.line }}): <code>{{ node.code }}</code>
                    </div>
                    {% endfor %}
                </div>
                {% endif %}
                <div class="vuln-fix">
                    <strong>💡 Fix:</strong> {{ vuln.fix_recommendation }}
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if result.dependency_vulnerabilities %}
        <div class="section">
            <h2>📦 Dependency Vulnerabilities ({{ result.dependency_vulnerabilities|length }})</h2>
            {% for vuln in result.dependency_vulnerabilities %}
            <div class="vulnerability {{ vuln.severity.value }}">
                <div class="vuln-header">
                    <span class="vuln-title">{{ vuln.package_name }} {{ vuln.installed_version }}</span>
                    <span class="severity-badge {{ vuln.severity.value }}">{{ vuln.severity.value }}</span>
                </div>
                <div class="vuln-location">
                    {% if vuln.cve_id %}🔖 {{ vuln.cve_id }} • {% endif %}
                    Vulnerable: {{ vuln.vulnerable_versions }}
                </div>
                <div class="vuln-description">{{ vuln.description }}</div>
                {% if vuln.fixed_version %}
                <div class="vuln-fix">
                    <strong>💡 Fix:</strong> Upgrade to version {{ vuln.fixed_version }} or later
                </div>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if result.web_vulnerabilities %}
        <div class="section">
            <h2>🌐 Web Vulnerabilities ({{ result.web_vulnerabilities|length }})</h2>
            {% for vuln in result.web_vulnerabilities %}
            <div class="vulnerability {{ vuln.severity.value }}">
                <div class="vuln-header">
                    <span class="vuln-title">{{ vuln.type.value }}</span>
                    <span class="severity-badge {{ vuln.severity.value }}">{{ vuln.severity.value }}</span>
                </div>
                <div class="vuln-location">
                    🔗 {{ vuln.method }} {{ vuln.url }}
                    {% if vuln.parameter %}• Parameter: {{ vuln.parameter }}{% endif %}
                </div>
                <div class="vuln-description">{{ vuln.description }}</div>
                {% if vuln.payload %}
                <div class="code-snippet">Payload: {{ vuln.payload }}</div>
                {% endif %}
                <div class="vuln-fix">
                    <strong>💡 Fix:</strong> {{ vuln.fix_recommendation }}
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if result.security_headers %}
        <div class="section">
            <h2>🔒 Security Headers</h2>
            {% for header in result.security_headers %}
            <div class="vulnerability {{ 'INFO' if header.present else header.severity.value }}">
                <div class="vuln-header">
                    <span class="vuln-title">{{ header.name }}</span>
                    <span class="severity-badge {{ 'INFO' if header.present else header.severity.value }}">
                        {{ '✓ Present' if header.present else '✗ Missing' }}
                    </span>
                </div>
                <div class="vuln-description">{{ header.description }}</div>
                {% if header.present %}
                <div class="code-snippet">{{ header.value }}</div>
                {% else %}
                <div class="vuln-fix">
                    <strong>💡 Recommended:</strong> {{ header.expected }}
                </div>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if not result.vulnerabilities and not result.dependency_vulnerabilities and not result.web_vulnerabilities %}
        <div class="section">
            <div class="no-issues">
                <div class="icon">🎉</div>
                <h3>No vulnerabilities detected!</h3>
                <p>Your code passed all security checks.</p>
            </div>
        </div>
        {% endif %}
        
        <footer>
            Generated by VulnScan Security Scanner • {{ result.scan_date.strftime('%Y-%m-%d %H:%M:%S') }}
        </footer>
    </div>
</body>
</html>
"""


def generate_report(result: ScanResult, output_dir: Path) -> Path:
    """
    Generate a JSON report from scan results.
    
    Args:
        result: The scan result object
        output_dir: Directory to save the report
        
    Returns:
        Path to the generated report
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    
    filename = f"vulnscan_report_{result.scan_id}.json"
    output_path = output_dir / filename
    
    with open(output_path, 'w') as f:
        json.dump(result.model_dump(mode='json'), f, indent=2, default=str)
    
    return output_path


def generate_html_report(result: ScanResult, output_dir: Path) -> Path:
    """
    Generate an HTML report from scan results.
    
    Args:
        result: The scan result object
        output_dir: Directory to save the report
        
    Returns:
        Path to the generated HTML report
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    
    env = Environment(loader=BaseLoader())
    template = env.from_string(HTML_TEMPLATE)
    
    html_content = template.render(result=result)
    
    filename = f"vulnscan_report_{result.scan_id}.html"
    output_path = output_dir / filename
    
    with open(output_path, 'w') as f:
        f.write(html_content)
    
    return output_path

