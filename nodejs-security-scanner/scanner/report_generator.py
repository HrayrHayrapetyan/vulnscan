"""
HTML Report Generator for Node.js Security Scanner
Generates beautiful, interactive HTML reports from scan results
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List
try:
    from .models import ScanResult, Severity
except ImportError:
    from models import ScanResult, Severity


def generate_html_report(result: ScanResult, output_path: str = None) -> str:
    """Generate an HTML report from scan results"""
    
    if output_path is None:
        output_path = f"security-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
    
    html = _build_html(result)
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    
    return output_path


def _get_severity_color(severity: str) -> str:
    """Get color for severity level"""
    colors = {
        'critical': '#dc2626',
        'high': '#ea580c',
        'medium': '#ca8a04',
        'low': '#16a34a',
        'info': '#2563eb'
    }
    return colors.get(severity.lower(), '#6b7280')


def _get_severity_bg(severity: str) -> str:
    """Get background color for severity level"""
    colors = {
        'critical': '#fef2f2',
        'high': '#fff7ed',
        'medium': '#fefce8',
        'low': '#f0fdf4',
        'info': '#eff6ff'
    }
    return colors.get(severity.lower(), '#f9fafb')


def _get_grade_color(grade: str) -> str:
    """Get color for security grade"""
    colors = {
        'A+': '#059669', 'A': '#10b981', 'A-': '#34d399',
        'B+': '#84cc16', 'B': '#a3e635', 'B-': '#bef264',
        'C+': '#facc15', 'C': '#fbbf24', 'C-': '#f59e0b',
        'D+': '#fb923c', 'D': '#f97316', 'D-': '#ea580c',
        'F': '#dc2626'
    }
    return colors.get(grade, '#dc2626')


def _calculate_grade(result: ScanResult) -> tuple:
    """Calculate security grade and score"""
    total_issues = len(result.vulnerabilities) + len(result.dependency_vulnerabilities)
    
    # Calculate weighted score
    critical = sum(1 for v in result.vulnerabilities if v.severity == Severity.CRITICAL)
    critical += sum(1 for v in result.dependency_vulnerabilities if v.severity == Severity.CRITICAL)
    
    high = sum(1 for v in result.vulnerabilities if v.severity == Severity.HIGH)
    high += sum(1 for v in result.dependency_vulnerabilities if v.severity == Severity.HIGH)
    
    medium = sum(1 for v in result.vulnerabilities if v.severity == Severity.MEDIUM)
    medium += sum(1 for v in result.dependency_vulnerabilities if v.severity == Severity.MEDIUM)
    
    low = sum(1 for v in result.vulnerabilities if v.severity == Severity.LOW)
    low += sum(1 for v in result.dependency_vulnerabilities if v.severity == Severity.LOW)
    
    # Deduct points based on severity
    score = 100
    score -= critical * 15
    score -= high * 8
    score -= medium * 4
    score -= low * 1
    score = max(0, score)
    
    # Determine grade
    if score >= 95: grade = 'A+'
    elif score >= 90: grade = 'A'
    elif score >= 85: grade = 'A-'
    elif score >= 80: grade = 'B+'
    elif score >= 75: grade = 'B'
    elif score >= 70: grade = 'B-'
    elif score >= 65: grade = 'C+'
    elif score >= 60: grade = 'C'
    elif score >= 55: grade = 'C-'
    elif score >= 50: grade = 'D+'
    elif score >= 45: grade = 'D'
    elif score >= 40: grade = 'D-'
    else: grade = 'F'
    
    return grade, score, {'critical': critical, 'high': high, 'medium': medium, 'low': low}


def _build_html(result: ScanResult) -> str:
    """Build the complete HTML report"""
    
    grade, score, severity_counts = _calculate_grade(result)
    grade_color = _get_grade_color(grade)
    
    # Build vulnerability cards
    vuln_cards = _build_vulnerability_cards(result.vulnerabilities)
    dep_cards = _build_dependency_cards(result.dependency_vulnerabilities)
    
    # Calculate stats
    total_vulns = len(result.vulnerabilities)
    total_deps = len(result.dependency_vulnerabilities)
    
    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Report - {result.project_name}</title>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-primary: #0a0a0f;
            --bg-secondary: #12121a;
            --bg-card: #1a1a24;
            --bg-card-hover: #22222e;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --border: #2d2d3a;
            --accent: #6366f1;
            --accent-glow: rgba(99, 102, 241, 0.3);
            --critical: #ef4444;
            --critical-bg: rgba(239, 68, 68, 0.1);
            --high: #f97316;
            --high-bg: rgba(249, 115, 22, 0.1);
            --medium: #eab308;
            --medium-bg: rgba(234, 179, 8, 0.1);
            --low: #22c55e;
            --low-bg: rgba(34, 197, 94, 0.1);
            --info: #3b82f6;
            --info-bg: rgba(59, 130, 246, 0.1);
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 2rem;
        }}
        
        /* Header */
        .header {{
            text-align: center;
            padding: 3rem 0;
            border-bottom: 1px solid var(--border);
            margin-bottom: 3rem;
            position: relative;
        }}
        
        .header::before {{
            content: '';
            position: absolute;
            top: 0;
            left: 50%;
            transform: translateX(-50%);
            width: 200px;
            height: 200px;
            background: radial-gradient(circle, var(--accent-glow) 0%, transparent 70%);
            pointer-events: none;
        }}
        
        .logo {{
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        
        .logo-icon {{
            width: 48px;
            height: 48px;
            background: linear-gradient(135deg, var(--accent) 0%, #8b5cf6 100%);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.5rem;
        }}
        
        .logo-text {{
            font-size: 1.75rem;
            font-weight: 800;
            background: linear-gradient(135deg, var(--text-primary) 0%, var(--accent) 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }}
        
        .project-name {{
            font-size: 1.25rem;
            color: var(--text-secondary);
            margin-bottom: 0.5rem;
        }}
        
        .scan-time {{
            font-size: 0.875rem;
            color: var(--text-muted);
        }}
        
        /* Stats Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 1.5rem;
            margin-bottom: 3rem;
        }}
        
        .stat-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 1.5rem;
            transition: all 0.3s ease;
        }}
        
        .stat-card:hover {{
            background: var(--bg-card-hover);
            border-color: var(--accent);
            transform: translateY(-2px);
        }}
        
        .stat-label {{
            font-size: 0.875rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 0.5rem;
        }}
        
        .stat-value {{
            font-size: 2.5rem;
            font-weight: 800;
            color: var(--text-primary);
        }}
        
        .stat-value.grade {{
            color: {grade_color};
            text-shadow: 0 0 30px {grade_color}40;
        }}
        
        /* Grade Card */
        .grade-card {{
            background: linear-gradient(135deg, var(--bg-card) 0%, var(--bg-secondary) 100%);
            position: relative;
            overflow: hidden;
        }}
        
        .grade-card::after {{
            content: '';
            position: absolute;
            top: -50%;
            right: -50%;
            width: 200%;
            height: 200%;
            background: radial-gradient(circle, {grade_color}10 0%, transparent 50%);
            pointer-events: none;
        }}
        
        .grade-details {{
            display: flex;
            align-items: center;
            gap: 1.5rem;
            margin-top: 1rem;
        }}
        
        .grade-circle {{
            width: 80px;
            height: 80px;
            border-radius: 50%;
            border: 4px solid {grade_color};
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 2rem;
            font-weight: 800;
            color: {grade_color};
            box-shadow: 0 0 20px {grade_color}40;
        }}
        
        .score-bar {{
            flex: 1;
        }}
        
        .score-bar-bg {{
            height: 12px;
            background: var(--bg-primary);
            border-radius: 6px;
            overflow: hidden;
        }}
        
        .score-bar-fill {{
            height: 100%;
            width: {score}%;
            background: linear-gradient(90deg, {grade_color} 0%, {grade_color}cc 100%);
            border-radius: 6px;
            transition: width 1s ease;
        }}
        
        .score-text {{
            font-size: 0.875rem;
            color: var(--text-secondary);
            margin-top: 0.5rem;
        }}
        
        /* Severity Breakdown */
        .severity-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 1rem;
            margin-top: 1rem;
        }}
        
        .severity-item {{
            text-align: center;
            padding: 1rem;
            border-radius: 12px;
            background: var(--bg-primary);
        }}
        
        .severity-count {{
            font-size: 1.75rem;
            font-weight: 700;
        }}
        
        .severity-label {{
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
        }}
        
        .critical .severity-count {{ color: var(--critical); }}
        .high .severity-count {{ color: var(--high); }}
        .medium .severity-count {{ color: var(--medium); }}
        .low .severity-count {{ color: var(--low); }}
        
        /* Section */
        .section {{
            margin-bottom: 3rem;
        }}
        
        .section-header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 1.5rem;
            padding-bottom: 1rem;
            border-bottom: 1px solid var(--border);
        }}
        
        .section-title {{
            font-size: 1.5rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }}
        
        .section-icon {{
            width: 32px;
            height: 32px;
            background: var(--accent);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        
        .section-count {{
            background: var(--bg-card);
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.875rem;
            color: var(--text-secondary);
        }}
        
        /* Vulnerability Cards */
        .vuln-list {{
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }}
        
        .vuln-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            overflow: hidden;
            transition: all 0.3s ease;
        }}
        
        .vuln-card:hover {{
            border-color: var(--accent);
        }}
        
        .vuln-card.critical {{ border-left: 4px solid var(--critical); }}
        .vuln-card.high {{ border-left: 4px solid var(--high); }}
        .vuln-card.medium {{ border-left: 4px solid var(--medium); }}
        .vuln-card.low {{ border-left: 4px solid var(--low); }}
        .vuln-card.info {{ border-left: 4px solid var(--info); }}
        
        .vuln-header {{
            padding: 1rem 1.5rem;
            cursor: pointer;
            display: flex;
            align-items: flex-start;
            gap: 1rem;
        }}
        
        .vuln-header:hover {{
            background: var(--bg-card-hover);
        }}
        
        .severity-badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            white-space: nowrap;
        }}
        
        .severity-badge.critical {{ background: var(--critical-bg); color: var(--critical); }}
        .severity-badge.high {{ background: var(--high-bg); color: var(--high); }}
        .severity-badge.medium {{ background: var(--medium-bg); color: var(--medium); }}
        .severity-badge.low {{ background: var(--low-bg); color: var(--low); }}
        .severity-badge.info {{ background: var(--info-bg); color: var(--info); }}
        
        .vuln-info {{
            flex: 1;
        }}
        
        .vuln-title {{
            font-weight: 600;
            margin-bottom: 0.25rem;
        }}
        
        .vuln-location {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.875rem;
            color: var(--text-secondary);
        }}
        
        .vuln-toggle {{
            color: var(--text-muted);
            transition: transform 0.3s ease;
        }}
        
        .vuln-card.expanded .vuln-toggle {{
            transform: rotate(180deg);
        }}
        
        .vuln-details {{
            display: none;
            padding: 1rem 1.5rem;
            background: var(--bg-secondary);
            border-top: 1px solid var(--border);
        }}
        
        .vuln-card.expanded .vuln-details {{
            display: block;
        }}
        
        .detail-row {{
            display: flex;
            margin-bottom: 0.75rem;
        }}
        
        .detail-label {{
            width: 120px;
            font-size: 0.875rem;
            color: var(--text-muted);
            flex-shrink: 0;
        }}
        
        .detail-value {{
            flex: 1;
            font-size: 0.875rem;
        }}
        
        .code-block {{
            background: var(--bg-primary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1rem;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8125rem;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
        }}
        
        .data-flow {{
            margin-top: 1rem;
            padding: 1rem;
            background: var(--bg-primary);
            border-radius: 8px;
        }}
        
        .flow-step {{
            display: flex;
            align-items: flex-start;
            gap: 0.75rem;
            padding: 0.5rem 0;
        }}
        
        .flow-step:not(:last-child) {{
            border-bottom: 1px dashed var(--border);
        }}
        
        .flow-icon {{
            width: 24px;
            height: 24px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.75rem;
            flex-shrink: 0;
        }}
        
        .flow-icon.source {{ background: var(--critical-bg); color: var(--critical); }}
        .flow-icon.propagation {{ background: var(--medium-bg); color: var(--medium); }}
        .flow-icon.sink {{ background: var(--info-bg); color: var(--info); }}
        
        .flow-content {{
            flex: 1;
        }}
        
        .flow-type {{
            font-size: 0.75rem;
            text-transform: uppercase;
            color: var(--text-muted);
        }}
        
        .flow-code {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8125rem;
            color: var(--text-secondary);
        }}
        
        .fix-suggestion {{
            margin-top: 1rem;
            padding: 1rem;
            background: linear-gradient(135deg, rgba(34, 197, 94, 0.1) 0%, rgba(34, 197, 94, 0.05) 100%);
            border: 1px solid rgba(34, 197, 94, 0.2);
            border-radius: 8px;
        }}
        
        .fix-title {{
            display: flex;
            align-items: center;
            gap: 0.5rem;
            font-weight: 600;
            color: var(--low);
            margin-bottom: 0.5rem;
        }}
        
        .fix-text {{
            font-size: 0.875rem;
            color: var(--text-secondary);
        }}
        
        /* Dependency Cards */
        .dep-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.25rem;
            transition: all 0.3s ease;
        }}
        
        .dep-card:hover {{
            border-color: var(--accent);
        }}
        
        .dep-header {{
            display: flex;
            align-items: center;
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        
        .dep-name {{
            font-family: 'JetBrains Mono', monospace;
            font-weight: 600;
            font-size: 1rem;
        }}
        
        .dep-version {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.875rem;
            color: var(--text-muted);
            background: var(--bg-primary);
            padding: 0.125rem 0.5rem;
            border-radius: 4px;
        }}
        
        .dep-cve {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8125rem;
            color: var(--accent);
            background: var(--accent-glow);
            padding: 0.125rem 0.5rem;
            border-radius: 4px;
        }}
        
        .dep-description {{
            font-size: 0.875rem;
            color: var(--text-secondary);
            margin-bottom: 0.75rem;
        }}
        
        .dep-fix {{
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            font-size: 0.8125rem;
            color: var(--low);
            background: var(--low-bg);
            padding: 0.375rem 0.75rem;
            border-radius: 6px;
        }}
        
        /* Footer */
        .footer {{
            text-align: center;
            padding: 2rem;
            border-top: 1px solid var(--border);
            margin-top: 3rem;
            color: var(--text-muted);
            font-size: 0.875rem;
        }}
        
        /* Animations */
        @keyframes fadeIn {{
            from {{ opacity: 0; transform: translateY(10px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}
        
        .vuln-card, .dep-card, .stat-card {{
            animation: fadeIn 0.5s ease forwards;
        }}
        
        /* No issues message */
        .no-issues {{
            text-align: center;
            padding: 3rem;
            color: var(--text-muted);
        }}
        
        .no-issues-icon {{
            font-size: 3rem;
            margin-bottom: 1rem;
        }}
        
        /* Responsive */
        @media (max-width: 768px) {{
            .container {{
                padding: 1rem;
            }}
            
            .stats-grid {{
                grid-template-columns: 1fr;
            }}
            
            .severity-grid {{
                grid-template-columns: repeat(2, 1fr);
            }}
            
            .detail-row {{
                flex-direction: column;
            }}
            
            .detail-label {{
                width: auto;
                margin-bottom: 0.25rem;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <header class="header">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <span class="logo-text">NodeSecReview</span>
            </div>
            <p class="project-name">Security Report for <strong>{result.project_name}</strong></p>
            <p class="scan-time">Generated on {datetime.now().strftime('%B %d, %Y at %H:%M:%S')}</p>
        </header>
        
        <!-- Stats Grid -->
        <div class="stats-grid">
            <!-- Security Grade -->
            <div class="stat-card grade-card">
                <div class="stat-label">Security Grade</div>
                <div class="grade-details">
                    <div class="grade-circle">{grade}</div>
                    <div class="score-bar">
                        <div class="score-bar-bg">
                            <div class="score-bar-fill"></div>
                        </div>
                        <div class="score-text">Score: {score}/100</div>
                    </div>
                </div>
            </div>
            
            <!-- Severity Breakdown -->
            <div class="stat-card">
                <div class="stat-label">Issues by Severity</div>
                <div class="severity-grid">
                    <div class="severity-item critical">
                        <div class="severity-count">{severity_counts['critical']}</div>
                        <div class="severity-label">Critical</div>
                    </div>
                    <div class="severity-item high">
                        <div class="severity-count">{severity_counts['high']}</div>
                        <div class="severity-label">High</div>
                    </div>
                    <div class="severity-item medium">
                        <div class="severity-count">{severity_counts['medium']}</div>
                        <div class="severity-label">Medium</div>
                    </div>
                    <div class="severity-item low">
                        <div class="severity-count">{severity_counts['low']}</div>
                        <div class="severity-label">Low</div>
                    </div>
                </div>
            </div>
            
            <!-- Quick Stats -->
            <div class="stat-card">
                <div class="stat-label">Files Scanned</div>
                <div class="stat-value">{result.files_scanned}</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-label">Lines of Code</div>
                <div class="stat-value">{result.lines_of_code:,}</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-label">Code Vulnerabilities</div>
                <div class="stat-value">{total_vulns}</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-label">Vulnerable Dependencies</div>
                <div class="stat-value">{total_deps}</div>
            </div>
        </div>
        
        <!-- Code Vulnerabilities Section -->
        <section class="section">
            <div class="section-header">
                <h2 class="section-title">
                    <div class="section-icon">🔍</div>
                    Code Vulnerabilities
                </h2>
                <span class="section-count">{total_vulns} issues</span>
            </div>
            
            <div class="vuln-list">
                {vuln_cards if vuln_cards else '<div class="no-issues"><div class="no-issues-icon">✅</div><p>No code vulnerabilities detected!</p></div>'}
            </div>
        </section>
        
        <!-- Dependency Vulnerabilities Section -->
        <section class="section">
            <div class="section-header">
                <h2 class="section-title">
                    <div class="section-icon">📦</div>
                    Vulnerable Dependencies
                </h2>
                <span class="section-count">{total_deps} issues</span>
            </div>
            
            <div class="vuln-list">
                {dep_cards if dep_cards else '<div class="no-issues"><div class="no-issues-icon">✅</div><p>No vulnerable dependencies detected!</p></div>'}
            </div>
        </section>
        
        <!-- Footer -->
        <footer class="footer">
            <p>Generated by <strong>NodeSecReview</strong> - Node.js Security Scanner</p>
            <p>Course Project - Finding Vulnerabilities in Node.js Backend Systems</p>
        </footer>
    </div>
    
    <script>
        // Toggle vulnerability card expansion
        document.querySelectorAll('.vuln-header').forEach(header => {{
            header.addEventListener('click', () => {{
                header.closest('.vuln-card').classList.toggle('expanded');
            }});
        }});
        
        // Animate score bar on load
        setTimeout(() => {{
            document.querySelector('.score-bar-fill').style.width = '{score}%';
        }}, 100);
    </script>
</body>
</html>'''
    
    return html


def _build_vulnerability_cards(vulnerabilities: List) -> str:
    """Build HTML cards for code vulnerabilities"""
    if not vulnerabilities:
        return ''
    
    cards = []
    for vuln in vulnerabilities:
        severity = vuln.severity.value.lower()
        
        # Build data flow HTML if available
        data_flow_html = ''
        if vuln.data_flow:
            flow_steps = []
            for node in vuln.data_flow:
                icon_class = node.node_type.lower()
                flow_steps.append(f'''
                    <div class="flow-step">
                        <div class="flow-icon {icon_class}">→</div>
                        <div class="flow-content">
                            <div class="flow-type">{node.node_type} (Line {node.line})</div>
                            <div class="flow-code">{_escape_html(node.code[:100])}...</div>
                        </div>
                    </div>
                ''')
            
            data_flow_html = f'''
                <div class="data-flow">
                    <div class="detail-label" style="margin-bottom: 0.5rem;">Data Flow:</div>
                    {''.join(flow_steps)}
                </div>
            '''
        
        card = f'''
            <div class="vuln-card {severity}">
                <div class="vuln-header">
                    <span class="severity-badge {severity}">{severity}</span>
                    <div class="vuln-info">
                        <div class="vuln-title">{_escape_html(vuln.title)}</div>
                        <div class="vuln-location">{vuln.file}:{vuln.line}</div>
                    </div>
                    <span class="vuln-toggle">▼</span>
                </div>
                <div class="vuln-details">
                    <div class="detail-row">
                        <span class="detail-label">Description:</span>
                        <span class="detail-value">{_escape_html(vuln.description)}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">CWE:</span>
                        <span class="detail-value">{vuln.cwe or 'N/A'}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Code:</span>
                    </div>
                    <div class="code-block">{_escape_html(vuln.code_snippet)}</div>
                    {data_flow_html}
                    <div class="fix-suggestion">
                        <div class="fix-title">💡 Recommendation</div>
                        <div class="fix-text">{_escape_html(vuln.fix_recommendation or 'Review and fix this vulnerability.')}</div>
                    </div>
                </div>
            </div>
        '''
        cards.append(card)
    
    return '\n'.join(cards)


def _build_dependency_cards(dependencies: List) -> str:
    """Build HTML cards for dependency vulnerabilities"""
    if not dependencies:
        return ''
    
    cards = []
    for dep in dependencies:
        severity = dep.severity.value.lower()
        
        card = f'''
            <div class="dep-card">
                <div class="dep-header">
                    <span class="severity-badge {severity}">{severity}</span>
                    <span class="dep-name">{_escape_html(dep.package_name)}</span>
                    <span class="dep-version">{_escape_html(dep.installed_version)}</span>
                    {f'<span class="dep-cve">{dep.cve_id}</span>' if dep.cve_id else ''}
                </div>
                <p class="dep-description">{_escape_html(dep.description)}</p>
                <span class="dep-fix">
                    ✓ Fix: Upgrade to {_escape_html(dep.fixed_version or 'latest')}
                </span>
            </div>
        '''
        cards.append(card)
    
    return '\n'.join(cards)


def _escape_html(text: str) -> str:
    """Escape HTML special characters"""
    if not text:
        return ''
    return (text
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace("'", '&#39;'))

