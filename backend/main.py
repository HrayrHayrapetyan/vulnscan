"""
VulnScan - Security Vulnerability Scanner
Main FastAPI Application
"""
import asyncio
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import sys
from pathlib import Path

# Add backend to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from config import settings
from models import (
    ScanRequest, ScanResult, ScanProgress, ScanSummary,
    Vulnerability, Severity, ActivityLogEntry,
    SecurityHotspot, CodeQualityMetrics, ComplexityMetrics
)
from scanners.taint_analyzer import TaintAnalyzer
from scanners.secret_scanner import SecretScanner
from scanners.dependency_scanner import DependencyScanner
from scanners.rule_engine import RuleEngine
from scanners.web_scanner import WebScanner
from scanners.ast_analyzer import ASTAnalyzer
from scanners.complexity_analyzer import ComplexityAnalyzer
from scanners.dead_code_detector import DeadCodeDetector
from scanners.duplication_detector import DuplicationDetector
from scanners.security_hotspots import SecurityHotspotScanner
from utils.file_utils import scan_directory, extract_zip, cleanup_temp_dir
from utils.report_generator import generate_report
from utils.github_clone import clone_github_repo


app = FastAPI(
    title="VulnScan API",
    description="Security vulnerability scanner with taint analysis, secret detection, and dependency scanning",
    version="1.0.0"
)

# CORS middleware for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Store active scans and WebSocket connections
active_scans: Dict[str, ScanProgress] = {}
websocket_connections: Dict[str, WebSocket] = {}


@app.get("/")
async def root():
    """API root endpoint"""
    return {
        "name": "VulnScan API",
        "version": "1.0.0",
        "status": "running"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy"}


@app.post("/api/scan/start")
async def start_scan(request: ScanRequest):
    """Start a new security scan"""
    scan_id = str(uuid.uuid4())[:8]
    
    # Validate input
    if not request.project_path and not request.github_url and not request.website_url:
        raise HTTPException(
            status_code=400,
            detail="Must provide project_path, github_url, or website_url"
        )
    
    # Initialize progress
    active_scans[scan_id] = ScanProgress(
        scan_id=scan_id,
        status="initializing",
        progress=0.0,
        message="Initializing scan..."
    )
    
    # Start scan in background
    asyncio.create_task(run_scan(scan_id, request))
    
    return {
        "scan_id": scan_id,
        "status": "started",
        "message": "Scan initiated. Connect to WebSocket for progress updates."
    }


@app.post("/api/scan/upload")
async def upload_and_scan(file: UploadFile = File(...)):
    """Upload a zip file and scan it"""
    scan_id = str(uuid.uuid4())[:8]
    
    if not file.filename.endswith('.zip'):
        raise HTTPException(status_code=400, detail="Only .zip files are supported")
    
    # Save and extract the file
    temp_dir = Path(f"/tmp/vulnscan_{scan_id}")
    temp_dir.mkdir(exist_ok=True)
    
    zip_path = temp_dir / file.filename
    with open(zip_path, "wb") as f:
        content = await file.read()
        f.write(content)
    
    extract_dir = extract_zip(zip_path, temp_dir)
    
    # Initialize progress
    active_scans[scan_id] = ScanProgress(
        scan_id=scan_id,
        status="initializing",
        progress=0.0,
        message="File uploaded, starting scan..."
    )
    
    # Create scan request
    request = ScanRequest(project_path=str(extract_dir))
    
    # Start scan in background
    asyncio.create_task(run_scan(scan_id, request, cleanup_path=temp_dir))
    
    return {
        "scan_id": scan_id,
        "status": "started",
        "filename": file.filename
    }


@app.get("/api/scan/{scan_id}/status")
async def get_scan_status(scan_id: str):
    """Get the current status of a scan"""
    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return active_scans[scan_id]


@app.get("/api/scan/{scan_id}/results")
async def get_scan_results(scan_id: str):
    """Get the results of a completed scan"""
    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    progress = active_scans[scan_id]
    if progress.status != "completed":
        raise HTTPException(
            status_code=400,
            detail=f"Scan not yet completed. Status: {progress.status}"
        )
    
    # Load results from file
    results_file = settings.REPORTS_DIR / f"{scan_id}.json"
    if not results_file.exists():
        raise HTTPException(status_code=404, detail="Results file not found")
    
    import json
    with open(results_file) as f:
        return json.load(f)


@app.get("/api/scan/{scan_id}/report")
async def download_report(scan_id: str):
    """Download an HTML report for a completed scan"""
    from fastapi.responses import HTMLResponse

    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail="Scan not found")

    progress = active_scans[scan_id]
    if progress.status != "completed":
        raise HTTPException(status_code=400, detail="Scan not yet completed")

    results_file = settings.REPORTS_DIR / f"{scan_id}.json"
    if not results_file.exists():
        raise HTTPException(status_code=404, detail="Results file not found")

    import json
    with open(results_file) as f:
        result_data = json.load(f)

    # Parse into model so Jinja template can use attribute access
    from utils.report_generator import generate_html_report
    scan_result = ScanResult(**result_data)
    settings.REPORTS_DIR.mkdir(exist_ok=True)
    html_path = generate_html_report(scan_result, settings.REPORTS_DIR)
    with open(html_path) as f:
        html = f.read()

    return HTMLResponse(
        content=html,
        headers={
            "Content-Disposition": f'attachment; filename="vulnscan-report-{scan_id}.html"'
        },
    )


@app.get("/api/demo-path")
async def get_demo_path():
    """Return the path to the built-in demo vulnerable app"""
    demo_path = Path(__file__).parent.parent / "demo-vulnerable-app"
    if demo_path.exists():
        return {"path": str(demo_path)}
    # Fallback to the nodejs example
    fallback = Path(__file__).parent.parent / "nodejs-security-scanner" / "examples" / "vulnerable-app"
    if fallback.exists():
        return {"path": str(fallback)}
    raise HTTPException(status_code=404, detail="Demo app not found")


@app.websocket("/ws/{scan_id}")
async def websocket_endpoint(websocket: WebSocket, scan_id: str):
    """WebSocket endpoint for real-time scan progress"""
    await websocket.accept()
    websocket_connections[scan_id] = websocket
    
    try:
        while True:
            # Keep connection alive and send updates
            if scan_id in active_scans:
                progress = active_scans[scan_id]
                await websocket.send_json(progress.model_dump())
                
                if progress.status in ["completed", "failed"]:
                    break
            
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        pass
    finally:
        if scan_id in websocket_connections:
            del websocket_connections[scan_id]


async def run_scan(scan_id: str, request: ScanRequest, cleanup_path: Optional[Path] = None):
    """Execute the security scan"""
    start_time = datetime.now()
    all_vulnerabilities = []
    dependency_vulnerabilities = []

    try:
        project_path = Path(request.project_path) if request.project_path else None
        total_files = 0
        lines_of_code = 0

        # Initialize activity log for this scan
        scan_activity_logs[scan_id] = []
        add_activity(scan_id, "system", "Scan initiated", f"Scan ID: {scan_id}", "step")

        # Clone GitHub repository if URL provided
        if request.github_url and not project_path:
            add_activity(scan_id, "system", "Cloning GitHub repository", request.github_url, "step")
            await update_progress(scan_id, "scanning", 0.02, f"Cloning {request.github_url}...")
            try:
                cloned_path = clone_github_repo(request.github_url)
                project_path = cloned_path
                cleanup_path = cloned_path.parent  # clean up the temp dir
                add_activity(scan_id, "system", "Repository cloned successfully", str(cloned_path), "info")
            except Exception as e:
                add_activity(scan_id, "system", "Clone failed", str(e), "warning")
                raise ValueError(f"Failed to clone repository: {e}")

        # File-based scanning (when a project path is provided)
        if project_path:
            if not project_path.exists():
                raise ValueError(f"Project path does not exist: {project_path}")

            add_activity(scan_id, "system", "Indexing project directory", str(project_path), "step")

            # Get list of files to scan
            files_to_scan = scan_directory(project_path, settings.SCANNABLE_EXTENSIONS, settings.EXCLUDED_DIRS)
            total_files = len(files_to_scan)

            # Log file type breakdown
            ext_counts: Dict[str, int] = {}
            for f in files_to_scan:
                ext = f.suffix.lower()
                ext_counts[ext] = ext_counts.get(ext, 0) + 1
            ext_summary = ", ".join(f"{ext}: {cnt}" for ext, cnt in sorted(ext_counts.items(), key=lambda x: -x[1])[:6])
            add_activity(scan_id, "system", f"Found {total_files} scannable files", ext_summary, "info")

            await update_progress(scan_id, "scanning", 0.1, f"Found {total_files} files to scan")

            # Initialize scanners
            taint_analyzer = TaintAnalyzer()
            secret_scanner = SecretScanner()
            rule_engine = RuleEngine()
            ast_analyzer = ASTAnalyzer()
            complexity_analyzer = ComplexityAnalyzer()
            dead_code_detector = DeadCodeDetector()
            hotspot_scanner = SecurityHotspotScanner()
            duplication_detector = DuplicationDetector()

            # Track data for cross-file analysis
            all_security_hotspots = []
            all_complexity_metrics = []
            project_file_contents = {}  # for duplication detection

            add_activity(scan_id, "system", "Initialized analysis engines",
                         "Taint, Secret, Rule, AST, Complexity, Dead Code, Hotspot, Duplication", "step")
            await asyncio.sleep(0)  # yield to send WS update

            # Scan each file
            for idx, filepath in enumerate(files_to_scan):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                    file_lines = len(content.split('\n'))
                    lines_of_code += file_lines
                    rel_path = str(filepath.relative_to(project_path))
                    language = taint_analyzer.detect_language(str(filepath))

                    add_activity(scan_id, "system", f"Analyzing {rel_path}", f"{file_lines} lines, language: {language}", "step")

                    # Taint analysis
                    if request.scan_options.get("taint_analysis", True) and language != 'unknown':
                        add_activity(scan_id, "taint_analysis", f"Tracing data flows in {rel_path}", "Mapping sources → sinks for untrusted input", "info")
                        vulns = taint_analyzer.analyze(content, rel_path, language)
                        for v in vulns:
                            add_activity(scan_id, "taint_analysis", f"FOUND: {v.title}", f"Line {v.line} — {v.type.value} (confidence: {int(v.confidence*100)}%)", "finding")
                        if not vulns:
                            add_activity(scan_id, "taint_analysis", "No taint flow issues", rel_path, "info")
                        all_vulnerabilities.extend(vulns)

                    # Secret detection
                    if request.scan_options.get("secret_detection", True):
                        add_activity(scan_id, "secret_scanner", f"Scanning for secrets in {rel_path}", "Checking 40+ patterns + entropy analysis", "info")
                        secrets = secret_scanner.scan(content, rel_path)
                        for s in secrets:
                            add_activity(scan_id, "secret_scanner", f"FOUND: {s.title}", f"Line {s.line} — {s.severity.value}", "finding")
                        all_vulnerabilities.extend(secrets)

                    # Static analysis rules
                    if request.scan_options.get("static_analysis", True):
                        add_activity(scan_id, "rule_engine", f"Applying security rules to {rel_path}", "35+ rules: crypto, auth, config, XSS, CSRF", "info")
                        rule_vulns = rule_engine.scan(content, rel_path)
                        for rv in rule_vulns:
                            add_activity(scan_id, "rule_engine", f"FOUND: {rv.title}", f"Line {rv.line} — {rv.type.value}", "finding")
                        all_vulnerabilities.extend(rule_vulns)

                    # AST-based analysis
                    if request.scan_options.get("ast_analysis", True) and language != 'unknown':
                        add_activity(scan_id, "ast_analyzer", f"AST analysis on {rel_path}", "Structural code inspection via abstract syntax tree", "info")
                        ast_vulns = ast_analyzer.analyze(content, rel_path, language)
                        for av in ast_vulns:
                            add_activity(scan_id, "ast_analyzer", f"FOUND: {av.title}", f"Line {av.line} — {av.severity.value}", "finding")
                        if not ast_vulns:
                            add_activity(scan_id, "ast_analyzer", "No structural issues", rel_path, "info")
                        all_vulnerabilities.extend(ast_vulns)

                    # Complexity analysis
                    if request.scan_options.get("complexity_analysis", True) and language != 'unknown':
                        add_activity(scan_id, "complexity_analyzer", f"Measuring complexity of {rel_path}", "Cyclomatic & cognitive complexity metrics", "info")
                        complexity_vulns = complexity_analyzer.analyze(content, rel_path, language)
                        metrics = complexity_analyzer.analyze_metrics(content, rel_path, language)
                        all_complexity_metrics.extend(metrics)
                        for cv in complexity_vulns:
                            add_activity(scan_id, "complexity_analyzer", f"FOUND: {cv.title}", f"Line {cv.line}", "finding")
                        all_vulnerabilities.extend(complexity_vulns)

                    # Dead code detection
                    if request.scan_options.get("dead_code_detection", True) and language != 'unknown':
                        add_activity(scan_id, "dead_code_detector", f"Detecting dead code in {rel_path}", "Unused imports, variables, unreachable code", "info")
                        dead_vulns = dead_code_detector.analyze(content, rel_path, language)
                        for dv in dead_vulns:
                            add_activity(scan_id, "dead_code_detector", f"FOUND: {dv.title}", f"Line {dv.line}", "finding")
                        all_vulnerabilities.extend(dead_vulns)

                    # Security hotspots (needs-review, not confirmed vulnerabilities)
                    hotspots = hotspot_scanner.scan(content, rel_path)
                    if hotspots:
                        add_activity(scan_id, "hotspot_scanner", f"{len(hotspots)} security hotspot(s) in {rel_path}", "Code needing human security review", "info")
                    all_security_hotspots.extend(hotspots)

                    # Store content for cross-file duplication detection
                    if request.scan_options.get("duplication_detection", True):
                        project_file_contents[rel_path] = content

                    # Update progress
                    progress = 0.1 + (0.7 * (idx + 1) / total_files)
                    await update_progress(
                        scan_id, "scanning", progress,
                        f"Scanning: {rel_path}",
                        current_file=rel_path,
                        files_scanned=idx + 1,
                        total_files=total_files,
                        issues_found=len(all_vulnerabilities)
                    )
                    await asyncio.sleep(0)  # yield to send WS update

                except Exception as e:
                    add_activity(scan_id, "system", f"Error scanning {filepath}", str(e), "warning")
                    print(f"Error scanning {filepath}: {e}")
                    continue

            # Cross-file duplication detection (runs after all files are indexed)
            if request.scan_options.get("duplication_detection", True) and project_file_contents:
                add_activity(scan_id, "duplication_detector", "Scanning for code duplication", f"Comparing {len(project_file_contents)} files", "step")
                dup_vulns = duplication_detector.analyze_project(project_file_contents)
                for dpv in dup_vulns:
                    add_activity(scan_id, "duplication_detector", f"FOUND: {dpv.title}", dpv.code_snippet, "finding")
                if not dup_vulns:
                    add_activity(scan_id, "duplication_detector", "No significant code duplication found", None, "info")
                all_vulnerabilities.extend(dup_vulns)

            # Dependency scanning
            if request.scan_options.get("dependency_scan", True):
                add_activity(scan_id, "dependency_scanner", "Starting dependency audit", "Parsing lock files & manifests", "step")
                await update_progress(scan_id, "scanning", 0.85, "Scanning dependencies...")
                dep_scanner = DependencyScanner()
                add_activity(scan_id, "dependency_scanner", "Querying OSV vulnerability database", "Checking installed packages against known CVEs", "info")
                dependency_vulnerabilities = await dep_scanner.scan(project_path)
                for dv in dependency_vulnerabilities:
                    add_activity(scan_id, "dependency_scanner", f"FOUND: {dv.package_name}@{dv.installed_version}", f"{dv.severity.value} — {dv.cve_id or 'No CVE'}", "finding")
                if not dependency_vulnerabilities:
                    add_activity(scan_id, "dependency_scanner", "No vulnerable dependencies found", None, "info")
                await update_progress(scan_id, "scanning", 0.88, "Dependency scan complete",
                                      files_scanned=total_files, total_files=total_files,
                                      issues_found=len(all_vulnerabilities))
        else:
            # URL-only scan — skip file scanning
            add_activity(scan_id, "system", "URL-only scan mode", "Skipping file analysis, proceeding to web scan", "step")
            await update_progress(scan_id, "scanning", 0.1, "Starting web application scan...")

        # Web scanning (requires a live URL)
        web_vulnerabilities = []
        security_headers = []
        if request.website_url and request.scan_options.get("web_scan", True):
            add_activity(scan_id, "web_scanner", "Starting web application scan", request.website_url, "step")
            await update_progress(scan_id, "scanning", 0.90, "Scanning web application...")
            try:
                web_scanner = WebScanner()
                add_activity(scan_id, "web_scanner", "Checking security headers", "Strict-Transport-Security, CSP, X-Frame-Options, etc.", "info")
                add_activity(scan_id, "web_scanner", "Crawling target for forms & endpoints", f"Discovering attack surface on {request.website_url}", "info")
                web_vulnerabilities, security_headers = await web_scanner.scan(request.website_url)

                missing_headers = [h.name for h in security_headers if not h.present]
                if missing_headers:
                    add_activity(scan_id, "web_scanner", f"Missing headers: {', '.join(missing_headers)}", None, "finding")
                else:
                    add_activity(scan_id, "web_scanner", "All security headers present", None, "info")

                for wv in web_vulnerabilities:
                    add_activity(scan_id, "web_scanner", f"FOUND: {wv.type.value}", f"{wv.method} {wv.url} — {wv.severity.value}", "finding")

                add_activity(scan_id, "web_scanner", "Web scan complete", f"{len(web_vulnerabilities)} issues, {len(security_headers)} headers checked", "step")
            except Exception as e:
                add_activity(scan_id, "web_scanner", "Web scan error", str(e), "warning")
                print(f"Web scanning error: {e}")

        # Calculate summary
        add_activity(scan_id, "system", "Generating security report", "Calculating risk score and severity breakdown", "step")
        await update_progress(scan_id, "finalizing", 0.95, "Generating report...")

        summary = calculate_summary(all_vulnerabilities, dependency_vulnerabilities)

        # Build code quality metrics
        code_quality = None
        if project_path:
            all_hotspots = all_security_hotspots if 'all_security_hotspots' in dir() else []
            all_metrics = all_complexity_metrics if 'all_complexity_metrics' in dir() else []
            dup_count = sum(1 for v in all_vulnerabilities if '[Duplication]' in v.title)
            dead_count = sum(1 for v in all_vulnerabilities if '[Dead Code]' in v.title)

            total_funcs = len(all_metrics) if all_metrics else 0
            avg_cyc = sum(m.cyclomatic for m in all_metrics) / total_funcs if total_funcs else 0
            avg_cog = sum(m.cognitive for m in all_metrics) / total_funcs if total_funcs else 0
            max_cyc = max((m.cyclomatic for m in all_metrics), default=0)
            max_cog = max((m.cognitive for m in all_metrics), default=0)
            above_thresh = sum(1 for m in all_metrics if m.cyclomatic > 10 or m.cognitive > 15)
            dup_pct = (dup_count * 6 / max(lines_of_code, 1)) * 100  # rough estimate

            code_quality = CodeQualityMetrics(
                total_lines=lines_of_code,
                total_functions=total_funcs,
                avg_cyclomatic=round(avg_cyc, 1),
                avg_cognitive=round(avg_cog, 1),
                max_cyclomatic=max_cyc,
                max_cognitive=max_cog,
                functions_above_threshold=above_thresh,
                duplication_percentage=round(dup_pct, 1),
                dead_code_count=dead_count,
                hotspot_count=len(all_hotspots),
            )

            if all_hotspots:
                add_activity(scan_id, "system", f"{len(all_hotspots)} security hotspots need review",
                             "Code patterns that may or may not be vulnerable depending on context", "info")

        # Create result
        duration = (datetime.now() - start_time).total_seconds()
        result = ScanResult(
            scan_id=scan_id,
            project_name=project_path.name if project_path else request.website_url or "Unknown",
            scan_date=datetime.now(),
            duration_seconds=duration,
            summary=summary,
            vulnerabilities=all_vulnerabilities,
            dependency_vulnerabilities=dependency_vulnerabilities,
            web_vulnerabilities=web_vulnerabilities,
            security_headers=security_headers,
            security_hotspots=all_security_hotspots if 'all_security_hotspots' in dir() else [],
            code_quality=code_quality,
            files_scanned=total_files,
            lines_of_code=lines_of_code
        )
        
        # Save results
        settings.REPORTS_DIR.mkdir(exist_ok=True)
        import json
        results_file = settings.REPORTS_DIR / f"{scan_id}.json"
        with open(results_file, 'w') as f:
            json.dump(result.model_dump(mode='json'), f, indent=2, default=str)
        
        total_issues = summary.total_issues
        add_activity(scan_id, "system", f"Scan complete — {total_issues} issue{'s' if total_issues != 1 else ''} found",
                     f"Score: {summary.security_score}/100 (Grade: {summary.grade})", "step")

        await update_progress(
            scan_id, "completed", 1.0,
            f"Scan complete! Found {total_issues} issues.",
            files_scanned=total_files,
            total_files=total_files,
            issues_found=total_issues
        )

    except Exception as e:
        add_activity(scan_id, "system", "Scan failed", str(e), "warning")
        await update_progress(scan_id, "failed", 0.0, f"Scan failed: {str(e)}")
        raise
    finally:
        if cleanup_path:
            cleanup_temp_dir(cleanup_path)


# Store activity logs per scan (accumulates over the scan lifetime)
scan_activity_logs: Dict[str, list] = {}


def add_activity(scan_id: str, scanner: str, action: str, detail: str = None, log_type: str = "info"):
    """Add an entry to the activity log for a scan"""
    if scan_id not in scan_activity_logs:
        scan_activity_logs[scan_id] = []
    scan_activity_logs[scan_id].append(ActivityLogEntry(
        timestamp=datetime.now().strftime("%H:%M:%S.%f")[:-3],
        scanner=scanner,
        action=action,
        detail=detail,
        log_type=log_type,
    ))


async def update_progress(scan_id: str, status: str, progress: float, message: str,
                          current_file: str = None, files_scanned: int = 0,
                          total_files: int = 0, issues_found: int = 0):
    """Update scan progress and notify WebSocket clients"""
    active_scans[scan_id] = ScanProgress(
        scan_id=scan_id,
        status=status,
        progress=progress,
        current_file=current_file,
        files_scanned=files_scanned,
        total_files=total_files,
        issues_found=issues_found,
        message=message,
        activity_log=scan_activity_logs.get(scan_id, []),
    )

    # Send to WebSocket if connected
    if scan_id in websocket_connections:
        try:
            await websocket_connections[scan_id].send_json(
                active_scans[scan_id].model_dump()
            )
        except:
            pass


def calculate_summary(vulnerabilities: list, dep_vulns: list) -> ScanSummary:
    """Calculate scan summary statistics"""
    all_issues = vulnerabilities + dep_vulns
    
    critical = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.CRITICAL)
    high = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.HIGH)
    medium = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.MEDIUM)
    low = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.LOW)
    info = sum(1 for v in all_issues if getattr(v, 'severity', None) == Severity.INFO)
    
    total = len(all_issues)
    
    # Calculate security score (100 = perfect, 0 = terrible)
    penalty = (critical * 25) + (high * 15) + (medium * 5) + (low * 2) + (info * 0.5)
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
        info_count=info,
        security_score=round(score, 1),
        grade=grade
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.API_HOST, port=settings.API_PORT)



