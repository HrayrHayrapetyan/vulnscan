export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface DataFlowNode {
  line: number;
  column: number;
  code: string;
  file: string;
  node_type: string;
}

export interface Vulnerability {
  id: string;
  type: string;
  severity: Severity;
  title: string;
  description: string;
  file: string;
  line: number;
  column: number;
  code_snippet: string;
  cwe?: string;
  owasp?: string;
  cvss_score?: number;
  data_flow?: DataFlowNode[];
  fix_recommendation: string;
  fix_code?: string;
  references: string[];
  confidence: number;
}

export interface DependencyVulnerability {
  id: string;
  package_name: string;
  installed_version: string;
  vulnerable_versions: string;
  fixed_version?: string;
  severity: Severity;
  cve_id?: string;
  description: string;
  references: string[];
}

export interface WebVulnerability {
  id: string;
  type: string;
  severity: Severity;
  url: string;
  method: string;
  parameter?: string;
  payload?: string;
  evidence: string;
  description: string;
  fix_recommendation: string;
}

export interface SecurityHeader {
  name: string;
  present: boolean;
  value?: string;
  expected: string;
  severity: Severity;
  description: string;
}

export interface ScanSummary {
  total_issues: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  security_score: number;
  grade: string;
}

export interface SecurityHotspot {
  id: string;
  title: string;
  description: string;
  file: string;
  line: number;
  code_snippet: string;
  category: string;
  review_guidance: string;
  status: 'TO_REVIEW' | 'ACKNOWLEDGED' | 'SAFE';
  cwe?: string;
  confidence: number;
}

export interface CodeQualityMetrics {
  total_lines: number;
  total_functions: number;
  avg_cyclomatic: number;
  avg_cognitive: number;
  max_cyclomatic: number;
  max_cognitive: number;
  functions_above_threshold: number;
  duplication_percentage: number;
  dead_code_count: number;
  hotspot_count: number;
}

export interface ScanResult {
  scan_id: string;
  project_name: string;
  scan_date: string;
  duration_seconds: number;
  summary: ScanSummary;
  vulnerabilities: Vulnerability[];
  dependency_vulnerabilities: DependencyVulnerability[];
  web_vulnerabilities: WebVulnerability[];
  security_headers: SecurityHeader[];
  security_hotspots: SecurityHotspot[];
  code_quality: CodeQualityMetrics | null;
  files_scanned: number;
  lines_of_code: number;
}

export interface ActivityLogEntry {
  timestamp: string;
  scanner: string;
  action: string;
  detail?: string;
  log_type: 'info' | 'finding' | 'warning' | 'step';
}

export interface ScanProgress {
  scan_id: string;
  status: string;
  progress: number;
  current_file?: string;
  files_scanned: number;
  total_files: number;
  issues_found: number;
  message: string;
  activity_log: ActivityLogEntry[];
}

export interface ScanOptions {
  static_analysis: boolean;
  taint_analysis: boolean;
  dependency_scan: boolean;
  secret_detection: boolean;
  web_scan: boolean;
  security_headers: boolean;
}

