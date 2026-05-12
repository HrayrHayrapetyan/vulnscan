import { ScanResult, ScanProgress, ScanOptions } from './types';

const API_BASE = '/api';

export async function startScan(
  projectPath?: string,
  githubUrl?: string,
  websiteUrl?: string,
  options?: Partial<ScanOptions>
): Promise<{ scan_id: string; status: string }> {
  const response = await fetch(`${API_BASE}/scan/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      project_path: projectPath,
      github_url: githubUrl,
      website_url: websiteUrl,
      scan_options: {
        static_analysis: true,
        taint_analysis: true,
        dependency_scan: true,
        secret_detection: true,
        web_scan: true,
        security_headers: true,
        ...options,
      },
    }),
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || 'Failed to start scan');
  }

  return response.json();
}

export async function uploadAndScan(file: File): Promise<{ scan_id: string; status: string }> {
  const formData = new FormData();
  formData.append('file', file);

  const response = await fetch(`${API_BASE}/scan/upload`, {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || 'Failed to upload file');
  }

  return response.json();
}

export async function getScanStatus(scanId: string): Promise<ScanProgress> {
  const response = await fetch(`${API_BASE}/scan/${scanId}/status`);

  if (!response.ok) {
    throw new Error('Failed to get scan status');
  }

  return response.json();
}

export async function getScanResults(scanId: string): Promise<ScanResult> {
  const response = await fetch(`${API_BASE}/scan/${scanId}/results`);

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || 'Failed to get scan results');
  }

  return response.json();
}

export async function getDemoPath(): Promise<string> {
  const response = await fetch(`${API_BASE}/demo-path`);
  if (!response.ok) throw new Error('Demo app not found');
  const data = await response.json();
  return data.path;
}

export function getReportDownloadUrl(scanId: string): string {
  return `${API_BASE}/scan/${scanId}/report`;
}

export function connectWebSocket(
  scanId: string,
  onMessage: (progress: ScanProgress) => void,
  onError?: (error: Event) => void
): WebSocket {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/${scanId}`;
  
  const ws = new WebSocket(wsUrl);

  ws.onmessage = (event) => {
    const progress = JSON.parse(event.data);
    onMessage(progress);
  };

  ws.onerror = (error) => {
    console.error('WebSocket error:', error);
    onError?.(error);
  };

  return ws;
}

