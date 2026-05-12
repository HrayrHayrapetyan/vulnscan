import { useState, useCallback, useRef } from 'react';
import { ScanProgress, ScanResult } from '../utils/types';
import { startScan, uploadAndScan, getScanResults, connectWebSocket } from '../utils/api';

export function useScan() {
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const handleProgress = useCallback(async (progressData: ScanProgress) => {
    setProgress(progressData);

    if (progressData.status === 'completed') {
      try {
        const results = await getScanResults(progressData.scan_id);
        setResult(results);
        setIsScanning(false);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to get results');
        setIsScanning(false);
      }
    } else if (progressData.status === 'failed') {
      setError(progressData.message);
      setIsScanning(false);
    }
  }, []);

  const startPathScan = useCallback(async (path: string) => {
    setIsScanning(true);
    setProgress(null);
    setResult(null);
    setError(null);

    try {
      const response = await startScan(path);
      wsRef.current = connectWebSocket(
        response.scan_id,
        handleProgress,
        () => setError('WebSocket connection failed')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan');
      setIsScanning(false);
    }
  }, [handleProgress]);

  const startFileScan = useCallback(async (file: File) => {
    setIsScanning(true);
    setProgress(null);
    setResult(null);
    setError(null);

    try {
      const response = await uploadAndScan(file);
      wsRef.current = connectWebSocket(
        response.scan_id,
        handleProgress,
        () => setError('WebSocket connection failed')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to upload file');
      setIsScanning(false);
    }
  }, [handleProgress]);

  const startUrlScan = useCallback(async (url: string) => {
    setIsScanning(true);
    setProgress(null);
    setResult(null);
    setError(null);

    try {
      const response = await startScan(undefined, undefined, url);
      wsRef.current = connectWebSocket(
        response.scan_id,
        handleProgress,
        () => setError('WebSocket connection failed')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start web scan');
      setIsScanning(false);
    }
  }, [handleProgress]);

  const startGitHubScan = useCallback(async (githubUrl: string) => {
    setIsScanning(true);
    setProgress(null);
    setResult(null);
    setError(null);

    try {
      const response = await startScan(undefined, githubUrl);
      wsRef.current = connectWebSocket(
        response.scan_id,
        handleProgress,
        () => setError('WebSocket connection failed')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start GitHub scan');
      setIsScanning(false);
    }
  }, [handleProgress]);

  const reset = useCallback(() => {
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    setIsScanning(false);
    setProgress(null);
    setResult(null);
    setError(null);
  }, []);

  return {
    isScanning,
    progress,
    result,
    error,
    startPathScan,
    startFileScan,
    startUrlScan,
    startGitHubScan,
    reset,
  };
}

