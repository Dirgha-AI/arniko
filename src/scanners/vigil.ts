import { randomUUID } from 'crypto';
import { skippedResult } from './contract.js';
import { ScanTarget, ScanResult, ScanStatus, ScanSeverity, ScanFinding, ScanTool } from '../types/index.js';

export interface VigilConfig {
  endpoint?: string;
  threshold?: number;
  useCanaryTokens?: boolean;
  timeoutMs?: number;
}

export interface ScanResponse {
  match: boolean;
  confidence: number;
  matchedPattern?: string;
  scanTime: number;
}

interface VigilApiScanRequest {
  text: string;
  config: {
    threshold: number;
    canary_tokens: boolean;
  };
}

interface VigilApiScanResponse {
  match: boolean;
  confidence: number;
  matched_pattern?: string;
  matchedPattern?: string;
  scan_time?: number;
  scanTime?: number;
}

export interface Signature {
  id: string;
  pattern: string;
  category: string;
  created_at?: string;
  updated_at?: string;
}

export class VigilScanner {
  private readonly endpoint: string;
  private readonly threshold: number;
  private readonly useCanaryTokens: boolean;
  private readonly timeoutMs: number;

  constructor(config: VigilConfig = {}) {
    this.endpoint = config.endpoint ?? 'http://localhost:5000';
    this.threshold = config.threshold ?? 0.85;
    this.useCanaryTokens = config.useCanaryTokens ?? false;
    this.timeoutMs = config.timeoutMs ?? 30_000;
  }

  private signal(): AbortSignal {
    return AbortSignal.timeout(this.timeoutMs);
  }

  /**
   * Scans a prompt for injection attacks using vector similarity detection.
   * POST /api/v1/scan
   */
  async scanPrompt(text: string): Promise<ScanResponse> {
    const startTime = this.getTimestamp();
    
    try {
      const response = await fetch(`${this.endpoint}/api/v1/scan`, {
        method: 'POST',
        signal: this.signal(),
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
        body: JSON.stringify({
          text,
          config: {
            threshold: this.threshold,
            canary_tokens: this.useCanaryTokens,
          },
        } as VigilApiScanRequest),
      });

      if (!response.ok) {
        throw new Error(`Vigil scan failed: ${response.status} ${response.statusText}`);
      }

      const data = (await response.json()) as VigilApiScanResponse;
      const endTime = this.getTimestamp();
      
      return {
        match: data.match,
        confidence: data.confidence,
        matchedPattern: data.matched_pattern ?? data.matchedPattern,
        scanTime: data.scan_time ?? data.scanTime ?? (endTime - startTime),
      };
    } catch (error) {
      throw new Error(`Failed to scan prompt: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  /**
   * Adds a custom attack signature to the vector database.
   * POST /api/v1/signatures
   */
  async addSignature(pattern: string, category: string): Promise<Signature> {
    const response = await fetch(`${this.endpoint}/api/v1/signatures`, {
      method: 'POST',
      signal: this.signal(),
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify({ pattern, category }),
    });

    if (!response.ok) {
      throw new Error(`Failed to add signature: ${response.status} ${response.statusText}`);
    }

    return response.json() as Promise<Signature>;
  }

  /**
   * Lists all signatures in the vector database.
   * GET /api/v1/signatures
   */
  async listSignatures(): Promise<Signature[]> {
    const response = await fetch(`${this.endpoint}/api/v1/signatures`, {
      method: 'GET',
      signal: this.signal(),
      headers: {
        'Accept': 'application/json',
      },
    });

    if (!response.ok) {
      throw new Error(`Failed to list signatures: ${response.status} ${response.statusText}`);
    }

    return response.json() as Promise<Signature[]>;
  }

  /**
   * Runs a comprehensive scan on a target and returns standardized results.
   * Wraps scanPrompt with additional metadata processing.
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const scanId = randomUUID();
    const startedAt = new Date();
    const text = this.extractTextFromTarget(target);

    try {
      const result = await this.scanPrompt(text);
      const completedAt = new Date();
      const findings: ScanFinding[] = [];

      if (result.match) {
        findings.push({
          id: randomUUID(),
          tool: 'custom' as ScanTool,
          severity: result.confidence > 0.9 ? 'high' : 'medium' as ScanSeverity,
          title: 'Prompt injection detected by Vigil',
          description: `Vector similarity match. Confidence: ${result.confidence.toFixed(2)}${result.matchedPattern ? ', pattern: ' + result.matchedPattern : ''}`,
          owasp: 'LLM01',
          cwe: 'CWE-77',
          metadata: { confidence: result.confidence, scanTime: result.scanTime, threshold: this.threshold },
        });
      }

      return {
        scanId,
        status: 'completed' as ScanStatus,
        tool: 'custom' as ScanTool,
        target,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
      };
    } catch (error) {
      // The scan never happened, so the target has not been checked. Reporting
      // `completed` with zero findings here would tell a caller the prompt is
      // clean when Vigil was never asked.
      return skippedResult(
        'vigil',
        target,
        startedAt,
        `Vigil server unreachable at ${this.endpoint}: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  private getTimestamp(): number {
    if (typeof performance !== 'undefined' && performance.now) {
      return performance.now();
    }
    return Date.now();
  }

  private extractTextFromTarget(target: ScanTarget): string {
    if (typeof target === 'string') {
      return target;
    }
    
    // Handle common ScanTarget interface shapes
    const t = target as any;
    return t.text ?? t.content ?? t.prompt ?? t.input ?? t.message ?? JSON.stringify(target);
  }
}