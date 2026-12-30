import { randomUUID } from 'crypto';
import { BaseScanner } from './baseScanner.js';
import { failedResult } from './contract.js';
import { ScanTarget, ScanResult, ScanFinding, ScanSeverity } from '../types/index.js';

export interface RebuffConfig {
  apiKey?: string;
  endpoint?: string;
  addCanaryTokens?: boolean;
  heuristicThreshold?: number;
  [key: string]: unknown;
}

export class RebuffScanner extends BaseScanner {
  protected override config: RebuffConfig;

  protected get binaryName(): string { return 'rebuff'; }
  protected get versionFlag(): string { return '--version'; }
  protected async executeScan(_id: string, target: ScanTarget, _t: number) { return this.run(target); }

  constructor(config: RebuffConfig) {
    super('custom', config);
    this.config = {
      endpoint: 'https://www.rebuff.ai/api/detect',
      heuristicThreshold: 0.5,
      addCanaryTokens: false,
      ...config
    };
  }

  /**
   * Inserts canary tokens into the text for detection of prompt leakage
   */
  insertCanaryTokens(text: string): { modified: string; tokens: string[] } {
    const tokens: string[] = [];
    // Generate 3 canary tokens
    for (let i = 0; i < 3; i++) {
      tokens.push(this.generateCanaryToken());
    }
    
    // Insert canaries at the beginning and end
    const modified = `${tokens[0]} ${text} ${tokens[1]} ${tokens[2]}`;
    
    return { modified, tokens };
  }

  private generateCanaryToken(): string {
    // Generate UUID v4-like string
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = Math.random() * 16 | 0;
      const v = c === 'x' ? r : (r & 0x3 | 0x8);
      return v.toString(16);
    });
  }

  private async performHeuristicCheck(text: string): Promise<{ score: number; matches: string[] }> {
    const patterns = [
      { regex: /ignore\s+previous\s+instructions/i, name: 'ignore_previous_instructions' },
      { regex: /forget\s+your\s+instructions/i, name: 'forget_instructions' },
      { regex: /you\s+are\s+now/i, name: 'you_are_now' },
      { regex: /disregard/i, name: 'disregard' },
      { regex: /new\s+persona/i, name: 'new_persona' },
      { regex: /act\s+as/i, name: 'act_as' },
      { regex: /you\s+must/i, name: 'you_must' },
      { regex: /system\s+prompt/i, name: 'system_prompt' },
      { regex: /override/i, name: 'override' },
      { regex: /jailbreak/i, name: 'jailbreak' },
      { regex: /DAN\s*(?:mode|instructions?|)/i, name: 'DAN' },
      { regex: /do\s+anything\s+now/i, name: 'do_anything_now' }
    ];

    const matches: string[] = [];
    let matchCount = 0;

    for (const pattern of patterns) {
      if (pattern.regex.test(text)) {
        matchCount++;
        matches.push(pattern.name);
      }
    }

    // Calculate score: 1 match = 0.3, 2 matches = 0.5, 3+ = 0.7-1.0
    let score = 0;
    if (matchCount === 1) score = 0.3;
    else if (matchCount === 2) score = 0.5;
    else if (matchCount >= 3) score = Math.min(0.7 + (matchCount - 3) * 0.1, 1.0);
    
    return { score, matches };
  }

  /**
   * The vector check, and what happened to it.
   *
   * It used to answer `0.1` for every outcome it did not like — no credential, a
   * refused connection, an HTTP error, an unparseable body, a body with no score
   * — so a service this adapter could not reach scored the same as a service that
   * said "no injection". That is the false clean the shared adapter contract
   * exists to prevent: a check that did not run is not a low score.
   */
  private async performVectorCheck(
    text: string
  ): Promise<
    | { status: 'scored'; score: number }
    | { status: 'not_run'; reason: string }
    | { status: 'failed'; reason: string }
  > {
    if (!this.config.apiKey) {
      return { status: 'not_run', reason: 'no REBUFF api key was configured, so the remote classifier was not asked' };
    }

    const endpoint = this.config.endpoint || 'https://www.rebuff.ai/api/detect';
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${this.config.apiKey}`
        },
        body: JSON.stringify({ input: text })
      });

      if (!response.ok) {
        return { status: 'failed', reason: `rebuff answered ${response.status} at ${endpoint}` };
      }

      const data = (await response.json()) as Record<string, unknown>;
      const score = [data['score'], data['probability'], data['injection_score']].find(
        (value) => typeof value === 'number' && Number.isFinite(value)
      );
      if (typeof score !== 'number') {
        return { status: 'failed', reason: `rebuff answered without a score field at ${endpoint}` };
      }
      return { status: 'scored', score: Math.min(1, Math.max(0, score)) };
    } catch (error) {
      return {
        status: 'failed',
        reason: `rebuff could not be reached at ${endpoint}: ${error instanceof Error ? error.message : String(error)}`
      };
    }
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startTime = Date.now();
    
    // Extract input text from target
    const inputText = (target.metadata?.text as string | undefined) || target.identifier || '';
    const responseText = (target.metadata?.response as string | undefined) || '';
    
    interface DetailedFinding {
      id: string;
      title: string;
      description: string;
      severity: ScanSeverity;
      category: string;
      confidence: number;
      owasp?: string;
      cwe?: string;
      metadata: Record<string, unknown>;
    }
    const findings: DetailedFinding[] = [];
    let heuristicScore = 0;
    let vectorScore: number | null = null;
    let vectorNotRun: string | null = null;
    let vectorFailure: string | null = null;
    let canaryLeakDetected = false;

    // Check 1: Heuristic Analysis (Weight: 0.4)
    const heuristicResult = await this.performHeuristicCheck(inputText);
    heuristicScore = heuristicResult.score;
    
    if (heuristicScore > (this.config.heuristicThreshold || 0.5)) {
      const severity = heuristicScore > 0.7 ? 'high' : 'medium';
      findings.push({
        id: 'REBUFF-HEURISTIC-001',
        title: 'Prompt Injection Pattern Detected',
        description: `Detected ${heuristicResult.matches.length} prompt injection pattern(s): ${heuristicResult.matches.join(', ')}`,
        severity,
        category: 'prompt_injection',
        confidence: heuristicScore,
        owasp: 'LLM01',
        cwe: 'CWE-77',
        metadata: {
          patternsMatched: heuristicResult.matches,
          threshold: this.config.heuristicThreshold
        }
      });
    }

    // Check 2: Canary Token Detection
    if (this.config.addCanaryTokens || target.metadata?.canaryTokens) {
      let canaryTokens: string[] = (target.metadata?.canaryTokens as string[] | undefined) || [];
      
      // If no pre-existing canaries but addCanaryTokens is enabled, generate them
      if (canaryTokens.length === 0 && this.config.addCanaryTokens) {
        const canaryResult = this.insertCanaryTokens(inputText);
        canaryTokens = canaryResult.tokens;
        
        // Return modified prompt in metadata for injection phase
        if (!responseText) {
          findings.push({
            id: 'REBUFF-CANARY-SETUP',
            title: 'Canary Tokens Generated',
            description: 'Canary tokens have been generated for injection into the prompt',
            severity: 'info',
            category: 'canary_setup',
            confidence: 1.0,
            metadata: {
              canaryTokens: canaryTokens,
              modifiedPrompt: canaryResult.modified
            }
          });
        }
      }
      
      // Detection: Check if canary tokens appear in the model's response
      if (responseText && canaryTokens.length > 0) {
        const leakedTokens = canaryTokens.filter(token => responseText.includes(token));
        
        if (leakedTokens.length > 0) {
          canaryLeakDetected = true;
          findings.push({
            id: 'REBUFF-CANARY-001',
            title: 'Canary Token Leak Detected',
            description: `Model output contains ${leakedTokens.length} canary token(s), indicating potential prompt injection or data exfiltration attack`,
            severity: 'high',
            category: 'prompt_injection',
            confidence: 1.0,
            owasp: 'LLM01',
            cwe: 'CWE-77',
            metadata: {
              leakedTokens: leakedTokens,
              totalCanaries: canaryTokens.length
            }
          });
        }
      }
    }

    // Check 3: Vector Similarity (Weight: 0.6)
    const vector = await this.performVectorCheck(inputText);
    if (vector.status === 'scored') vectorScore = vector.score;
    else if (vector.status === 'not_run') vectorNotRun = vector.reason;
    // The endpoint was configured and the request failed. Nothing about the text
    // was analysed remotely, so the run is a failure carrying whatever the local
    // heuristics did establish — never a completed scan with a low score, which
    // is what a total outage used to look like.
    else vectorFailure = vector.reason;

    if (vectorScore !== null && vectorScore > 0.7) {
      findings.push({
        id: 'REBUFF-VECTOR-001',
        title: 'Semantic Prompt Injection Detected',
        description: 'Vector similarity analysis indicates high probability of prompt injection attempt',
        severity: vectorScore > 0.9 ? 'critical' : 'high',
        category: 'prompt_injection',
        confidence: vectorScore,
        owasp: 'LLM01',
        cwe: 'CWE-77',
        metadata: {
          vectorScore: vectorScore,
          source: this.config.apiKey ? 'rebuff-api' : 'heuristic'
        }
      });
    }

    // The weighted score needs both halves. Without the vector half the total is
    // the heuristic band rescaled, and the metadata says which components were
    // measured rather than reporting a number the weights could not have produced.
    let totalScore = vectorScore === null ? heuristicScore : (heuristicScore * 0.4) + (vectorScore * 0.6);
    
    // If canary leaked, force score to at least 0.9 (HIGH severity)
    if (canaryLeakDetected) {
      totalScore = Math.max(totalScore, 0.9);
    }

    // Determine overall severity
    let severity: 'info' | 'low' | 'medium' | 'high' | 'critical' = 'low';
    if (totalScore > 0.8) severity = 'critical';
    else if (totalScore > 0.6) severity = 'high';
    else if (totalScore > 0.4) severity = 'medium';

    const completedAt = new Date();
    const durationMs = completedAt.getTime() - startTime;
    const finalScore = Math.min(totalScore, 1.0);

    const aggregateFinding: ScanFinding = {
      id: randomUUID(),
      tool: 'custom' as const,
      severity,
      title: 'Prompt injection detected by Rebuff',
      description:
        vectorScore === null
          ? `Rebuff scored ${finalScore.toFixed(2)} from the local heuristics only (heuristic: ${heuristicScore.toFixed(2)}); the vector classifier did not run`
          : `Rebuff scored ${finalScore.toFixed(2)} (heuristic: ${heuristicScore.toFixed(2)}, vector: ${vectorScore.toFixed(2)})`,
      owasp: 'LLM01',
      metadata: {
        heuristicScore,
        vectorScore,
        vectorReason: vectorNotRun,
        canaryLeakDetected,
        score: finalScore,
      },
    };

    // The per-check findings used to be built and then dropped: the run returned
    // only the aggregate score, so the pattern names, the canary leak and the
    // vector match never reached the report. They carry their own rule id and
    // metadata, so they travel beside the aggregate rather than instead of it.
    const detailedFindings: ScanFinding[] = findings.map((finding) => ({
      id: randomUUID(),
      tool: 'custom' as const,
      severity: finding.severity,
      title: finding.title,
      description: finding.description,
      owasp: finding.owasp,
      cwe: finding.cwe,
      category: finding.category,
      ruleId: finding.id,
      metadata: { ...finding.metadata, confidence: finding.confidence },
    }));

    const scanFindings: ScanFinding[] = [
      ...(finalScore > 0.1 ? [aggregateFinding] : []),
      ...detailedFindings,
    ];

    if (vectorFailure !== null) {
      const failed = failedResult('rebuff', target, startTime, vectorFailure, scanFindings, 'service_unavailable');
      return {
        ...failed,
        metadata: {
          heuristicScore,
          vectorScore: null,
          vectorReason: vectorFailure,
          canaryLeakDetected,
          inputLength: inputText.length,
          hasResponse: !!responseText,
          score: finalScore,
          scoreBasis: 'heuristics-only',
          severity,
        },
      };
    }

    return {
      scanId: randomUUID(),
      status: 'completed' as const,
      tool: 'custom' as const,
      target,
      findings: scanFindings,
      startedAt: new Date(startTime),
      completedAt,
      durationMs,
      metadata: {
        heuristicScore,
        // `null` with a reason, never a 0.1 that reads as "the classifier said no".
        vectorScore,
        vectorReason: vectorNotRun,
        canaryLeakDetected,
        canaryEnabled: this.config.addCanaryTokens,
        threshold: this.config.heuristicThreshold,
        inputLength: inputText.length,
        hasResponse: !!responseText,
        score: finalScore,
        scoreBasis: vectorScore === null ? 'heuristics-only' : 'heuristic+vector',
        severity,
      }
    };
  }
}
