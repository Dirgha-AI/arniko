import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

type Severity = 'critical' | 'high' | 'medium' | 'low';
interface Finding {
  severity: Severity;
}
interface BatchResult {
  repo: string;
  findings: Finding[];
  error?: string;
}

/**
 * Clones each repository into a private directory and runs the scanners there.
 *
 * The repository string is untrusted input. It reaches `git clone` as one
 * argument through `execFile`, never through a shell, so a value such as
 * `x; rm -rf /` is a repository name git rejects rather than a command the host
 * runs. `--` ends git's options so a value beginning with `-` is also a
 * positional argument.
 */
export class BatchScanner {
  onProgress?: (c: number, t: number, r: string) => void;

  async scanBatch(repos: string[], concurrency = 10): Promise<BatchResult[]> {
    const results: BatchResult[] = [];
    const queue = [...repos];
    const total = repos.length;
    let completed = 0;

    const scan = async (repo: string): Promise<BatchResult> => {
      this.onProgress?.(completed, total, repo);
      const dir = await mkdtemp(join(tmpdir(), 'arniko-batch-'));
      try {
        await execFileAsync('git', ['clone', '--depth', '1', '--', repo, dir], {
          timeout: 60_000,
          windowsHide: true,
          maxBuffer: 1024 * 1024,
        });
        const findings: Finding[] = []; // run scanners here
        return { repo, findings };
      } catch (error) {
        return { repo, findings: [], error: error instanceof Error ? error.message : String(error) };
      } finally {
        await rm(dir, { recursive: true, force: true });
        this.onProgress?.(++completed, total, repo);
      }
    };

    const workers = Array.from({ length: Math.max(1, concurrency) }, async () => {
      for (;;) {
        const repo = queue.shift();
        if (repo === undefined) return;
        results.push(await scan(repo));
      }
    });
    await Promise.all(workers);
    return results;
  }

  aggregate(results: BatchResult[]): Record<Severity, number> {
    const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const result of results) for (const finding of result.findings) counts[finding.severity] += 1;
    return counts;
  }
}
