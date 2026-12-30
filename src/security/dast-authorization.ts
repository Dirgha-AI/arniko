import { readFileSync, writeFileSync, mkdirSync } from 'fs';
import { resolve } from 'path';
import { homedir } from 'os';
import { lookup, resolveTxt } from 'dns/promises';
import { isIP } from 'net';

const MAX_HOMEPAGE_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 10_000;

function isPrivateAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) {
    const [a = 0, b = 0] = address.split('.').map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0) ||
      (a === 192 && b === 2) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51) ||
      (a === 203 && b === 0) ||
      a >= 224
    );
  }
  if (version === 6) {
    const lower = address.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice('::ffff:'.length);
      return isIP(mapped) === 4 ? isPrivateAddress(mapped) : true;
    }
    const first = Number.parseInt(lower.split(':')[0] ?? '', 16);
    if (!Number.isFinite(first)) return true;
    return (
      (first & 0xfe00) === 0xfc00 ||
      (first & 0xffc0) === 0xfe80 ||
      (first & 0xff00) === 0xff00
    );
  }
  return true;
}

async function assertPublicHostname(hostname: string): Promise<void> {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (
    host === '' ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error('hostname is not public');
  }
  if (isIP(host)) {
    if (isPrivateAddress(host)) throw new Error('hostname is not public');
    return;
  }
  const addresses = await lookup(host, { all: true, verbatim: true });
  if (addresses.length === 0 || addresses.some((entry) => isPrivateAddress(entry.address))) {
    throw new Error('hostname is not public');
  }
}

export class DASTAuthorization {
  private configPath = resolve(homedir(), '.arniko/authorized-targets.json');
  private load(): string[] {
    try {
      const parsed: unknown = JSON.parse(readFileSync(this.configPath, 'utf8'));
      if (!Array.isArray(parsed)) return [];
      return parsed.filter((entry): entry is string => typeof entry === 'string');
    } catch {
      return [];
    }
  }
  private save(t: string[]): void {
    mkdirSync(resolve(this.configPath, '..'), { recursive: true });
    writeFileSync(this.configPath, JSON.stringify(t));
  }
  async authorize(target: string): Promise<{ authorized: boolean; scope: string[] }> {
    const authorized = this.load().includes(target);
    return { authorized, scope: authorized ? ['dast'] : [] };
  }
  async verifyOwnership(domain: string, token: string): Promise<boolean> {
    if (typeof token !== 'string' || token.trim() === '') return false;
    const marker = `arniko-verify=${token}`;
    try {
      const records = await resolveTxt(domain);
      if (records.some((chunks) => chunks.join('').trim() === marker)) return true;
    } catch {
      // Fall through to the homepage marker.
    }
    try {
      const html = await this.fetchHomepage(domain);
      return html.includes(marker);
    } catch {
      return false;
    }
  }
  private async fetchHomepage(domain: string): Promise<string> {
    if (/[\s/?#@\\]/.test(domain)) throw new Error('invalid domain');
    const url = new URL(`https://${domain}`);
    if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443')) {
      throw new Error('invalid domain');
    }
    await assertPublicHostname(url.hostname);
    const response = await fetch(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { accept: 'text/html' },
    });
    if (!response.ok || !response.body) return '';
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > MAX_HOMEPAGE_BYTES) {
        await reader.cancel();
        break;
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  getAuthorizedTargets(): string[] {
    return this.load();
  }
  async addTarget(domain: string, token: string): Promise<void> {
    if (!(await this.verifyOwnership(domain, token))) throw new Error('Verification failed');
    const list = this.load();
    if (!list.includes(domain)) {
      list.push(domain);
      this.save(list);
    }
  }
  revokeTarget(domain: string): void {
    this.save(this.load().filter((d) => d !== domain));
  }
}
