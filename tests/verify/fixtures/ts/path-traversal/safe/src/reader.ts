import { readFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';

const ROOT = join(import.meta.dirname, 'public');

export function readDoc(name: string): string {
  const target = resolve(ROOT, name);
  if (!target.startsWith(ROOT + sep)) throw new Error('path escapes the document root');
  return readFileSync(target, 'utf8'); // ARNIKO-SINK
}
