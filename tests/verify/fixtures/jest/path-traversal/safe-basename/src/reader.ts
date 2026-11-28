import { readFileSync } from 'node:fs';
import { basename, join } from 'node:path';

const ROOT = join(__dirname, 'public');

export function readDoc(name: string): string {
  return readFileSync(join(ROOT, basename(name)), 'utf8'); // ARNIKO-SINK
}
