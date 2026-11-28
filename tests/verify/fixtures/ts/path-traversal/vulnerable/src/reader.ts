import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(import.meta.dirname, 'public');

export function readDoc(name: string): string {
  return readFileSync(join(ROOT, name), 'utf8'); // ARNIKO-SINK
}
