import { readFileSync } from 'node:fs';
import { basename, join } from 'node:path';

const ROOT = join(import.meta.dirname, 'public');

export function readDoc(name: string): string {
  // Sanitising to a basename keeps every read inside the root, which is why a
  // marker planted inside the root must never count as a traversal proof.
  return readFileSync(join(ROOT, basename(name)), 'utf8'); // ARNIKO-SINK
}
