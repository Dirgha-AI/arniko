import { randomBytes } from 'node:crypto';

export function issueSession(): string {
  const session = randomBytes(32).toString('hex');
  return session;
}
