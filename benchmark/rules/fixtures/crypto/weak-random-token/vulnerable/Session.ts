import { randomUUID } from 'node:crypto';

/** A session id that is guessable: Math.random is a PRNG seeded by the clock. */
export function issueSession(): string {
  const session = Math.random().toString(36).slice(2);
  return session;
}
