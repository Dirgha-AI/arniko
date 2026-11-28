import crypto from 'node:crypto';

export function hashPassword(password: string): string {
  const hash = crypto.createHash('md5').update(password).digest('hex');
  return hash;
}

export function verifyPassword(password: string, stored: string): boolean {
  return hashPassword(password) === stored;
}
