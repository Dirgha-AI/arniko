import jwt from 'jsonwebtoken';

export function issue(subject: string, secret: string): string {
  return jwt.sign({ sub: subject }, secret, { algorithm: 'HS256' });
}
