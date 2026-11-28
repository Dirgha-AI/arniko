import jwt from 'jsonwebtoken';

export function read(token: string, secret: string): unknown {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}
