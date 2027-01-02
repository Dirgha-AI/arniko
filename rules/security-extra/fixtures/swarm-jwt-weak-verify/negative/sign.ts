import jwt from 'jsonwebtoken';

// Negative: signing, not verifying.
export const token = jwt.sign({ sub: 'user-1' }, privateKey, { algorithm: 'RS256' });
