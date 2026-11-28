
import { createHash } from 'node:crypto';

export const fingerprint = (data: string) => createHash('sha256').update(data).digest('hex');
