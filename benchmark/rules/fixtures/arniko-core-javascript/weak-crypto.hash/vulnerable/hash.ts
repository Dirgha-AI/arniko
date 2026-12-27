
import { createHash } from 'node:crypto';

export const fingerprint = (data: string) => createHash('md5').update(data).digest('hex');
