import crypto from 'node:crypto';

export function etag(body: string): string {
  const digest = crypto.createHash('md5').update(body, 'utf8').digest('hex');
  return `"${digest}"`;
}

export function isFresh(requestEtag: string | undefined, body: string): boolean {
  return requestEtag !== undefined && requestEtag === etag(body);
}
