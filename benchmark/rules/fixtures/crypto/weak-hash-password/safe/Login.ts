import { scrypt } from 'node:crypto';

export function fingerprint(password: string): Promise<Buffer> {
  return new Promise((resolve, reject) =>
    scrypt(password, 'salt-from-store', 64, (error, derived) => (error ? reject(error) : resolve(derived))),
  );
}
