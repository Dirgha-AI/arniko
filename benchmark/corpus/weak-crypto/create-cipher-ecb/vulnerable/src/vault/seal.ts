import crypto from 'node:crypto';

export function seal(plaintext: string, password: string): string {
  const cipher = crypto.createCipher('aes192', password);
  return cipher.update(plaintext, 'utf8', 'base64') + cipher.final('base64');
}

export function open(ciphertext: string, password: string): string {
  const decipher = crypto.createDecipher('aes192', password);
  return decipher.update(ciphertext, 'base64', 'utf8') + decipher.final('utf8');
}
