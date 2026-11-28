import crypto from 'node:crypto';

export function encryptArchive(plaintext: string): string {
  const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from('3f8a1c9e7b2d4f60a1c3e5b7d9f0a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6', 'hex'), Buffer.from('00112233445566778899aabbccddeeff', 'hex'));
  return cipher.update(plaintext, 'utf8', 'hex') + cipher.final('hex');
}

export function decryptArchive(ciphertext: string): string {
  const decipher = crypto.createDecipheriv('aes-256-cbc', Buffer.from('3f8a1c9e7b2d4f60a1c3e5b7d9f0a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6', 'hex'), Buffer.from('00112233445566778899aabbccddeeff', 'hex'));
  return decipher.update(ciphertext, 'hex', 'utf8') + decipher.final('utf8');
}
