import { randomBytes } from 'node:crypto';
import express from 'express';

const app = express();

app.post('/accounts/reset', async (req, res) => {
  // 32 bytes from the CSPRNG: 256 bits of entropy, not a float rendered in base 36.
  const resetToken = randomBytes(32).toString('base64url');
  await storeResetToken(req.body.email, resetToken);
  res.send({ sent: true });
});

export async function storeResetToken(email: string, token: string): Promise<void> {
  await fetch(`${process.env.STORE_URL}/reset/${encodeURIComponent(email)}`, { method: 'PUT', body: token });
}

export default app;
