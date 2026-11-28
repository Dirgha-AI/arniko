import express from 'express';

const app = express();

app.post('/accounts/reset', async (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  await storeResetToken(req.body.email, resetToken);
  res.send({ sent: true });
});

export async function storeResetToken(email: string, token: string): Promise<void> {
  await fetch(`${process.env.STORE_URL}/reset/${encodeURIComponent(email)}`, { method: 'PUT', body: token });
}

export default app;
