import rateLimit from 'express-rate-limit';

// Negative: a read-only route keys on the credential, not on ip or a header.
export const statusLimiter = rateLimit({
  windowMs: 60_000,
  max: 60,
  keyGenerator: (req) => req.user.apiKeyId as string,
});
