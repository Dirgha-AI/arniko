import rateLimit from 'express-rate-limit';

// Vulnerable: the raw forwarding header as key is rotated per request.
export const signupLimiter = rateLimit({
  windowMs: 60_000,
  max: 3,
  keyGenerator: (req) => req.headers['x-forwarded-for'] as string,
});
