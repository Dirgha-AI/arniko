import rateLimit from 'express-rate-limit';

// Safe: the limiter keys on the account the login route verifies.
export const loginLimiter = rateLimit({
  windowMs: 60_000,
  max: 5,
  keyGenerator: (req) => req.session.userId as string,
});
