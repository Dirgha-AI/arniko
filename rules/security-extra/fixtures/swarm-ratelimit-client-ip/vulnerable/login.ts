import rateLimit from 'express-rate-limit';

// Vulnerable: req.ip is attacker-chosen behind a proxy via X-Forwarded-For.
export const loginLimiter = rateLimit({
  windowMs: 60_000,
  max: 5,
  keyGenerator: (req) => req.ip,
});
