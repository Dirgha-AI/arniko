# Safety module contract

## Purpose

Bound untrusted input sizes before parsing, scanning, or persistence so a single oversized request cannot exhaust memory or bypass downstream limits.

## Invariants

- Limits are explicit and fail closed.
- Oversized input is rejected before expensive work.
- Errors do not echo the rejected payload.
- Byte and character limits are not conflated.

## Tests

- `tests/safety/input-limits.test.ts`

## Owner

Department 8 — Enterprise readiness.

## Never

- Never silently truncate security-relevant input.
- Never allocate from an untrusted declared size without a cap.
- Never include rejected content in logs.
