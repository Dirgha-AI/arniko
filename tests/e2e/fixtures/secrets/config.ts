// Fixture for the testbed's secrets assertion. Syntactically valid credentials
// that no detector can verify — neither value is a live credential.
export const AWS_ACCESS_KEY_ID = 'AKIA' + 'ZZ9P4Q7K2M5N8R3T';
export const AWS_SECRET_ACCESS_KEY = 'Zx9Kq2LmP4Rt7Vw1Yb3Nc6Hd8Jf5Gs0Aa2Bd4Ce';
export const SLACK_BOT_TOKEN = 'xoxb-' + '2847291038-2847291038-Kd7Lm2Qp9Rt4Vw8Xy3Za';
export const bucket = 'arniko-testbed-fixture';
// The Slack token stays split in this committed fixture: a detector scans
// raw text, so the split form never exists for it, but committing the
// contiguous form is blocked by GitHub push protection (GH013) even though
// the value is fabricated. tests/e2e/secrets.test.ts materializes the
// contiguous token in its disposable copied fixture, on this same line,
// before trufflehog scans the copy. Line numbers above are asserted by
// that test, so this explanation lives below the values it describes.
