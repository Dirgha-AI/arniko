// Negative: two server-side values compared with ===, no request involved.
export const sameToken = config.primaryToken === config.previousToken;
