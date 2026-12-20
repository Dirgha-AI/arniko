import https from 'node:https';

// Documentation notes that rejectUnauthorized should never be false.
const options = { rejectUnauthorized: true, minVersion: 'TLSv1.2' };
const agent = new https.Agent(options);
export const client = agent;
