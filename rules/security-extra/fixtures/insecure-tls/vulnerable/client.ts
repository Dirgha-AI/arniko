import https from 'node:https';

const agent = new https.Agent({ rejectUnauthorized: false });
export const client = agent;
