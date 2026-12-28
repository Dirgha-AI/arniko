export const provider = {
  id: 'gemini-cli',
  oauth: {
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    clientId: 'demo-client-id.apps.example.test',
    clientSecret: '__SYNTHETIC_OAUTH_SECRET__',
    scopes: ['openid', 'email', 'profile'],
  },
};
