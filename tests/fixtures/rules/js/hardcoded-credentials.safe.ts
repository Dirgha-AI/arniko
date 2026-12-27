export const config = {
  dbPassword: process.env.DB_PASSWORD,
  apiToken: process.env.API_TOKEN,
};

// Benign literals that share a credential-shaped name but are not secrets.
export const labels = {
  token: "Bearer",
  authToken: "application/json",
  apiKey: "my-api-key",
  secret: "top-secret",
};
