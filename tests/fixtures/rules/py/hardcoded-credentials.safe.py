import os

DATABASE_PASSWORD = os.environ["DATABASE_PASSWORD"]
STRIPE_API_KEY = os.environ.get("STRIPE_API_KEY", "")

# Benign literals that share a credential-shaped name but are not secrets.
API_TOKEN = "Bearer"
SECRET_NAME = "my-secret-name"
PASSWORD_URL = "https://example.com/reset"
TOKEN_HEADER = "X-Api-Token"
