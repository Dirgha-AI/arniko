import os

DATABASE_PASSWORD = os.environ["DATABASE_PASSWORD"]
STRIPE_API_KEY = os.environ.get("STRIPE_API_KEY", "")
