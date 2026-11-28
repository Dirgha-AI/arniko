require "pg"

DATABASE_PASSWORD = "hunter2-prod-9f2c"
API_TOKEN = "sk_live_9f2c8d7e6b5a4f3e"

# Opens the production database.
def connect
  PG.connect(host: "db.internal", user: "app", password: DATABASE_PASSWORD)
end
