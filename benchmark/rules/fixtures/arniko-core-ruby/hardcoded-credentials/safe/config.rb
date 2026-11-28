require "pg"

# Opens the production database with the password from the environment.
def connect
  PG.connect(host: "db.internal", user: "app", password: ENV.fetch("DATABASE_PASSWORD"))
end
