# The names of the settings this build reads. None of them is a secret.
DATABASE_PASSWORD_ENV = "DATABASE_PASSWORD"
API_KEY_HEADER = "X-Api-Key"
ACCESS_KEY_ENV = "AWS_ACCESS_KEY_ID"

def password
  ENV.fetch(DATABASE_PASSWORD_ENV)
end
