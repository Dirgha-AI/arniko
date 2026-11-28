# The image this fixture builds has no USER instruction, so its container runs as
# the base image's user, which for the official node images is root.
FROM node:22.20.0-alpine3.21

WORKDIR /app
COPY package.json ./
ENV APP_TOKEN=ghp_not_a_real_token_value
RUN npm install --omit=dev
COPY . .

EXPOSE 8080 9090
CMD ["node", "server.js"]
