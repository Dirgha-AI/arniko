FROM node:latest

WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN npm install -g pnpm@9 && pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

USER root
EXPOSE 8080
CMD ["node", "dist/server.js"]
