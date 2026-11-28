FROM node:20.11.1-bookworm-slim
ENV NODE_ENV=production
COPY . /app
RUN npm ci --omit=dev
USER node
HEALTHCHECK CMD node healthcheck.js
CMD ["node", "index.js"]
