FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
USER root
CMD ["node", "dist/index.js"]
