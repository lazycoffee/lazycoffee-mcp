FROM node:22-alpine

WORKDIR /app

COPY package.json README.md LICENSE ./
COPY dist/ ./dist/

USER node

ENTRYPOINT ["node", "dist/cli.js"]
