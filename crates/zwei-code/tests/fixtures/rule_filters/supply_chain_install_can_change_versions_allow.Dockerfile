FROM node:22-alpine
WORKDIR /app
RUN yarn install --frozen-lockfile
