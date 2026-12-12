# Demo API image for the testbed. Same Node image (by digest) as the other services in compose.yaml.
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY app.mjs server.mjs ./
USER node
EXPOSE 8082
CMD ["node", "server.mjs"]
