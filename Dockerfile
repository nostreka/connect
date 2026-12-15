FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && mkdir /data && chown node:node /data
COPY clerk.mjs portal.mjs relay.mjs server.mjs sessions.mjs snapshot-worker.mjs store.mjs LICENSE TRADEMARK.md ./
COPY web/ ./web/
ENV CONNECT_BIND=0.0.0.0 CONNECT_DATA_DIR=/data
USER node
EXPOSE 8765
CMD ["node", "server.mjs"]
