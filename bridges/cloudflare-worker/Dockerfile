FROM node:22-bookworm-slim

RUN mkdir -p /workspace /opt/hourglass \
    && chown -R node:node /workspace

COPY container/agent.mjs /opt/hourglass/agent.mjs

WORKDIR /workspace
EXPOSE 8080

ENTRYPOINT ["node", "/opt/hourglass/agent.mjs"]
