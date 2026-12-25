FROM node:22-alpine AS build
WORKDIR /app
COPY package.json tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm install --no-audit --no-fund && npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV NEXUS_MCP_HOME=/home/node/.hardalion
COPY --from=build /app/dist ./dist
COPY package.json LICENSE README.md ./
COPY test/mock-mcp-stdio.mjs /app/demo/mock-mcp-stdio.mjs
RUN mkdir -p /home/node/.hardalion && chown -R node:node /home/node
USER node
ENTRYPOINT ["node", "/app/dist/cli.js", "--mode", "shadow", "--"]
CMD ["node", "/app/demo/mock-mcp-stdio.mjs"]
