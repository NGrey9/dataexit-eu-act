FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/dataexit-eu-act" \
      org.opencontainers.image.title="DataExit Kit MCP Server" \
      org.opencontainers.image.description="EU Data Act Art. 29 cloud switching & egress-fee BigInt auditor and switching notice MCP server." \
      org.opencontainers.image.url="https://ngrey9.github.io/dataexit-eu-act/" \
      org.opencontainers.image.source="https://github.com/NGrey9/dataexit-eu-act" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY fixtures ./fixtures

RUN addgroup -S dataexit && adduser -S dataexit -G dataexit \
  && chown -R dataexit:dataexit /app

USER dataexit
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
