# Multi-stage container build for `lumoauth` (MCP reverse proxy & Envoy ext_authz server).
# There is no published image: build it from this repository and push it to
# your own registry, for example
#
#   docker build -t registry.example.com/lumoauth-mcp:1.4.0 .
#   docker run --rm registry.example.com/lumoauth-mcp:1.4.0 --help
FROM node:22-alpine AS builder
WORKDIR /build

COPY package.json package-lock.json ./
COPY packages/mcp/package.json packages/mcp/
COPY packages/lumoauth/package.json packages/lumoauth/

RUN npm ci --ignore-scripts
# .dockerignore keeps the host's node_modules and dist out of the context.
COPY packages/ packages/
RUN npm run build && npm prune --omit=dev --ignore-scripts

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    PORT=8080

# The workspace as built: the packages' dist folders and their production
# dependencies (some of them sit in packages/*/node_modules).
COPY --from=builder /build/package.json ./
COPY --from=builder /build/node_modules ./node_modules
COPY --from=builder /build/packages ./packages

USER 65532:65532
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

# The `lumoauth` command (package.json "bin": dist/cli.js).
ENTRYPOINT ["node", "packages/lumoauth/dist/cli.js"]
CMD ["--help"]
