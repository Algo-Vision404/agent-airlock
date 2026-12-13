# One image for the gateway, the migrator, the seeder and the mock. The command picks the role.
FROM node:24-alpine
WORKDIR /app
# pnpm is fetched once at build into a shared cache, so containers running as `node` start offline.
ENV COREPACK_HOME=/opt/corepack
RUN corepack enable
COPY package.json pnpm-lock.yaml .npmrc ./
RUN pnpm install --frozen-lockfile && chmod -R a+rX /opt/corepack
COPY tsconfig.json ./
COPY migrations ./migrations
COPY src ./src
USER node
ENV NODE_ENV=production
CMD ["pnpm", "exec", "tsx", "src/main.ts"]
