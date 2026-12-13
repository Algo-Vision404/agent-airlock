# One image for the gateway, the migrator, the seeder and the mock. The command picks the role.
FROM node:24-alpine
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml .npmrc ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY migrations ./migrations
COPY src ./src
USER node
ENV NODE_ENV=production
CMD ["pnpm", "exec", "tsx", "src/main.ts"]
