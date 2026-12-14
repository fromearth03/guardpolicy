FROM eclipse-temurin:21-jdk-jammy AS build
WORKDIR /src
COPY core core
COPY scripts/build-core.sh scripts/build-core.sh
RUN bash scripts/build-core.sh

FROM node:24-alpine AS node
FROM docker:29-cli AS docker
FROM eclipse-temurin:21-jre-alpine
LABEL com.guardpolicy.demo=live-deploy
RUN apk add --no-cache python3
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
WORKDIR /opt/guardpolicy
COPY --from=build /src/core/build/classes core/build/classes
COPY core/lib core/lib
COPY core/deployment.guard core/deployment.guard
COPY agent agent
COPY deploy/bin deploy/bin
COPY deploy/demo-app deploy/demo-app
COPY deploy/app.Dockerfile deploy/hook.json deploy/
RUN python3 -c "import tomllib" && node --version && npm --version && docker buildx version
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 npm_config_cache=/state/npm-cache
ENTRYPOINT ["/opt/guardpolicy/deploy/bin/agent-entrypoint.sh"]
