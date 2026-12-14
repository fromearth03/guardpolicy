FROM node:24-alpine
LABEL com.guardpolicy.demo=live-deploy
WORKDIR /opt/smee
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
USER node
ENTRYPOINT ["/opt/smee/node_modules/.bin/smee"]
