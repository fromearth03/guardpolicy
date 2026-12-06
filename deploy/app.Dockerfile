FROM node:24-alpine
WORKDIR /shop
COPY --chown=node:node package.json package-lock.json server.cjs ./
COPY --chown=node:node node_modules ./node_modules
USER node
EXPOSE 3000
CMD ["node", "server.cjs"]
