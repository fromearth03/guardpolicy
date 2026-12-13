const http = require('node:http');
const { sumBy } = require('lodash');
const marked = require('marked');
const lodash = require('lodash/package.json').version;
const app = require('./package.json').version;
const release = process.env.GP_RELEASE || 'local';
const cart = [{ price: 12 }, { price: 8 }];
const productDescription = '**Trail mug** for hot drinks on the go.';

function createServer() {
  const descriptionHtml = marked(productDescription);
  return http.createServer((request, response) => {
    if (request.method !== 'GET') {
      response.writeHead(405, { Allow: 'GET' }).end();
    } else if (request.url === '/health') {
      response.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      response.end(JSON.stringify({ status: 'ok', release, app, dependencies: { lodash } }));
    } else if (request.url === '/') {
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      response.end(`<!doctype html><html lang="en"><meta charset="utf-8">
<title>GuardPolicy demo shop</title><h1>GuardPolicy demo shop</h1>
<p>Cart total: $${sumBy(cart, 'price')}</p>${descriptionHtml}
<p>App ${app} · lodash ${lodash}</p></html>`);
    } else {
      response.writeHead(404).end();
    }
  });
}

if (require.main === module) createServer().listen(3000, '0.0.0.0');
module.exports = { createServer };
