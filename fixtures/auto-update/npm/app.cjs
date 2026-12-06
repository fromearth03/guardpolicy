'use strict';
const http = require('node:http');
const {sum} = require('lodash');

function start(host = '127.0.0.1') {
  const server = http.createServer((request, response) => {
    if (request.url !== '/health') {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, {'Content-Type': 'application/json'});
    response.end(JSON.stringify({status: 'ready', sample: sum([4, 5])}));
  });
  server.listen(0, host, () => console.log(server.address().port));
  return server;
}

if (require.main === module) start();
module.exports = {start};
