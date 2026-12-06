// Local proof only. Use the same SSE envelope as the hosted Smee relay.
const http = require('node:http');
const subscribers = new Set();

http.createServer(async (request, response) => {
  if (request.method === 'GET') {
    response.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    response.write(': connected\n\n');
    subscribers.add(response);
    request.on('close', () => subscribers.delete(response));
    return;
  }
  if (!subscribers.size) {
    response.writeHead(503).end();
    return;
  }
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const event = JSON.stringify({ ...request.headers, body: JSON.parse(Buffer.concat(chunks)) });
  for (const subscriber of subscribers) subscriber.write(`data: ${event}\n\n`);
  response.writeHead(202).end();
}).listen(3001, '0.0.0.0');
