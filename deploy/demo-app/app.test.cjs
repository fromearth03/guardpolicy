const assert = require('node:assert/strict');
const { once } = require('node:events');
const { test } = require('node:test');
const { createServer } = require('./server.cjs');

test('shop renders the cart total and Markdown description and reports the lodash version', async (t) => {
  const server = createServer().listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  const shop = await fetch(origin);
  assert.equal(shop.status, 200);
  const page = await shop.text();
  assert.match(page, /Cart total: \$20/);
  assert.match(page, /<p><strong>Trail mug<\/strong> for hot drinks on the go\.<\/p>/);
  const readiness = await fetch(`${origin}/health`);
  assert.equal(readiness.status, 200);
  assert.deepEqual((await readiness.json()).dependencies, { lodash: require('./package-lock.json').packages['node_modules/lodash'].version });
});
