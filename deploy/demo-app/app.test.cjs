const assert = require('node:assert/strict');
const { once } = require('node:events');
const { test } = require('node:test');
const { createServer } = require('./server.cjs');

test('shop sums cart prices with lodash and reports the installed version', async (t) => {
  const server = createServer().listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  const shop = await fetch(origin);
  assert.equal(shop.status, 200);
  assert.match(await shop.text(), /Cart total: \$20/);
  const readiness = await fetch(`${origin}/health`);
  assert.equal(readiness.status, 200);
  assert.deepEqual((await readiness.json()).dependencies, { lodash: require('./package-lock.json').packages['node_modules/lodash'].version });
});
