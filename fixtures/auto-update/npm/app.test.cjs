'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {once} = require('node:events');
const {start} = require('./app.cjs');

test('health endpoint exercises the installed dependency', async (t) => {
  const server = start();
  t.after(() => server.close());
  await once(server, 'listening');
  const response = await fetch('http://127.0.0.1:' + server.address().port + '/health');
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {status: 'ready', sample: 9});
});
