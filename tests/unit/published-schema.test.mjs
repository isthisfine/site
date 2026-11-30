// S4-1: common validators (Ajv 8, python-jsonschema 4) check multipleOf by floating-point division, so a
// fractional multipleOf rejects valid values (8.1 / 0.1 = 80.99999999999999). Outside readers must be able
// to validate every served record with an off-the-shelf validator, so the published schema has none.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { ROOT, readJSON } from './helpers.mjs';

const naiveMultipleOf = (value, m) => Number.isInteger(value / m); // what Ajv and python-jsonschema do

function fractionalMultipleOf(node, path = '#', out = []) {
  if (Array.isArray(node)) node.forEach((n, i) => fractionalMultipleOf(n, `${path}/${i}`, out));
  else if (node && typeof node === 'object') {
    if (typeof node.multipleOf === 'number' && !Number.isInteger(node.multipleOf)) out.push(`${path}/multipleOf: ${node.multipleOf}`);
    for (const [k, v] of Object.entries(node)) fractionalMultipleOf(v, `${path}/${k}`, out);
  }
  return out;
}

test('naive float multipleOf self-check: it really rejects valid scores', () => {
  assert.equal(naiveMultipleOf(8.1, 0.1), false);
  assert.equal(naiveMultipleOf(10, 0.1), true);
  assert.deepEqual(fractionalMultipleOf({ a: { multipleOf: 0.1 }, b: [{ multipleOf: 2 }] }), ['#/a/multipleOf: 0.1']);
});

test('the published record schema has no fractional multipleOf (off-the-shelf validators would reject real records)', () => {
  const schema = readJSON(join(ROOT, 'schema', 'cve.published.schema.json'));
  assert.deepEqual(fractionalMultipleOf(schema), []);
});
