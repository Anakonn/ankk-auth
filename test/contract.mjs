import assert from 'node:assert/strict';
import Ajv from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

// Validate the unmodified HTTP payload. Never log fixtures.
export function contractFetch(worker, origin) {
  let contract;
  async function load() {
    const response = await worker.dispatchFetch(origin + '/openapi/json');
    assert.equal(response.status, 200);
    const spec = await response.json();
    const validator = addFormats(new Ajv({ strict: false }));
    validator.addSchema(spec, 'urn:ankk:auth');
    return { spec, validator };
  }
  return async (input, init = {}) => {
    const { spec, validator } = await (contract ??= load());
    const path = new URL(input).pathname;
    const method = (init.method ?? 'GET').toLowerCase();
    const operation = spec.paths[path]?.[method];
    assert.ok(operation, 'Undocumented operation');
    const ref = 'urn:ankk:auth#/paths/' + path.replaceAll('/', '~1') + '/' + method;
    function check(key, value, mediaType = 'application/json') {
      const valid = validator.validate(ref + '/' + key + '/content/' + mediaType.replace('/', '~1') + '/schema', value);
      const problems = validator.errors?.map((e) => e.instancePath + ' ' + e.keyword).join(', ');
      assert.ok(valid, operation.operationId + ' ' + key + ' ' + problems);
    }
    if (operation.requestBody?.required) assert.ok(init.body, operation.operationId + ' missing body');
    if (init.body) check('requestBody', JSON.parse(init.body));
    const response = await worker.dispatchFetch(input, init);
    const declared = operation.responses[response.status];
    assert.ok(declared, operation.operationId + ' undocumented HTTP ' + response.status);
    for (const [name, header] of Object.entries(declared.headers ?? {}))
      if (header.required) assert.ok(response.headers.has(name), operation.operationId + ' missing ' + name);
    if (declared.content) {
      const mediaType = response.headers.get('content-type')?.split(';')[0];
      assert.ok(declared.content[mediaType], operation.operationId + ' undocumented response type');
      check('responses/' + response.status, await response.clone().json(), mediaType);
    }
    return response;
  };
}
