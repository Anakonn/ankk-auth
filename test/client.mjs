import { createAuthClient } from 'better-auth/client';
import { adminClient, organizationClient } from 'better-auth/client/plugins';
import { authBasePath } from '../src/paths.ts';

// Bind the official client to the test Worker and capture HTTP metadata for assertions.
export function fixtureClient({ baseURL, fetch }) {
  return async (operation, { request } = {}) => {
    let status;
    let setCookies = [];
    const client = createAuthClient({
      baseURL,
      basePath: authBasePath,
      plugins: [adminClient(), organizationClient()],
      fetchOptions: {
        headers: request?.headers,
        customFetchImpl: fetch,
        onResponse({ response }) {
          if (status !== undefined) throw new Error('Unexpected repeated authentication request');
          status = response.status;
          setCookies = response.headers.getSetCookie();
        }
      }
    });
    const result = await operation(client);
    return { ...result, status, setCookies };
  };
}
