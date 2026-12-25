/**
 * A fake OPA server behind `fetch`, for the unit tests of the server tools.
 *
 * It answers by method and path, with bodies copied from OPA 1.23.3, and
 * refuses anything a test did not expect the way OPA's router does.
 */
import { afterEach, beforeEach } from 'vitest';

import type { Config } from '../../../src/config.js';
import { registerServerManagementTools } from '../../../src/tools/server-management/index.js';
import type { ToolEnvelope } from '../../../src/types.js';
import { baseConfig, callTool, makeServer } from './_helpers.js';

export interface Sent {
  call: string;
  query: string;
  body: unknown;
}

export const reply = (status: number, body: unknown, type = 'application/json'): Response =>
  new Response(body === null ? null : typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': type },
  });

/**
 * Put the fake in place for each test of a file. `routes` maps "GET /path" to
 * a body, a Response, an Error to fail with, or a function of the request;
 * "*" answers the rest. `sent` holds the requests in order.
 */
export function fakeOpa(): {
  routes: Record<string, unknown>;
  sent: Sent[];
  calls: () => string[];
} {
  const realFetch = globalThis.fetch;
  const fake = {
    routes: {} as Record<string, unknown>,
    sent: [] as Sent[],
    calls: () => fake.sent.map((s) => s.call),
  };
  beforeEach(() => {
    for (const key of Object.keys(fake.routes)) delete fake.routes[key];
    fake.sent.length = 0;
    globalThis.fetch = ((target: string | URL, init?: RequestInit) => {
      const url = new URL(String(target));
      const text = init?.body as string | undefined;
      let body: unknown = text;
      try {
        body = text === undefined ? undefined : (JSON.parse(text) as unknown);
      } catch {
        // Rego source.
      }
      const call = `${init?.method} ${decodeURIComponent(url.pathname)}`;
      const request: Sent = { call, query: url.search, body };
      fake.sent.push(request);
      const route = fake.routes[call] ?? fake.routes['*'];
      const answer: unknown =
        typeof route === 'function' ? (route as (s: Sent) => unknown)(request) : route;
      if (answer === undefined) {
        return Promise.resolve(reply(404, '404 page not found\n', 'text/plain'));
      }
      if (answer instanceof Error) return Promise.reject(answer);
      return Promise.resolve(answer instanceof Response ? answer.clone() : reply(200, answer));
    }) as typeof fetch;
  });
  afterEach(() => {
    globalThis.fetch = realFetch;
  });
  return fake;
}

/** Call a server tool against it. */
export function call<T = Record<string, unknown>>(
  tool: string,
  args: Record<string, unknown>,
  config: Partial<Config> = {},
): Promise<ToolEnvelope<T>> {
  const server = makeServer();
  registerServerManagementTools(server, { ...baseConfig, ...config });
  return callTool<T>(server, tool, args);
}

/** A policy as `GET /v1/policies` lists it. */
export const policy = (pkg: string[], rules: string[][], annotations?: unknown[]) => ({
  id: pkg.join('/'),
  raw: `package ${pkg.join('.')}`,
  ast: {
    package: {
      path: ['data', ...pkg].map((value, i) => ({ type: i === 0 ? 'var' : 'string', value })),
    },
    rules: rules.map((ref) => ({
      head: {
        name: ref[0],
        ref: ref.map((value, i) => ({
          type: i === 0 || value.startsWith('$') ? 'var' : 'string',
          value,
        })),
      },
    })),
    ...(annotations ? { annotations } : {}),
  },
});

export const POLICIES = {
  result: [
    policy(['rbac'], [['allow'], ['allow'], ['deny'], ['users', '$name', 'role'], ['test_allow']]),
    policy(['app', 'web'], [['ok']]),
  ],
};

export const CONFIG = { result: { default_authorization_decision: '/system/authz/allow' } };
