/**
 * Data-document tools: opa_get_data, opa_put_data, opa_patch_data.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaClient } from '../../lib/opa-client.js';
import { err, ok } from '../../lib/errors.js';
import { coerceJsonArg } from '../../lib/json-coerce.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { protectedCheck, protectedRefusal, SYSTEM_ROOT, type ProtectedHit } from './_protected.js';
import { mapOpaClientError, OPA_DATA_ROOT, parseOpaDataPath } from './_shared.js';

export function registerDataTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_get_data',
    {
      title: 'Read data from OPA',
      description:
        "Read a path from OPA's data hierarchy. A `path` is read as dotted (`users.alice`) unless it contains a slash, in which case slash is the only separator (`users/alice`), so a key such as `example.com` is addressable as `hosts/example.com`. Pass `segments` instead when a key contains both.",
      inputSchema: z.strictObject({
        path: z
          .string()
          .min(1)
          .optional()
          .describe('Data path under `data.`, e.g. "users" or "users/alice".'),
        segments: z
          .array(z.string().min(1))
          .min(1)
          .optional()
          .describe(
            'Path as literal key segments, e.g. ["labels", "app.kubernetes.io/name"]. Use instead of `path` when a key contains a dot or a slash.',
          ),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ path, segments }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ result: unknown }>(config, async () => {
        const target = segments ?? path;
        if (target === undefined) {
          return err('INVALID_INPUT', 'Supply either `path` or `segments`.');
        }
        if (path !== undefined && segments !== undefined) {
          return err('INVALID_INPUT', 'Supply `path` or `segments`, not both.');
        }
        const parsed = parseOpaDataPath(target);
        if (!parsed.ok) return parsed.error;
        try {
          const data = await opa.request<{ result: unknown }>({
            method: 'GET',
            path: parsed.apiPath,
            signal,
          });
          return ok({ result: data.result });
        } catch (e) {
          return mapOpaClientError(e);
        }
      });
    },
  );

  server.registerTool(
    'opa_put_data',
    {
      title: 'Write data to OPA',
      description:
        'Write or replace a value at the given data path. Body is sent as JSON. A `path` is read as dotted (`users.alice`) unless it contains a slash, in which case slash is the only separator (`users/alice`), so a key such as `example.com` is addressable as `hosts/example.com`. Pass `segments` instead when a key contains both.',
      inputSchema: z.strictObject({
        path: z.string().min(1).optional().describe('Data path to write to.'),
        segments: z
          .array(z.string().min(1))
          .min(1)
          .optional()
          .describe(
            'Path as literal key segments, e.g. ["labels", "app.kubernetes.io/name"]. Use instead of `path` when a key contains a dot or a slash.',
          ),
        value: z.unknown().describe('JSON value to store at this path.'),
        allowSystemData: z
          .boolean()
          .optional()
          .describe(
            "Write under data that configures the server itself: `system` and below, or the first package of the server's configured authorization decision (read from the server's Config API; when that cannot be read, only `system` is protected). Off by default: an authorization policy that reads this data decides who may call the API.",
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ path, segments, value, allowSystemData }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ path: string; segments: string[]; written: boolean }>(
        config,
        async () => {
          const target = segments ?? path;
          if (target === undefined) {
            return err('INVALID_INPUT', 'Supply either `path` or `segments`.');
          }
          if (path !== undefined && segments !== undefined) {
            return err('INVALID_INPUT', 'Supply `path` or `segments`, not both.');
          }
          const parsed = parseOpaDataPath(target);
          if (!parsed.ok) return parsed.error;
          if (allowSystemData !== true) {
            const hit = await protectedCheck(opa)(parsed.segments[0]);
            if (hit) return protectedRefusal('The data path', hit, 'allowSystemData');
          }
          try {
            await opa.request({
              method: 'PUT',
              path: parsed.apiPath,
              body: coerceJsonArg(value),
              signal,
            });
            return ok({
              path: path ?? parsed.segments.join('/'),
              segments: parsed.segments,
              written: true,
            });
          } catch (e) {
            return mapOpaClientError(e);
          }
        },
      );
    },
  );

  server.registerTool(
    'opa_patch_data',
    {
      title: 'Patch data on OPA',
      description:
        'Apply a JSON Patch (RFC 6902) to the data document. Each operation is `{ op, path, value? }`. Omit both `path` and `segments` to patch the root of the data hierarchy, which is how a whole new top-level document is added.',
      inputSchema: z.strictObject({
        path: z.string().min(1).optional().describe('Data path the patch is applied to.'),
        segments: z
          .array(z.string().min(1))
          .min(1)
          .optional()
          .describe(
            'Path as literal key segments, e.g. ["labels", "app.kubernetes.io/name"]. Use instead of `path` when a key contains a dot or a slash.',
          ),
        operations: z
          .array(
            z.strictObject({
              op: z.enum(['add', 'remove', 'replace']),
              path: z.string(),
              value: z.unknown().optional(),
            }),
          )
          .min(1)
          .describe('Array of JSON Patch operations.'),
        allowSystemData: z
          .boolean()
          .optional()
          .describe(
            "Write under data that configures the server itself: `system` and below, or the first package of the server's configured authorization decision (read from the server's Config API; when that cannot be read, only `system` is protected). Off by default: an authorization policy that reads this data decides who may call the API.",
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ path, segments, operations, allowSystemData }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ path: string; segments: string[]; patched: boolean }>(
        config,
        async () => {
          const target = segments ?? path;
          if (path !== undefined && segments !== undefined) {
            return err('INVALID_INPUT', 'Supply `path` or `segments`, not both.');
          }
          // Neither given addresses the root, which OPA accepts for PATCH alone.
          let apiPath = OPA_DATA_ROOT;
          let addressed: string[] = [];
          if (target !== undefined) {
            const parsed = parseOpaDataPath(target);
            if (!parsed.ok) return parsed.error;
            apiPath = parsed.apiPath;
            addressed = parsed.segments;
          }
          if (allowSystemData !== true) {
            const hit = await patchTouchesProtected(
              addressed,
              operations.map((op) => op.path),
              protectedCheck(opa),
            );
            if (hit) return protectedRefusal('The patch', hit, 'allowSystemData');
          }
          try {
            await opa.request({
              method: 'PATCH',
              path: apiPath,
              body: operations.map((op) =>
                op.value !== undefined ? { ...op, value: coerceJsonArg(op.value) } : op,
              ),
              headers: { 'Content-Type': 'application/json-patch+json' },
              signal,
            });
            return ok({ path: path ?? addressed.join('/'), segments: addressed, patched: true });
          } catch (e) {
            return mapOpaClientError(e, 'DATA_NOT_FOUND');
          }
        },
      );
    },
  );

  server.registerTool(
    'opa_delete_data',
    {
      title: 'Delete a data document from OPA',
      description:
        "Remove a document from OPA's data store at the given path. A `path` is read as dotted (`users.alice`) unless it contains a slash, in which case slash is the only separator (`users/alice`), so a key such as `example.com` is addressable as `hosts/example.com`. Pass `segments` instead when a key contains both. OPA responds with 204 No Content on success; if no document exists at the path, OPA returns 404 which is mapped to `DATA_NOT_FOUND`. Root-path deletion (`/v1/data/` itself) is intentionally excluded -- supply at least one path segment.",
      inputSchema: z.strictObject({
        path: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Data path to delete, e.g. "users.alice" or "users/alice". Must be at least one segment deep.',
          ),
        segments: z
          .array(z.string().min(1))
          .min(1)
          .optional()
          .describe(
            'Path as literal key segments, e.g. ["labels", "app.kubernetes.io/name"]. Use instead of `path` when a key contains a dot or a slash.',
          ),
        allowSystemData: z
          .boolean()
          .optional()
          .describe(
            "Write under data that configures the server itself: `system` and below, or the first package of the server's configured authorization decision (read from the server's Config API; when that cannot be read, only `system` is protected). Off by default: an authorization policy that reads this data decides who may call the API.",
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ path, segments, allowSystemData }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ path: string; segments: string[]; deleted: boolean }>(
        config,
        async () => {
          const target = segments ?? path;
          if (target === undefined) {
            return err('INVALID_INPUT', 'Supply either `path` or `segments`.');
          }
          if (path !== undefined && segments !== undefined) {
            return err('INVALID_INPUT', 'Supply `path` or `segments`, not both.');
          }
          const parsed = parseOpaDataPath(target);
          if (!parsed.ok) return parsed.error;
          if (allowSystemData !== true) {
            const hit = await protectedCheck(opa)(parsed.segments[0]);
            if (hit) return protectedRefusal('The data path', hit, 'allowSystemData');
          }
          try {
            await opa.request({
              method: 'DELETE',
              path: parsed.apiPath,
              signal,
            });
            return ok({
              path: path ?? parsed.segments.join('/'),
              segments: parsed.segments,
              deleted: true,
            });
          } catch (e) {
            return mapOpaClientError(e, 'DATA_NOT_FOUND');
          }
        },
      );
    },
  );
}

/**
 * The first key a root-level JSON Patch operation reaches, read the way OPA
 * reads the pointer (v1/server: the path trimmed of `/` at both ends, each
 * segment percent-decoded, then `~1` and `~0` replaced), not as RFC 6901
 * would: `system`, `//system` and `/%73ystem` all name data.system there.
 * Undefined for the whole document.
 */
export function patchRootKey(pointer: string): string | undefined {
  const trimmed = pointer.replace(/^\/+|\/+$/g, '');
  if (trimmed === '') return undefined;
  let first = trimmed.split('/')[0]!;
  try {
    first = decodeURIComponent(first);
  } catch {
    // Go keeps a segment it cannot unescape as it is.
  }
  return first.replace(/~1/g, '/').replace(/~0/g, '~');
}

/**
 * Does a JSON Patch reach a protected namespace? Addressed at a path, by that
 * path's first key; at the root, by the first key of each operation, and an
 * operation on the whole document reaches every namespace.
 */
async function patchTouchesProtected(
  addressed: readonly string[],
  pointers: readonly string[],
  isProtected: (root: string | undefined) => Promise<ProtectedHit | undefined>,
): Promise<ProtectedHit | undefined> {
  if (addressed.length > 0) return isProtected(addressed[0]);
  for (const pointer of pointers) {
    const key = patchRootKey(pointer);
    if (key === undefined) return { root: SYSTEM_ROOT };
    const hit = await isProtected(key);
    if (hit) return hit;
  }
  return undefined;
}
