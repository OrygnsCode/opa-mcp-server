/**
 * Data-document tools: opa_get_data, opa_put_data, opa_patch_data,
 * opa_delete_data.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { isRecord, OpaAuthError, OpaClient, OpaHttpError } from '../../lib/opa-client.js';
import { err, ok } from '../../lib/errors.js';
import { brokenJson, coerceJsonArg } from '../../lib/json-coerce.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { isDataAnswer, topLevelNames, whyMissing } from './_lookup.js';
import { oneTarget, OPA_DATA_ROOT, parseOpaDataPath, segmentsField } from './_paths.js';
import { protectedCheck, protectedRefusal, SYSTEM_ROOT, type ProtectedHit } from './_protected.js';
import { mapOpaClientError } from './_shared.js';

const pathField = z
  .string()
  .min(1)
  .optional()
  .describe(
    'e.g. "users.alice", "users/alice" or hosts["example.com"]. Once it holds a slash, only slashes separate keys.',
  );

const allowSystemDataField = z
  .boolean()
  .optional()
  .describe(
    "Allow a write under `system` or the package of the server's authorization policy, which decides who may call the API. Off by default.",
  );

export interface GetDataOutput {
  defined: boolean;
  result?: unknown;
  /** For the root, or for an object too large to return: its keys alone. */
  keys?: string[];
  /** Why there is no result, or not all of it. */
  reason?: string;
}

/** An object over the response cap, as its keys: what to ask for next. */
const shrinkToKeys: Shrink<GetDataOutput> = (data, fits) => {
  if (data.keys === undefined && !isRecord(data.result)) return undefined;
  const keys = data.keys ?? Object.keys(data.result as Record<string, unknown>);
  return fitPrefix(
    keys,
    (shown) => ({
      defined: true,
      keys: shown,
      reason:
        (data.keys === undefined ? 'Too large to return whole; these are its keys' : 'The names') +
        (shown.length < keys.length ? `, the first ${shown.length} of ${keys.length}.` : '.'),
    }),
    fits,
  );
};

/** A string is a value like any other, but one that begins as JSON was seldom meant to be one. */
function storedAsText(value: unknown, what: string): string[] {
  const why = brokenJson(value);
  return why === undefined
    ? []
    : [`${what} begins as JSON and is not (${why}), so it was stored as a string.`];
}

export function registerDataTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_get_data',
    {
      title: 'Read data from OPA',
      description:
        'Read a document from the running OPA server\'s `data`: stored JSON, or what the rules there give without an input (with one: opa_query_decision). `defined: false` means nothing is there, and `reason` says how far the path goes. The path "data" lists the top-level names.',
      inputSchema: z.strictObject({ path: pathField, segments: segmentsField }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ path, segments }, { mcpReq: { signal } }) => {
      return withToolEnvelope<GetDataOutput>(
        config,
        async () => {
          const given = oneTarget(path, segments);
          if ('error' in given) return given.error;
          const parsed = parseOpaDataPath(given.target, { root: true });
          if (!parsed.ok) return parsed.error;
          try {
            if (parsed.segments.length === 0) {
              return ok({ defined: true, keys: await topLevelNames(opa, signal) });
            }
            const { result } = await opa.request<{ result?: unknown }>({
              method: 'GET',
              path: parsed.apiPath,
              signal,
              accepts: isDataAnswer,
            });
            if (result !== undefined) return ok({ defined: true, result });
            const reason = await whyMissing(opa, parsed.segments, signal);
            return ok({ defined: false, ...(reason === undefined ? {} : { reason }) });
          } catch (e) {
            return mapOpaClientError(e);
          }
        },
        { shrink: shrinkToKeys },
      );
    },
  );

  server.registerTool(
    'opa_put_data',
    {
      title: 'Write data to OPA',
      description:
        'Write or replace the value at a data path on the running OPA server, creating missing parents. At an index of an array it replaces that element; to append or insert, use opa_patch_data.',
      inputSchema: z.strictObject({
        path: pathField,
        segments: segmentsField,
        value: z.unknown().describe('JSON value to store at this path.'),
        allowSystemData: allowSystemDataField,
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
          const given = oneTarget(path, segments);
          if ('error' in given) return given.error;
          const parsed = parseOpaDataPath(given.target);
          if (!parsed.ok) return parsed.error;
          const document = coerceJsonArg(value);
          try {
            if (allowSystemData !== true) {
              const hit = await protectedCheck(opa)(parsed.segments[0]);
              if (hit) return protectedRefusal('The data path', hit, 'allowSystemData');
            }
            const replaced = await replaceAtIndex(opa, parsed.segments, document, signal);
            if (!replaced) {
              await opa.request({
                method: 'PUT',
                path: parsed.apiPath,
                body: document,
                signal,
                emptyOk: true,
                accepts: isDataAnswer,
              });
            }
            return ok(
              {
                path: path ?? parsed.segments.join('/'),
                segments: parsed.segments,
                written: true,
              },
              storedAsText(value, '`value`'),
            );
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
        'Apply JSON Patch operations (RFC 6902) to a document on the running OPA server, all or none. Each operation path starts below `path`; with neither `path` nor `segments` it starts at the root, which is how several top-level documents change at once. `add` at an array index inserts, and "/-" appends.',
      inputSchema: z.strictObject({
        path: pathField,
        segments: segmentsField,
        operations: z
          .array(
            z.strictObject({
              op: z.enum(['add', 'remove', 'replace']),
              path: z.string(),
              value: z.unknown().optional(),
            }),
          )
          .min(1)
          .describe('e.g. [{"op": "add", "path": "/roles/-", "value": "admin"}].'),
        allowSystemData: allowSystemDataField,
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
          // Neither given addresses the root, which OPA accepts for PATCH alone.
          let apiPath = OPA_DATA_ROOT;
          let addressed: string[] = [];
          if (path !== undefined || segments !== undefined) {
            const given = oneTarget(path, segments);
            if ('error' in given) return given.error;
            const parsed = parseOpaDataPath(given.target, { root: true });
            if (!parsed.ok) return parsed.error;
            apiPath = parsed.apiPath;
            addressed = parsed.segments;
          }
          // OPA stores null for an operation that carries no value.
          const bare = operations.find((op) => op.op !== 'remove' && op.value === undefined);
          if (bare) {
            return err('INVALID_INPUT', `The ${bare.op} operation at "${bare.path}" has no value.`);
          }
          try {
            if (allowSystemData !== true) {
              const hit = await patchTouchesProtected(
                addressed,
                operations.map((op) => op.path),
                protectedCheck(opa),
              );
              if (hit) return protectedRefusal('The patch', hit, 'allowSystemData');
            }
            await patchData(
              opa,
              apiPath,
              operations.map((op) =>
                op.value !== undefined ? { ...op, value: coerceJsonArg(op.value) } : op,
              ),
              signal,
            );
            return ok(
              { path: path ?? addressed.join('/'), segments: addressed, patched: true },
              operations.flatMap((op) => storedAsText(op.value, `The value at "${op.path}"`)),
            );
          } catch (e) {
            const failure = mapOpaClientError(e, 'DATA_NOT_FOUND');
            if (failure.error?.code === 'DATA_NOT_FOUND') {
              failure.error.hint =
                'Nothing was changed. `replace` and `remove` need the value to be there, and `add` its parent; opa_put_data creates missing parents.';
            }
            return failure;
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
        'Remove the document at a data path from the running OPA server. DATA_NOT_FOUND when there is none. The root cannot be deleted.',
      inputSchema: z.strictObject({
        path: pathField,
        segments: segmentsField,
        allowSystemData: allowSystemDataField,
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
          const given = oneTarget(path, segments);
          if ('error' in given) return given.error;
          const parsed = parseOpaDataPath(given.target);
          if (!parsed.ok) return parsed.error;
          try {
            if (allowSystemData !== true) {
              const hit = await protectedCheck(opa)(parsed.segments[0]);
              if (hit) return protectedRefusal('The data path', hit, 'allowSystemData');
            }
            await opa.request({
              method: 'DELETE',
              path: parsed.apiPath,
              signal,
              emptyOk: true,
              accepts: isDataAnswer,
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

async function patchData(
  opa: OpaClient,
  apiPath: string,
  operations: unknown[],
  signal: AbortSignal | undefined,
): Promise<void> {
  await opa.request({
    method: 'PATCH',
    path: apiPath,
    body: operations,
    headers: { 'Content-Type': 'application/json-patch+json' },
    signal,
    emptyOk: true,
    accepts: isDataAnswer,
  });
}

/**
 * Replace the value at a key that could be an array index, and say whether
 * there was one. OPA inserts what a PUT sends to an array index, so writing
 * the same element twice would leave two of them. A patch replaces it in one
 * step whether the parent is an array or an object with numeric keys, and
 * finds nothing when the key is new, which leaves the PUT to do.
 */
async function replaceAtIndex(
  opa: OpaClient,
  segments: string[],
  value: unknown,
  signal: AbortSignal | undefined,
): Promise<boolean> {
  const key = segments.at(-1)!;
  // OPA reads `+1` and `007` as numbers here as well.
  if (!/^[+-]?\d+$/.test(key)) return false;
  const above = segments.slice(0, -1);
  const parent = [OPA_DATA_ROOT, ...above.map(encodeURIComponent)].join('/');
  try {
    await patchData(opa, parent, [{ op: 'replace', path: `/${key}`, value }], signal);
    return true;
  } catch (e) {
    if (e instanceof OpaHttpError && e.status === 404 && isRecord(e.body)) return false;
    // A token may be allowed to PUT and not to PATCH, and a proxy may block
    // PATCH. An object takes the PUT as meant; only an array would grow.
    const refused =
      e instanceof OpaAuthError || (e instanceof OpaHttpError && [403, 405].includes(e.status));
    if (!refused || above.length === 0) throw e;
    const holder = await opa
      .request<{ result?: unknown }>({ method: 'GET', path: parent, signal, accepts: isDataAnswer })
      .catch(() => {
        throw e;
      });
    if (Array.isArray(holder.result)) throw e;
    return false;
  }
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
