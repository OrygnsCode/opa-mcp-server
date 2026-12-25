/**
 * Policy-management tools that talk to a running OPA via REST:
 * opa_list_policies, opa_get_policy, opa_put_policy, opa_delete_policy.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { isRecord, OpaClient, OpaHttpError } from '../../lib/opa-client.js';
import { err, ok } from '../../lib/errors.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { packageHead } from '../../lib/rego-names.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { isDataAnswer } from './_lookup.js';
import { protectedCheck, protectedRefusal, storedPackageHead, SYSTEM_ROOT } from './_protected.js';
import { compileFailure, mapOpaClientError, protectedPackageFailure } from './_shared.js';

interface OpaPolicyRecord {
  id: string;
  raw?: string;
  ast?: unknown;
}

/**
 * Drop the parts of a policy record the caller did not ask for.
 *
 * OPA answers the policy endpoints with the parsed AST alongside the source,
 * and the AST is far larger than the text it came from: a 477-byte policy comes
 * back as a 19 KB response once the envelope is indented. Returning it by
 * default pushed a list of any real size past the response cap, and the cap's
 * advice to narrow the scope was unfollowable because the list tool takes no
 * arguments.
 */
function trimPolicy(
  record: OpaPolicyRecord,
  opts: { source: boolean; ast: boolean },
): OpaPolicyRecord {
  const trimmed: OpaPolicyRecord = { id: record.id };
  if (opts.source && record.raw !== undefined) trimmed.raw = record.raw;
  if (opts.ast && record.ast !== undefined) trimmed.ast = record.ast;
  return trimmed;
}

/**
 * A policy id that is a path step and nothing else, which URL parsing removes,
 * so the request would reach another resource (`.` the policy list) than the
 * one named. Inside a longer id the steps are ordinary text, since its slashes
 * are encoded: `opa run -s ../policies` gives ids such as `../policies/a.rego`.
 */
function badPolicyId(id: string): ToolEnvelope<never> | undefined {
  if (id !== '.' && id !== '..') return undefined;
  return err('INVALID_INPUT', `"${id}" cannot be a policy id.`, {
    hint: 'opa_list_policies gives the ids on the server.',
  });
}

const isPolicyAnswer = (body: Record<string, unknown>): boolean =>
  isRecord(body['result']) && typeof body['result']['id'] === 'string';

interface ListOutput {
  policies: OpaPolicyRecord[];
  count: number;
  /** Policies whose source and AST did not fit in the response. */
  bodiesOmitted?: number;
}

/** Keep every id, and as many sources and ASTs as fit. */
const shrinkList: Shrink<ListOutput> = (data, fits) => {
  const bodies = data.policies.filter((p) => p.raw !== undefined || p.ast !== undefined).length;
  if (bodies === 0) return undefined;
  return fitPrefix(
    data.policies,
    (whole) => ({
      policies: data.policies.map((p, i) => (i < whole.length ? p : { id: p.id })),
      count: data.count,
      bodiesOmitted: data.policies
        .slice(whole.length)
        .filter((p) => p.raw !== undefined || p.ast !== undefined).length,
    }),
    fits,
  );
};

export interface GetPolicyOutput {
  policy: OpaPolicyRecord;
  /** Which lines `raw` holds, when it is not the whole policy. */
  lines?: { from: number; to: number; total: number };
  astOmitted?: true;
}

/** The lines of a text, where a final line break ends the last one instead of starting another. */
function linesOf(text: string): string[] {
  const lines = text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return lines;
}

/** Drop the AST first, then lines from the end of the source. */
const shrinkPolicy: Shrink<GetPolicyOutput> = (data, fits) => {
  const { ast, ...source } = data.policy;
  const rest: GetPolicyOutput =
    ast === undefined ? data : { ...data, policy: source, astOmitted: true };
  if (fits(rest)) return rest;
  const lines = linesOf(source.raw ?? '');
  const from = data.lines?.from ?? 1;
  const total = data.lines?.total ?? lines.length;
  const cut = fitPrefix(
    lines,
    (kept) => ({
      ...rest,
      policy: { ...source, raw: kept.join('\n') },
      lines: { from, to: from + kept.length - 1, total },
    }),
    fits,
  );
  return cut?.policy.raw === '' ? undefined : cut;
};

export function registerPolicyTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_list_policies',
    {
      title: 'List OPA policies',
      description:
        'List the ids of the policies on the running OPA server. OPA 1.23.3 and later leave out those in protected packages (`system` and below by default).',
      inputSchema: z.strictObject({
        includeSource: z
          .boolean()
          .optional()
          .describe('Add the source of each. For one policy, use opa_get_policy.'),
        includeAst: z
          .boolean()
          .optional()
          .describe('Add the parsed AST of each, about forty times the size of its source.'),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ includeSource, includeAst }, { mcpReq: { signal } }) => {
      return withToolEnvelope<ListOutput>(
        config,
        async () => {
          try {
            const { result: records } = await opa.request<{ result: OpaPolicyRecord[] }>({
              method: 'GET',
              path: '/v1/policies',
              signal,
              accepts: (body) => Array.isArray(body['result']),
            });
            return ok({
              policies: records.map((r) =>
                trimPolicy(r, { source: includeSource === true, ast: includeAst === true }),
              ),
              count: records.length,
            });
          } catch (e) {
            return mapOpaClientError(e);
          }
        },
        { shrink: shrinkList },
      );
    },
  );

  server.registerTool(
    'opa_get_policy',
    {
      title: 'Get OPA policy by ID',
      description:
        'Get the Rego source of one policy on the running OPA server. A policy too large to return whole is cut at the end, and `lines` says which lines came and how many there are.',
      inputSchema: z.strictObject({
        id: z.string().min(1).describe('Policy id, as opa_list_policies gives it.'),
        includeAst: z
          .boolean()
          .optional()
          .describe('Add the parsed AST, about forty times the size of the source.'),
        startLine: z.number().int().min(1).optional().describe('First line to return.'),
        endLine: z.number().int().min(1).optional().describe('Last line to return.'),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ id, includeAst, startLine, endLine }, { mcpReq: { signal } }) => {
      return withToolEnvelope<GetPolicyOutput>(
        config,
        async () => {
          const badId = badPolicyId(id);
          if (badId) return badId;
          if (startLine !== undefined && endLine !== undefined && endLine < startLine) {
            return err('INVALID_INPUT', '`endLine` is before `startLine`.');
          }
          try {
            const { result } = await opa.request<{ result: OpaPolicyRecord }>({
              method: 'GET',
              path: `/v1/policies/${encodeURIComponent(id)}`,
              signal,
              accepts: isPolicyAnswer,
            });
            const policy = trimPolicy(result, { source: true, ast: includeAst === true });
            if (startLine === undefined && endLine === undefined) return ok({ policy });
            const lines = linesOf(policy.raw ?? '');
            const from = startLine ?? 1;
            if (from > lines.length) {
              return err('INVALID_INPUT', `The policy has ${lines.length} lines.`);
            }
            const to = Math.min(endLine ?? lines.length, lines.length);
            return ok({
              policy: { ...policy, raw: lines.slice(from - 1, to).join('\n') },
              lines: { from, to, total: lines.length },
            });
          } catch (e) {
            return protectedPackageFailure(e, 'stored') ?? mapOpaClientError(e, 'POLICY_NOT_FOUND');
          }
        },
        { shrink: shrinkPolicy },
      );
    },
  );

  server.registerTool(
    'opa_put_policy',
    {
      title: 'Upload or replace OPA policy',
      description:
        "Upload a Rego policy to the running OPA server under an id; `replaced` says whether one was there. One that does not compile is INVALID_REGO with OPA's errors, and nothing is stored. Policies that configure the server itself (package `system`, or that of its authorization decision) need `allowSystemPackage`; OPA 1.23.3 and later refuse them through the API by default.",
      inputSchema: z.strictObject({
        id: z.string().min(1).describe('Policy id to create or replace, e.g. "rbac".'),
        source: z.string().min(1).describe('Rego source, not a file path.'),
        allowSystemPackage: z
          .boolean()
          .optional()
          .describe(
            'Upload or replace a policy that decides who may call the API, such as system.authz. Changing it can lock every client out or let every request through.',
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope(config, () =>
        putPolicy(opa, args, signal).catch((e: unknown) => mapOpaClientError(e)),
      );
    },
  );

  server.registerTool(
    'opa_delete_policy',
    {
      title: 'Delete OPA policy',
      description:
        'Delete a policy from the running OPA server by id. One that configures the server itself (package `system`, or that of its authorization decision) needs `allowSystemPackage`: without its authorization policy, a server started with --authorization refuses every request.',
      inputSchema: z.strictObject({
        id: z.string().min(1).describe('Policy id to delete.'),
        allowSystemPackage: z
          .boolean()
          .optional()
          .describe('Delete a policy that decides who may call the API, such as system.authz.'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope(config, () =>
        deletePolicy(opa, args, signal).catch((e: unknown) => mapOpaClientError(e)),
      );
    },
  );
}

async function putPolicy(
  opa: OpaClient,
  {
    id,
    source,
    allowSystemPackage,
  }: { id: string; source: string; allowSystemPackage?: boolean | undefined },
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<{ id: string; replaced: boolean }>> {
  const badId = badPolicyId(id);
  if (badId) return badId;
  // OPA before 1.23.3 lets the caller replace the policy that decides who
  // may call it, by uploading one in its package or by uploading anything
  // over it under its id (GHSA-vr2q-gvqr-8546).
  const isProtected = protectedCheck(opa);
  if (allowSystemPackage !== true) {
    const hit = await isProtected(packageHead(source));
    if (hit) return protectedRefusal('The policy', hit, 'allowSystemPackage');
  }
  const path = `/v1/policies/${encodeURIComponent(id)}`;
  // OPA answers a create and a replace alike, so look first. Undefined when
  // nothing is stored under the id.
  let existing: OpaPolicyRecord | undefined;
  try {
    existing = (
      await opa.request<{ result: OpaPolicyRecord }>({
        method: 'GET',
        path,
        signal,
        accepts: isPolicyAnswer,
      })
    ).result;
  } catch (e) {
    if (!(e instanceof OpaHttpError && e.status === 404)) {
      return protectedPackageFailure(e, 'stored-put') ?? mapOpaClientError(e);
    }
  }
  if (existing !== undefined && allowSystemPackage !== true) {
    const head = storedPackageHead(existing, packageHead);
    const hit = head === null ? { root: SYSTEM_ROOT } : await isProtected(head);
    if (hit) {
      return protectedRefusal(`The policy stored under id \`${id}\``, hit, 'allowSystemPackage');
    }
  }
  try {
    await opa.request({
      method: 'PUT',
      path,
      rawBody: source,
      rawContentType: 'text/plain',
      signal,
      accepts: isDataAnswer,
    });
    return ok({ id, replaced: existing !== undefined });
  } catch (e) {
    return compileFailure(e) ?? protectedPackageFailure(e, 'upload') ?? mapOpaClientError(e);
  }
}

async function deletePolicy(
  opa: OpaClient,
  { id, allowSystemPackage }: { id: string; allowSystemPackage?: boolean | undefined },
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<{ id: string; deleted: boolean }>> {
  const badId = badPolicyId(id);
  if (badId) return badId;
  const path = `/v1/policies/${encodeURIComponent(id)}`;
  if (allowSystemPackage !== true) {
    // Read it first: OPA before 1.23.3 deletes a system policy on request.
    let stored: OpaPolicyRecord;
    try {
      stored = (
        await opa.request<{ result: OpaPolicyRecord }>({
          method: 'GET',
          path,
          signal,
          accepts: isPolicyAnswer,
        })
      ).result;
    } catch (e) {
      return protectedPackageFailure(e, 'stored') ?? mapOpaClientError(e, 'POLICY_NOT_FOUND');
    }
    const head = storedPackageHead(stored, packageHead);
    const hit = head === null ? { root: SYSTEM_ROOT } : await protectedCheck(opa)(head);
    if (hit) {
      return protectedRefusal(`The policy stored under id \`${id}\``, hit, 'allowSystemPackage');
    }
  }
  try {
    await opa.request({ method: 'DELETE', path, signal, accepts: isDataAnswer });
    return ok({ id, deleted: true });
  } catch (e) {
    return protectedPackageFailure(e, 'stored') ?? mapOpaClientError(e, 'POLICY_NOT_FOUND');
  }
}
