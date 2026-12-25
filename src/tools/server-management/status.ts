/**
 * Server-status tools: opa_health, opa_status, opa_config.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { isRecord, OpaClient, OpaHttpError } from '../../lib/opa-client.js';
import { ok } from '../../lib/errors.js';
import type { Shrink } from '../../lib/output.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { mapOpaClientError, opaSays } from './_shared.js';

/** Stands in for a header value so the header is still visible as configured. */
const REDACTED = '<redacted by opa-mcp>';

/**
 * OPA answers an unhealthy check with `{"error": "..."}`; surface that text.
 * Anything that is not a JSON document comes from a proxy that did not reach
 * OPA, or from a server that is not OPA.
 */
function healthReason(e: OpaHttpError): string | undefined {
  if (isRecord(e.body)) {
    return typeof e.body['error'] === 'string' ? e.body['error'] : opaSays(e.body);
  }
  return `HTTP ${e.status} from something other than OPA`;
}

/**
 * Redact the values of `services.*.headers` in an OPA configuration document.
 *
 * OPA drops the `credentials` block from `GET /v1/config` but returns `headers`
 * verbatim, and a header is the ordinary way to put an API key or a bearer token
 * in an OPA config. Handing those to an agent, which is what these two tools do
 * with the document, puts a live credential into a transcript. The header names
 * survive, so the document still answers what the server is configured to send.
 *
 * The address of a bundle, a service or a log can be a pre-signed URL, whose
 * query is a credential.
 */
export function redactServiceHeaders(document: unknown): unknown {
  if (!isRecord(document)) return document;
  const doc = { ...document };
  if (isRecord(doc['bundles'])) doc['bundles'] = mapValues(doc['bundles'], withoutQuery);
  for (const name of ['bundle', 'discovery', 'decision_logs', 'status']) {
    if (name in doc) doc[name] = withoutQuery(doc[name]);
  }
  const services = doc['services'];
  // OPA takes `services` as a map of name to service or as a list of
  // services that carry their own `name`, and returns either as written.
  if (Array.isArray(services)) return { ...doc, services: services.map(redactService) };
  if (typeof services !== 'object' || services === null) return doc;
  return {
    ...doc,
    services: Object.fromEntries(
      Object.entries(services as Record<string, unknown>).map(([name, s]) => [
        name,
        redactService(s),
      ]),
    ),
  };
}

/** An entry with the query of its `resource` left out. */
function withoutQuery(entry: unknown): unknown {
  if (!isRecord(entry) || typeof entry['resource'] !== 'string') return entry;
  return { ...entry, resource: entry['resource'].replace(/\?[^]*$/, '?...') };
}

/** One service with its header values, and any password in its URL, replaced. */
function redactService(service: unknown): unknown {
  if (typeof service !== 'object' || service === null || Array.isArray(service)) return service;
  const entry = { ...(service as Record<string, unknown>) };
  const headers = entry['headers'];
  if (typeof headers === 'object' && headers !== null && !Array.isArray(headers)) {
    entry['headers'] = Object.fromEntries(Object.keys(headers).map((k) => [k, REDACTED]));
  }
  // A URL can carry a user name and password, which OPA returns as written.
  if (typeof entry['url'] === 'string') {
    try {
      const url = new URL(entry['url']);
      if (url.username || url.password) {
        // The marker would be percent-encoded here, so a plain word stands in.
        url.username = url.username ? 'redacted' : '';
        url.password = url.password ? 'redacted' : '';
        entry['url'] = url.toString();
      }
    } catch {
      // Not a URL OPA could use either; left as written.
    }
    entry['url'] = String(entry['url']).replace(/\?[^]*$/, '?...');
  }
  return entry;
}

interface BundleState {
  activeRevision?: string;
  /** When the bundle last became active, or "never". */
  lastActivation?: string;
  error?: string;
}

export interface StatusOutput {
  /** State of each plugin, such as `{ "bundle": "NOT_READY" }`. */
  plugins?: Record<string, string>;
  bundles?: Record<string, BundleState>;
  discovery?: BundleState;
  decisionLogs?: { error: string };
  /** The configuration, the same document opa_config returns. */
  status?: unknown;
}

/** A URL in an error text can carry a password, or a signature in its query. */
function withoutUrlSecrets(text: string): string {
  return text
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/?#"'@]*@/gi, '$1')
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/[^\s?"']*)\?[^\s"']*/gi, '$1?...');
}

/** What went wrong, from the fields OPA reports for a bundle, discovery or the decision logs. */
function stateError(state: Record<string, unknown>): string | undefined {
  const { code, http_code: http } = state;
  const said = opaSays(state);
  if (said === undefined && typeof code !== 'string') return undefined;
  const parts = [
    code,
    http && (typeof http === 'number' || typeof http === 'string') ? `HTTP ${http}` : undefined,
    said,
  ];
  return withoutUrlSecrets(parts.filter((x) => typeof x === 'string' && x !== '').join(': '));
}

/** Go's zero time, which OPA sends for something that has not happened. */
const NEVER = /^0001-01-01T/;

function bundleState(state: unknown): BundleState {
  if (!isRecord(state)) return {};
  const { active_revision: revision, last_successful_activation: activated } = state;
  const error = stateError(state);
  return {
    ...(typeof revision === 'string' && revision !== '' ? { activeRevision: revision } : {}),
    ...(typeof activated === 'string'
      ? { lastActivation: NEVER.test(activated) ? 'never' : activated }
      : {}),
    ...(error === undefined ? {} : { error }),
  };
}

const mapValues = <T, U>(record: Record<string, T>, to: (value: T) => U): Record<string, U> =>
  Object.fromEntries(Object.entries(record).map(([k, v]) => [k, to(v)]));

/** The parts of `GET /v1/status` an operator acts on; its metrics alone run to kilobytes. */
function compactStatus(status: Record<string, unknown>): StatusOutput {
  const { plugins, bundles, discovery, decision_logs: logs } = status;
  const logError = isRecord(logs) ? stateError(logs) : undefined;
  return {
    ...(isRecord(plugins)
      ? { plugins: mapValues(plugins, (p) => (isRecord(p) ? String(p['state']) : 'unknown')) }
      : {}),
    ...(isRecord(bundles) && Object.keys(bundles).length > 0
      ? { bundles: mapValues(bundles, bundleState) }
      : {}),
    ...(isRecord(discovery) ? { discovery: bundleState(discovery) } : {}),
    ...(logError === undefined ? {} : { decisionLogs: { error: logError } }),
  };
}

/** Whether the configuration names bundles, so that their state is missed when it cannot be read. */
const configuresBundles = (config: unknown): boolean =>
  isRecord(config) &&
  ['bundles', 'bundle', 'discovery'].some((k) => config[k] !== undefined && config[k] !== null);

/** Give up the configuration, which opa_config returns, before the state. */
const shrinkStatus: Shrink<StatusOutput> = ({ status: _config, ...state }, fits) =>
  Object.keys(state).length > 0 && fits(state) ? state : undefined;

export function registerStatusTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_health',
    {
      title: 'OPA health check',
      description:
        "Check that the running OPA server is up (`/health`). `healthy: false` comes with OPA's reason; OPA_UNREACHABLE means nothing answered, and OPA_URL_INVALID that what answered is not OPA.",
      inputSchema: z.strictObject({
        bundles: z.boolean().optional().describe('Require every bundle to be active as well.'),
        plugins: z.boolean().optional().describe('Require every plugin to be ready as well.'),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ bundles, plugins }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ healthy: boolean; reason?: string }>(config, async () => {
        try {
          const query: Record<string, boolean> = {};
          if (bundles) query['bundles'] = true;
          if (plugins) query['plugins'] = true;
          const answer = await opa.request<Record<string, unknown>>({
            method: 'GET',
            path: '/health',
            query,
            signal,
          });
          // OPA answers `{}`. A gateway or another service has its own page there.
          const fields = Object.keys(answer);
          return ok(
            { healthy: true },
            fields.length > 0
              ? [
                  `The answer has fields OPA does not send (${fields.slice(0, 5).join(', ')}): it may come from another server or a gateway. opa_list_policies shows whether OPA is there.`,
                ]
              : undefined,
          );
        } catch (e) {
          // A server that answered is reachable. Reporting an unactivated
          // bundle as OPA_UNREACHABLE told the caller to go start a server that
          // was already running, and buried OPA's own reason in a stringified
          // error. Authentication is its own failure, not a health result, and
          // so is a server that could not be reached or a cancelled request.
          // OPA never answers 400, 403 or 404 here.
          if (e instanceof OpaHttpError && e.status >= 500) {
            const reason = healthReason(e);
            return ok({ healthy: false, ...(reason !== undefined ? { reason } : {}) });
          }
          return mapOpaClientError(e);
        }
      });
    },
  );

  server.registerTool(
    'opa_status',
    {
      title: 'OPA status',
      description:
        "What the running OPA server is doing: the state of its plugins, and for each bundle the active revision, last activation and any error. That comes from OPA's Status API, which works when the status plugin is configured. `status` holds the configuration, as opa_config does.",
      inputSchema: z.strictObject({}),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (_input, { mcpReq: { signal } }) => {
      return withToolEnvelope<StatusOutput>(
        config,
        async () => {
          const [document, state] = await Promise.allSettled([
            readConfig(opa, signal),
            opa.request<{ result: Record<string, unknown> }>({
              method: 'GET',
              path: '/v1/status',
              signal,
              accepts: (body) => isRecord(body['result']),
            }),
          ]);
          const running = state.status === 'fulfilled' ? compactStatus(state.value.result) : {};
          if (document.status === 'rejected') {
            const failure = mapOpaClientError(document.reason);
            if (state.status === 'rejected') return failure;
            return ok(running, [`The configuration is missing: ${failure.error?.message}`]);
          }
          const missing =
            state.status === 'rejected' && configuresBundles(document.value)
              ? [bundleStateMissing(state.reason)]
              : undefined;
          return ok({ ...running, status: document.value }, missing);
        },
        { shrink: shrinkStatus },
      );
    },
  );

  server.registerTool(
    'opa_config',
    {
      title: 'OPA configuration',
      description:
        'The configuration of the running OPA server (`GET /v1/config`), with its version under `labels`. OPA leaves out credentials; the values of service headers are redacted here, since API keys are often put there.',
      inputSchema: z.strictObject({}),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (_input, { mcpReq: { signal } }) => {
      return withToolEnvelope<{ config: unknown }>(config, async () => {
        try {
          return ok({ config: await readConfig(opa, signal) });
        } catch (e) {
          return mapOpaClientError(e);
        }
      });
    },
  );
}

async function readConfig(opa: OpaClient, signal: AbortSignal | undefined): Promise<unknown> {
  const { result } = await opa.request<{ result: unknown }>({
    method: 'GET',
    path: '/v1/config',
    signal,
    accepts: (body) => isRecord(body['result']),
  });
  return redactServiceHeaders(result);
}

function bundleStateMissing(e: unknown): string {
  const off = e instanceof OpaHttpError && /status plugin not enabled/.test(opaSays(e.body) ?? '');
  const why = off
    ? 'the server runs without the status plugin (`status.console=true` or a `status.service` turns it on)'
    : mapOpaClientError(e).error?.message;
  return `Whether the bundles are active is not shown: ${why}. opa_health with \`bundles\` tells.`;
}
