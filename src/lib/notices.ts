/**
 * Facts about this installation that its user would otherwise not learn: a
 * newer opa-mcp, or one that fixes a security issue in this one; an opa with
 * published security advisories, or from before OPA 1.0; a missing Regal or
 * Conftest, or a conftest that carries an OPA from before 1.0; and file tools
 * that are off.
 *
 * A notice rides along with a tool result, under `notices`, at most once a
 * day (security and the opa in use) or once a week (the rest) for every copy
 * of the server that shares the home folder, and again whenever what it says
 * changes. mcp_server_info lists the current ones whenever it is called.
 * OPA_MCP_NO_NOTICES=1 turns them off.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

import type { Config } from '../config.js';
import { SERVER_VERSION } from '../constants.js';
import { opaAdvisoriesFor } from './opa-advisories.js';
import { bundledOpaPath, bundledOpaVersion } from './resolve-binary.js';
import { fileToolsOff, missingBinaryHint } from './tool-helpers.js';
import {
  installKind,
  knownBinaryVersions,
  opaSource,
  releaseNews,
  type ReleaseNews,
} from './usage-report.js';
import { packagedAs, utcDay } from './usage-stats.js';
import { compareVersions, isBefore } from './versions.js';

export interface Notice {
  id: string;
  /** Changes when what the notice says changes, which shows it again. */
  key: string;
  every: 'day' | 'week';
  text: string;
}

/** What the notices are worked out from. Anything not known yet is left out. */
export interface NoticeFacts {
  version: string;
  install: string;
  packaged?: 'docker' | 'mcpb' | 'plugin';
  release?: ReleaseNews;
  opa?: { version: string; source: string };
  bundled?: { path: string; version?: string };
  /** The Regal version, null when it was not found. */
  regal?: string | null;
  /** The conftest version and the OPA it carries; null when it was not found. */
  conftest?: { version: string; opa?: string } | null;
  filesOff?: { message: string; hint: string };
}

const REPO = 'https://github.com/OrygnsCode/opa-mcp-server';

function howToUpdate(install: string, target: string): string {
  switch (install) {
    case 'plugin':
      return 'To update, run `claude plugin update opa-mcp@orygn` and restart the client.';
    case 'docker':
      return `To update, pull the newer image (orygn/opa-mcp:${target}, or :latest) and restart the client.`;
    case 'mcpb':
      return `To update, install opa-mcp.mcpb from ${REPO}/releases/latest in Claude Desktop.`;
    case 'global':
      return `To update, run \`npm install -g @orygn/opa-mcp@${target}\`.`;
    case 'npx':
      // npm 10 and later look the newest release up at each start for a
      // package named without a version.
      return `To update, restart the client: npx fetches the newest release when the MCP configuration names \`@orygn/opa-mcp\` without a version; a configuration that names one needs \`@orygn/opa-mcp@${target}\` instead.`;
    case 'dlx':
      return `To update, name \`@orygn/opa-mcp@${target}\` (or \`@latest\`) in the client's MCP configuration and restart the client.`;
    case 'local':
      return `To update, install @orygn/opa-mcp@${target} where it is installed.`;
    default:
      return '';
  }
}

// Installs whose bundled opa keeps its path from one version to the next; an
// npx or plugin install runs from a cache folder named for the version.
const STABLE_PATH_INSTALLS = new Set(['global', 'local', 'source']);

/** The newest of some versions. */
function newest(versions: string[]): string {
  return [...versions].sort((a, b) => compareVersions(a, b) ?? 0)[versions.length - 1]!;
}

function joinList(items: string[]): string {
  return items.length <= 1
    ? (items[0] ?? '')
    : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]!}`;
}

function sentence(...parts: string[]): string {
  return parts.filter((p) => p !== '').join(' ');
}

const PRE_V1 =
  'a policy that uses `if` or `contains` without `import rego.v1` does not parse with it';

function opaNotice(facts: NoticeFacts): Notice | undefined {
  const opa = facts.opa;
  if (opa === undefined) return undefined;
  const preV1 = isBefore(opa.version, '1.0.0');
  const hits = opaAdvisoriesFor(opa.version);
  if (!preV1 && hits.length === 0) return undefined;

  const where =
    opa.source === 'path'
      ? 'found on PATH'
      : opa.source === 'custom'
        ? 'named by OPA_BINARY'
        : 'bundled with this opa-mcp';
  const problems: string[] = [];
  if (preV1) problems.push(`It predates OPA 1.0, so ${PRE_V1}.`);
  if (hits.length > 0) {
    const top = hits[0]!;
    const count =
      hits.length === 1
        ? 'It is affected by a published OPA security advisory'
        : `It is affected by ${hits.length} published OPA security advisories`;
    problems.push(
      `${count} fixed in later releases${hits.length === 1 ? ', ' : ', the most severe '}${top.id} (${top.severity}: ${top.summary}).`,
    );
  }

  // The release that fixes all of it: the newest fix among the advisories
  // (or 1.0).
  const target = newest([...hits.map((h) => h.fixed), ...(preV1 ? ['1.0.0'] : [])]);
  const bundled = facts.bundled;
  const bundledFixes =
    bundled?.version !== undefined && !isBefore(bundled.version, target) ? bundled : undefined;
  let fix: string;
  if (opa.source === 'bundled') {
    fix = 'A newer opa-mcp bundles a newer OPA.';
  } else if (opa.source === 'path' && bundledFixes !== undefined) {
    const pin = STABLE_PATH_INSTALLS.has(facts.install)
      ? ` or set OPA_BINARY to ${bundledFixes.path}`
      : '';
    fix = `opa-mcp bundles OPA ${bundledFixes.version!}, which it uses when no opa is on PATH: to use it, remove the old opa from PATH${pin}.`;
  } else if (opa.source === 'custom') {
    fix = `Point OPA_BINARY at OPA ${target} or later.`;
  } else {
    fix = `Install OPA ${target} or later (https://www.openpolicyagent.org/docs/latest/), or set OPA_BINARY to one.`;
  }
  return {
    id: 'opa-version',
    key: opa.version,
    every: 'day',
    text: sentence(`The opa in use is ${opa.version}, ${where}.`, ...problems, fix),
  };
}

/** The notices that hold for these facts, most pressing first. */
export function buildNotices(facts: NoticeFacts): Notice[] {
  const notices: Notice[] = [];
  const { release, version } = facts;

  if (release !== undefined) {
    const open = release.security.filter(
      (a) => isBefore(version, a.fixed) && (a.from === undefined || !isBefore(version, a.from)),
    );
    // What an update brings: the plugin moves to a release in a commit after
    // the release is published, so for it that is the version it pins.
    const target = facts.install === 'plugin' ? release.plugin : release.latest;
    if (open.length > 0) {
      const list = joinList(open.map((a) => `${a.id} (fixed in ${a.fixed})`));
      const fixedIn = newest(open.map((a) => a.fixed));
      const ready = target !== undefined && !isBefore(target, fixedIn);
      const how = ready
        ? howToUpdate(facts.install, target)
        : facts.install === 'plugin'
          ? `The plugin moves to ${fixedIn} or later shortly after its release; then \`claude plugin update opa-mcp@orygn\` updates it.`
          : `The fix is in ${fixedIn}, which is not out yet.`;
      notices.push({
        id: 'opa-mcp-security',
        // Shown again when an update that fixes it becomes available.
        key: `${open.map((a) => a.id).join(',')}@${ready ? target : 'pending'}`,
        every: 'day',
        text: sentence(
          `opa-mcp ${version} is affected by the security advisor${open.length === 1 ? 'y' : 'ies'} ${list}; the latest release is ${release.latest}.`,
          how,
          `Details: ${REPO}/security/advisories`,
        ),
      });
    } else if (target !== undefined && isBefore(version, target)) {
      notices.push({
        id: 'opa-mcp-update',
        key: target,
        every: 'week',
        text: sentence(
          `opa-mcp ${target} is out; this server is ${version}.`,
          howToUpdate(facts.install, target),
          `What changed: ${REPO}/blob/main/CHANGELOG.md`,
        ),
      });
    }
  }

  const opa = opaNotice(facts);
  if (opa !== undefined) notices.push(opa);

  if (facts.regal === null) {
    notices.push({
      id: 'regal-missing',
      key: 'missing',
      every: 'week',
      text: sentence(
        'Regal was not found, so rego_lint, rego_security_audit and rego_fix cannot run.',
        missingBinaryHint('regal', facts.packaged),
      ),
    });
  }

  if (facts.conftest === null) {
    notices.push({
      id: 'conftest-missing',
      key: 'missing',
      every: 'week',
      text: sentence(
        'Conftest was not found, so conftest_test, conftest_verify, conftest_pull and conftest_push cannot run.',
        missingBinaryHint('conftest', facts.packaged),
      ),
    });
  } else if (facts.conftest?.opa !== undefined && isBefore(facts.conftest.opa, '1.0.0')) {
    notices.push({
      id: 'conftest-opa',
      key: `${facts.conftest.version}/${facts.conftest.opa}`,
      every: 'week',
      text: `conftest ${facts.conftest.version} evaluates policies with the OPA it carries, ${facts.conftest.opa}, which predates OPA 1.0, so ${PRE_V1.replace('with it', 'in conftest_test or conftest_verify')}; a newer conftest carries OPA 1.x.`,
    });
  }

  if (facts.filesOff !== undefined) {
    notices.push({
      id: 'files-off',
      // The message can name a folder; the record keeps a fingerprint of it.
      key: createHash('sha256').update(facts.filesOff.message).digest('hex').slice(0, 16),
      every: 'week',
      text: sentence(facts.filesOff.message, facts.filesOff.hint),
    });
  }
  return notices;
}

let bundledFacts: { path: string; version?: string } | null | undefined;

/** The facts as this process knows them now. */
export function gatherFacts(config: Config, env: NodeJS.ProcessEnv = process.env): NoticeFacts {
  const facts: NoticeFacts = { version: SERVER_VERSION, install: installKind(env) };
  const packaged = packagedAs(env);
  if (packaged !== undefined) facts.packaged = packaged;
  const release = releaseNews();
  if (release !== undefined) facts.release = release;

  if (bundledFacts === undefined) {
    const path = bundledOpaPath();
    const version = bundledOpaVersion();
    bundledFacts =
      path === undefined ? null : { path, ...(version === undefined ? {} : { version }) };
  }
  if (bundledFacts !== null) facts.bundled = bundledFacts;

  const found = knownBinaryVersions();
  if (found !== undefined) {
    if (found.opa !== null) {
      facts.opa = { version: found.opa, source: opaSource(env, config.opaBinary, found.opa) };
    }
    facts.regal = found.regal;
    facts.conftest =
      found.conftest === null
        ? null
        : {
            version: found.conftest,
            ...(found.conftestOpa === undefined ? {} : { opa: found.conftestOpa }),
          };
  }
  // Not when OPA_MCP_NO_CLIENT_ROOTS turned them off on purpose.
  const off = config.ignoreClientRoots === true ? undefined : fileToolsOff(config);
  if (off !== undefined) facts.filesOff = off;
  return facts;
}

/** The notices that hold now, whether or not they were shown lately. */
export function currentNotices(config: Config): string[] {
  if (config.noNotices === true || !enabled) return [];
  try {
    return buildNotices(gatherFacts(config)).map((n) => n.text);
  } catch {
    return [];
  }
}

// --- when each was last shown ---

/**
 * The day each notice was last shown, under its name and what it said, so
 * copies of the server that see different facts (two opa versions) keep a
 * record each instead of taking turns.
 */
type Shown = Record<string, string>;

// A record older than the longest wait says nothing any more.
const KEEP_DAYS = 14;

let storeFile: string | undefined = join(homedir(), '.orygn', 'opa-mcp', 'notices.json');
let memory: Shown = {};
let enabled = true;

const recordOf = (notice: Notice): string => `${notice.id}|${notice.key}`;

function readShown(): Shown {
  if (storeFile === undefined) return { ...memory };
  try {
    const parsed = JSON.parse(readFileSync(storeFile, 'utf8')) as { shown?: unknown };
    const stored = (
      typeof parsed.shown === 'object' && parsed.shown !== null ? parsed.shown : {}
    ) as Record<string, unknown>;
    const shown: Shown = { ...memory };
    for (const [record, day] of Object.entries(stored)) {
      if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
      const mine = shown[record];
      if (mine === undefined || day > mine) shown[record] = day;
    }
    return shown;
  } catch {
    return { ...memory };
  }
}

function writeShown(shown: Shown, today: string): void {
  const kept: Shown = {};
  for (const [record, day] of Object.entries(shown)) {
    if (daysBetween(day, today) <= KEEP_DAYS) kept[record] = day;
  }
  memory = kept;
  if (storeFile === undefined) return;
  const temp = `${storeFile}.${process.pid}.tmp`;
  try {
    mkdirSync(dirname(storeFile), { recursive: true });
    writeFileSync(temp, JSON.stringify({ shown: kept }));
    renameSync(temp, storeFile);
  } catch {
    // A home folder the server cannot write to keeps the record in memory:
    // this copy of the server still shows each notice at most as often.
    try {
      rmSync(temp, { force: true });
    } catch {
      // Left for the next write to replace.
    }
  }
}

function daysBetween(from: string, to: string): number {
  return Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86_400_000);
}

export function isDue(notice: Notice, shown: Shown, today: string): boolean {
  const last = shown[recordOf(notice)];
  if (last === undefined) return true;
  return notice.every === 'day' ? last !== today : daysBetween(last, today) >= 7;
}

/**
 * The notices due to ride along with a result, marked as shown. `fits` says
 * whether the result still fits with them; when it does not, none are taken,
 * and they wait for a later result.
 */
export function takeNotices(
  config: Config,
  fits: (texts: string[]) => boolean,
  now: Date = new Date(),
): string[] {
  if (config.noNotices === true || !enabled) return [];
  try {
    const notices = buildNotices(gatherFacts(config));
    const today = utcDay(now);
    // The record in memory answers most calls without reading the file.
    if (!notices.some((n) => isDue(n, memory, today))) return [];
    const shown = readShown();
    const due = notices.filter((n) => isDue(n, shown, today));
    if (due.length === 0) {
      memory = shown;
      return [];
    }
    const texts = due.map((n) => n.text);
    if (!fits(texts)) return [];
    for (const n of due) shown[recordOf(n)] = today;
    writeShown(shown, today);
    return texts;
  } catch {
    return [];
  }
}

/**
 * For tests: where the record is kept (undefined: memory only), whether
 * notices are on at all, and a clean slate.
 */
export const __testing = {
  reset(file?: string, on = true): void {
    storeFile = file;
    memory = {};
    enabled = on;
    bundledFacts = undefined;
  },
};
