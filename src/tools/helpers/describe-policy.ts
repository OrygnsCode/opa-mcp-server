/**
 * `rego_describe_policy` -- parse a policy and return a structured
 * summary an agent can read without re-implementing AST traversal: what each
 * rule is, where it is defined, what it reads and which rules it relies on.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { ok } from '../../lib/errors.js';
import {
  isTestRule,
  pathKey,
  policyShape,
  renderDocPath,
  type DocPath,
  type RuleKind,
  type RuleShape,
} from '../../lib/input-shape.js';
import { dataRef } from '../../lib/loaded-rules.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import {
  packagePath,
  type AstAnnotations,
  type AstModule,
  type PolicyModule,
} from '../../lib/policy-modules.js';
import { groundLiteral } from '../../lib/rego-names.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';
import { loadPolicyInput, policyPathsField, policySourceField } from './_policy-input.js';

const RegoDescribePolicyInput = {
  source: policySourceField,
  paths: policyPathsField,
  v0Compatible: v0CompatibleField,
};

interface DescribedRule {
  name: string;
  kind: RuleKind;
  /** `file:line` of each definition, a default included. */
  locations: string[];
  /** Names of a function's parameters. */
  args?: string[];
  /** The value of its `default`, as Rego. */
  default?: string;
  /** Its `else` branches, over all definitions. */
  elseBranches?: number;
  /** What its own definitions read: `[]` is an array element, `[*]` any key. */
  input?: string[];
  /** Base data it reads, which no rule in the files given defines. */
  data?: string[];
  /** Rules and functions it uses, in full when they are in another package. */
  uses?: string[];
  /** Built-ins it calls that depend on the network, the clock, chance or the host. */
  calls?: string[];
  /** True when any clause sharing this name is a `default` rule. */
  isDefault: boolean;
  /** Number of rule definitions (clauses) that share this name. */
  clauseCount: number;
  hasArgs: boolean;
  /** Total body expressions summed across every clause with this name. */
  bodyLength: number;
  annotations?: AstAnnotations | AstAnnotations[];
}

interface DescribedPackage {
  package: string;
  imports: string[];
  rules: DescribedRule[];
  packageAnnotations?: AstAnnotations[];
  /** Set when the policy was read from files. */
  files?: string[];
  /** Tests in the files, which are counted and not listed. */
  testCount?: number;
}

export type RegoDescribePolicyOutput =
  ({ ruleCount: number } & DescribedPackage) | { ruleCount: number; packages: DescribedPackage[] };

function importText({ path, alias }: NonNullable<AstModule['imports']>[number]): string {
  const terms = Array.isArray(path?.value) ? (path.value as Array<{ value?: unknown }>) : [];
  const [root, ...rest] = terms.map((t) => (typeof t.value === 'string' ? t.value : ''));
  const text = root === 'data' ? dataRef(rest) : [root, ...rest].filter(Boolean).join('.');
  return alias ? `${text} as ${alias}` : text;
}

/** From this many places on, one field read in lists all over the input is shown once. */
const SAME_FIELD = 4;

/**
 * The paths, without those on the way to another one of them. A policy that
 * finds containers in a Pod, a Deployment and a CronJob reads each field of a
 * container in as many places, which `rego_infer_input_schema` lists.
 */
function furthest(paths: readonly DocPath[]): string[] {
  const inList = new Map<string, string[]>();
  for (const path of paths) {
    const isOnTheWay = paths.some(
      (p) => p.length > path.length && pathKey(p.slice(0, path.length)) === pathKey(path),
    );
    if (isOnTheWay) continue;
    const text = renderDocPath(path);
    const field = path.includes(null) ? pathKey(path.slice(path.lastIndexOf(null))) : text;
    inList.set(field, [...(inList.get(field) ?? []), text]);
  }
  return [...inList.values()]
    .flatMap((same) => {
      if (same.length < SAME_FIELD) return same;
      const shortest = same.reduce((a, b) => (b.length < a.length ? b : a));
      return [`${shortest} (and ${same.length - 1} more places)`];
    })
    .sort();
}

/** An annotation without where it is written, which names this server's own temp file. */
const stated = ({ location: _, ...annotation }: AstAnnotations): AstAnnotations => annotation;

function describeRule(rule: RuleShape): DescribedRule {
  const heads = rule.clauses.filter((c) => c.branch === 0);
  const defaults = heads.find((c) => c.isDefault);
  const args = heads.find((c) => !c.isDefault)?.head.args;
  const elseBranches = rule.clauses.length - heads.length;
  const input = furthest(rule.input);
  const data = furthest(rule.data);
  const inPackage = (path: string[]): boolean =>
    path.length > rule.package.length && rule.package.every((s, i) => s === path[i]);
  const uses = rule.uses.map((path) =>
    inPackage(path)
      ? dataRef(path.slice(rule.package.length)).slice('data.'.length)
      : dataRef(path),
  );
  const annotations = heads.find((c) => c.rule.annotations !== undefined)?.rule.annotations;
  return {
    name: rule.name,
    kind: rule.kind,
    locations: heads.map((c) => (c.row === undefined ? c.file : `${c.file}:${c.row}`)),
    ...(args !== undefined
      ? { args: args.map((a) => (a.type === 'var' ? String(a.value) : (groundLiteral(a) ?? '_'))) }
      : {}),
    ...(defaults !== undefined ? { default: groundLiteral(defaults.head.value) } : {}),
    ...(elseBranches > 0 ? { elseBranches } : {}),
    ...(input.length > 0 ? { input } : {}),
    ...(data.length > 0 ? { data } : {}),
    ...(uses.length > 0 ? { uses } : {}),
    ...(rule.volatile.length > 0 ? { calls: rule.volatile } : {}),
    isDefault: defaults !== undefined,
    clauseCount: heads.length,
    hasArgs: rule.kind === 'function' && (args?.length ?? 0) > 0,
    bodyLength: heads.reduce((n, c) => n + c.body.length, 0),
    ...(annotations !== undefined
      ? { annotations: Array.isArray(annotations) ? annotations.map(stated) : stated(annotations) }
      : {}),
  };
}

function describePackage(
  path: string[],
  modules: PolicyModule[],
  rules: RuleShape[],
  fromFiles: boolean,
): DescribedPackage {
  const listed = fromFiles ? rules.filter((r) => !isTestRule(r)) : rules;
  // `opa parse` lists a rule's annotations with the module too.
  const annotations = modules
    .flatMap((m) => m.ast.annotations ?? [])
    .filter((a) => a.scope !== 'rule' && a.scope !== 'document');
  return {
    package: path.join('.'),
    ...(fromFiles ? { files: modules.map((m) => m.file) } : {}),
    imports: [...new Set(modules.flatMap((m) => (m.ast.imports ?? []).map(importText)))],
    rules: listed.map(describeRule),
    ...(listed.length < rules.length ? { testCount: rules.length - listed.length } : {}),
    ...(annotations.length > 0 ? { packageAnnotations: annotations.map(stated) } : {}),
  };
}

/** Over the limit, the names and places of the rules, then as many packages as fit. */
const shrink: Shrink<RegoDescribePolicyOutput> = (data, fits) => {
  const brief = <P extends DescribedPackage>(p: P): P => ({
    ...p,
    rules: p.rules.map(
      ({ name, kind, locations, isDefault, clauseCount, hasArgs, bodyLength }) => ({
        ...{ name, kind, locations: locations.slice(0, 1) },
        ...{ isDefault, clauseCount, hasArgs, bodyLength },
      }),
    ),
  });
  if (!('packages' in data)) {
    const { rules } = brief(data);
    return fitPrefix(rules, (some) => ({ ...data, rules: some }), fits);
  }
  return fitPrefix(data.packages.map(brief), (packages) => ({ ...data, packages }), fits);
};

export function registerRegoDescribePolicy(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_describe_policy',
    {
      title: 'Describe Rego policy',
      description:
        'Outline a Rego policy without running it: package, imports, and for each rule its kind (complete, set, object or function), where it is defined, its default and `else` branches, what it reads from `input` and `data`, and which rules it uses. A first step on a policy you have not seen; give a folder to see how its packages fit together.',
      inputSchema: z.strictObject(RegoDescribePolicyInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoDescribePolicyOutput>(
        config,
        async () => {
          const result = await loadPolicyInput(opa, config, input, { locations: true }, signal);
          if (!result.ok) return result.error;
          const { modules, policy, warnings } = result.loaded;

          const { rules } = policyShape(modules);
          const byPackage = new Map<string, { path: string[]; modules: PolicyModule[] }>();
          for (const module of modules) {
            const path = packagePath(module.ast);
            const known = byPackage.get(pathKey(path));
            if (known === undefined) byPackage.set(pathKey(path), { path, modules: [module] });
            else known.modules.push(module);
          }
          const packages = [...byPackage].map(([key, p]) =>
            describePackage(
              p.path,
              p.modules,
              rules.filter((r) => pathKey(r.package) === key),
              'paths' in policy,
            ),
          );
          const ruleCount = packages.reduce((n, p) => n + p.rules.length, 0);
          const [only] = packages;
          return ok<RegoDescribePolicyOutput>(
            packages.length === 1 ? { ...only!, ruleCount } : { ruleCount, packages },
            warnings,
          );
        },
        { shrink },
      );
    },
  );
}
