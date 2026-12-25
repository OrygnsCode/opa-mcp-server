/**
 * `rego_infer_input_schema` -- statically analyse Rego source and return
 * a JSON Schema describing every input.* field the policy reads.
 *
 * Uses `opa parse --format=json` for the module ASTs and `policyShape` to
 * follow the bindings a policy reads input through, across every file given.
 * A key the policy computes is left open (`additionalProperties` and
 * `items`), and a scalar type is set only where the policy shows it, by a
 * comparison with a literal, an `is_*` check or a string built-in.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import {
  ANY,
  pathKey,
  policyShape,
  renderDocPath,
  type InputPath,
  type ScalarType,
} from '../../lib/input-shape.js';
import { ok } from '../../lib/errors.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { v0CompatibleField } from '../_rego-version.js';
import { loadPolicyInput, policySourceField } from './_policy-input.js';

const RegoInferInputSchemaInput = {
  source: policySourceField,
  paths: z
    .array(z.string())
    .optional()
    .describe(
      'Policy files or folders, searched for *.rego. Give the libraries a policy imports too: what they read counts.',
    ),
  v0Compatible: v0CompatibleField,
};

interface SchemaNode {
  type?: ScalarType;
  properties?: Record<string, SchemaNode>;
  items?: SchemaNode;
  additionalProperties?: SchemaNode;
  /** An element is read by its number, so an array at least some of the time. */
  indexed?: true;
  /** Values the policy also compares it with, though it reads into it: `input.x == null`. */
  scalars?: ScalarType[];
}

export interface RegoInferInputSchemaOutput {
  /** JSON Schema draft-07 object describing the inferred input shape. */
  schema: object;
  /**
   * Every input path found, e.g. `input.user.role` or
   * `input.request.object.spec.containers[].image`. `[]` is an array element,
   * `[*]` any key or element.
   */
  inputPaths: string[];
  /** Number of .rego files analysed. */
  filesAnalyzed: number;
}

/** Open in both shapes, where the policy does not say if it is an array or an object. */
function open(node: SchemaNode): SchemaNode {
  const entry = node.items ?? node.additionalProperties ?? {};
  node.items = entry;
  node.additionalProperties = entry;
  delete node.type;
  return entry;
}

/** Insert one input path into the schema tree. */
function mergePath(node: SchemaNode, path: InputPath, idx: number): SchemaNode {
  if (idx >= path.length) return node;
  const part = path[idx]!;
  if (part === ANY) return mergePath(open(node), path, idx + 1);
  if (typeof part === 'string') {
    // Iterated and read by name (`labels[_]` and `labels.app`): an object after all.
    if (node.items !== undefined) open(node);
    else node.type = 'object';
    // Without a prototype: a policy may read a field called `constructor` or `__proto__`.
    const properties = (node.properties ??= Object.create(null) as Record<string, SchemaNode>);
    return mergePath((properties[part] ??= {}), path, idx + 1);
  }
  node.indexed = true;
  if (node.properties !== undefined || node.additionalProperties !== undefined) {
    return mergePath(open(node), path, idx + 1);
  }
  node.type = 'array';
  return mergePath((node.items ??= {}), path, idx + 1);
}

/**
 * The node as JSON Schema. One that may be an array or an object is written as
 * either: given `items` and `additionalProperties` together, opa takes it for
 * an array, and refuses a policy that uses its keys as strings.
 */
function written(node: SchemaNode): object {
  const container = shapeOf(node);
  if (!node.scalars?.length) return container;
  return { anyOf: [container, ...node.scalars.map((type) => ({ type }))] };
}

function shapeOf(node: SchemaNode): object {
  const { type, properties, items, additionalProperties } = node;
  const fields = properties && {
    properties: Object.fromEntries(Object.entries(properties).map(([k, n]) => [k, written(n)])),
  };
  if (items === undefined) return { ...(type === undefined ? {} : { type }), ...fields };
  const entry = written(items);
  if (additionalProperties === undefined) return { type: 'array', items: entry };
  const asObject = { type: 'object', ...fields, additionalProperties: entry };
  return fields && !node.indexed
    ? asObject
    : { anyOf: [asObject, { type: 'array', items: entry }] };
}

function buildSchema(paths: InputPath[], types: Map<string, Set<ScalarType>>): object {
  // Objects, but for conftest's Dockerfile and multi-document inputs, which are arrays.
  const root: SchemaNode = {};
  const nodes = new Map<string, SchemaNode>();
  for (const path of paths) nodes.set(pathKey(['input', ...path]), mergePath(root, path, 0));
  // A type only where the policy shows exactly one, and only on a node the
  // policy does not also read into. `input.x == null` alone shows what the
  // field may be, not what it holds.
  for (const [key, seen] of types) {
    const node = nodes.get(key);
    const [type] = seen;
    if (!node) continue;
    if (node.properties || node.items) {
      node.scalars = [...seen].filter((t) => t !== 'array' && t !== 'object');
    } else if (seen.size === 1 && type !== 'null') node.type = type;
  }
  const shape = paths.length > 0 ? written(root) : { type: 'object', properties: {} };
  return { $schema: 'http://json-schema.org/draft-07/schema#', ...shape };
}

/** Over the limit, the schema with as many of the paths it repeats as fit, or the paths alone. */
const shrink: Shrink<RegoInferInputSchemaOutput> = (data, fits) =>
  fitPrefix(data.inputPaths, (inputPaths) => ({ ...data, inputPaths }), fits) ??
  fitPrefix(data.inputPaths, (inputPaths) => ({ ...data, schema: {}, inputPaths }), fits);

export function registerRegoInferInputSchema(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_infer_input_schema',
    {
      title: 'Infer input schema',
      description:
        'Work out which `input` fields one or more Rego policies read, without running them, and return them as `inputPaths` and as a JSON Schema (draft-07). Follows loop variables, `import input.x as y`, rules and functions of any file given, and `object.get`. A key the policy computes is left open, and a type is set only where the policy shows one. Use it to write test inputs, or as the schema for rego_check_schema.',
      inputSchema: z.strictObject(RegoInferInputSchemaInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ source, paths, v0Compatible }, { mcpReq: { signal } }) => {
      const infer = async (): Promise<ToolEnvelope<RegoInferInputSchemaOutput>> => {
        const input = { source, paths, v0Compatible };
        const result = await loadPolicyInput(opa, config, input, {}, signal);
        if (!result.ok) return result.error;
        const { modules, unparsed, warnings } = result.loaded;

        const shape = policyShape(modules);
        const schema = buildSchema(shape.paths, shape.types);
        const inputPaths = [
          ...new Set(shape.paths.map((p) => renderDocPath(['input', ...p]))),
        ].sort();

        if (inputPaths.length === 0) {
          warnings.push(
            unparsed.length > 0
              ? 'No input.* references found in the files that parsed.'
              : 'No input.* references found: the policy reads nothing from input, or only under keys it computes.',
          );
        }

        return ok<RegoInferInputSchemaOutput>(
          { schema, inputPaths, filesAnalyzed: modules.length },
          warnings,
        );
      };
      return withToolEnvelope(config, infer, { shrink });
    },
  );
}
