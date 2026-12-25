/** Which files conftest reads, by name. */
import { basename } from 'node:path';

import type { ConftestParser } from './conftest-cli.js';

/** The parser conftest picks for a file name, or undefined for none. */
export function parserFor(path: string): ConftestParser | undefined {
  const name = basename(path).toLowerCase();
  const ext = extOf(name);
  if (name === 'dockerfile' || name.startsWith('dockerfile.') || ext === 'dockerfile') {
    return 'dockerfile';
  }
  if (name === '.env' || name.startsWith('.env.') || ext === 'env') return 'dotenv';
  if (name === 'nginx.conf') return 'nginx';
  if (name === 'jenkinsfile' || name.startsWith('jenkinsfile.')) return 'groovy';
  if (name === 'codeowners') return 'codeowners';
  return Object.hasOwn(BY_EXTENSION, ext) ? BY_EXTENSION[ext] : undefined;
}

/** Go's filepath.Ext, without the dot: a leading dot starts one too. */
const extOf = (name: string): string => {
  const dot = name.lastIndexOf('.');
  return dot === -1 ? '' : name.slice(dot + 1);
};

const BY_EXTENSION: Readonly<Record<string, ConftestParser>> = {
  yml: 'yaml',
  yaml: 'yaml',
  hcl: 'hcl2',
  tf: 'hcl2',
  tfvars: 'hcl2',
  gitignore: 'ignore',
  dockerignore: 'ignore',
  textproto: 'textproto',
  textpb: 'textproto',
  // Otherwise the extension is the parser's name.
  cue: 'cue',
  cyclonedx: 'cyclonedx',
  edn: 'edn',
  groovy: 'groovy',
  hcl1: 'hcl1',
  hcl2: 'hcl2',
  hocon: 'hocon',
  ignore: 'ignore',
  ini: 'ini',
  json: 'json',
  jsonc: 'jsonc',
  jsonnet: 'jsonnet',
  nginx: 'nginx',
  properties: 'properties',
  spdx: 'spdx',
  toml: 'toml',
  vcl: 'vcl',
  xml: 'xml',
  dotenv: 'dotenv',
  codeowners: 'codeowners',
};
