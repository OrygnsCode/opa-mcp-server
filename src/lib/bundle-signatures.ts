/**
 * Helpers for OPA bundle signatures.
 *
 * `opa sign` writes `{ "signatures": ["<JWT>"] }` with exactly one JWT. Its
 * header carries the algorithm and its payload lists every signed file as
 * `{ name, hash, algorithm }`, plus whatever extra claims (`keyid`, `scope`)
 * were supplied through a claims file. Reading that summary back is how the
 * sign tool describes what it just produced, and it is deliberately not a
 * verification: nothing here checks the signature, only OPA does that.
 */
import { readFile } from 'node:fs/promises';

export interface SignaturesSummary {
  /** JWT `alg` header, e.g. `RS256`. */
  algorithm: string;
  /** Number of files the signature covers. */
  filesSigned: number;
  keyId?: string;
  scope?: string;
}

function base64UrlDecode(segment: string): string {
  const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

/**
 * Read the summary of a `.signatures.json` file. Throws on any shape OPA
 * would not have written, so a caller never reports a file it cannot read.
 */
export async function readSignaturesSummary(path: string): Promise<SignaturesSummary> {
  const raw = await readFile(path, 'utf8');
  const parsed = JSON.parse(raw) as { signatures?: unknown };
  const sigs = parsed.signatures;
  if (!Array.isArray(sigs) || sigs.length !== 1 || typeof sigs[0] !== 'string') {
    throw new Error('expected exactly one JWT in "signatures"');
  }
  const parts = sigs[0].split('.');
  if (parts.length !== 3) throw new Error('signature is not a JWT');

  const header = JSON.parse(base64UrlDecode(parts[0]!)) as { alg?: unknown };
  const payload = JSON.parse(base64UrlDecode(parts[1]!)) as {
    files?: unknown;
    keyid?: unknown;
    scope?: unknown;
  };
  if (typeof header.alg !== 'string') throw new Error('JWT header has no alg');
  if (!Array.isArray(payload.files)) throw new Error('JWT payload has no files array');

  const summary: SignaturesSummary = {
    algorithm: header.alg,
    filesSigned: payload.files.length,
  };
  if (typeof payload.keyid === 'string') summary.keyId = payload.keyid;
  if (typeof payload.scope === 'string') summary.scope = payload.scope;
  return summary;
}

/** What opa prints for a verification key or algorithm it cannot read. */
const KEY_OR_ALGORITHM_ERROR = /failed to parse PEM block|unknown signature algorithm/i;

const ALGORITHMS =
  'RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, HS256, HS384 or HS512';

/**
 * Why opa could not sign with a key: what to do about each message it prints,
 * those of OPA before 1.0 included. All of them are the caller's input.
 */
const SIGNING_KEY_ERRORS: ReadonlyArray<{ pattern: RegExp; hint: string }> = [
  {
    pattern: /failed to parse PEM block/i,
    hint: 'signingKey must be a PEM private key. For a file holding an HMAC secret set signingAlg to HS256, HS384 or HS512.',
  },
  { pattern: /unknown signature algorithm/i, hint: `signingAlg is one of ${ALGORITHMS}.` },
  {
    pattern: /unsupported key type: PUBLIC KEY|tags don't match/i,
    hint: 'This is a public key. Sign with the private key it belongs to.',
  },
  {
    pattern: /ecdsa\.PrivateKey is required/i,
    hint: 'The key is not an ECDSA key, which ES algorithms need. For an RSA key set signingAlg to RS256 or PS256.',
  },
  {
    pattern: /invalid key type|ParseECPrivateKey/i,
    hint: 'The key does not fit the algorithm, which is RS256 unless signingAlg says otherwise. For an ECDSA key set it to ES256 (ES384 or ES512 for a larger curve).',
  },
];

/** The hint for a signing key or algorithm opa could not use, or undefined. */
export function signingKeyHint(output: string): string | undefined {
  return SIGNING_KEY_ERRORS.find((e) => e.pattern.test(output))?.hint;
}

export type VerificationFailureReason =
  | 'key_invalid'
  | 'delta_bundle'
  | 'not_a_bundle'
  | 'signature_invalid'
  | 'scope_mismatch'
  | 'file_modified'
  | 'file_missing'
  | 'file_added'
  | 'unsigned'
  | 'signatures_malformed'
  | 'file_unparseable'
  | 'bundle_load_error'
  | 'unknown';

export interface VerificationFailure {
  reason: VerificationFailureReason;
  summary: string;
  hint?: string;
}

/**
 * A delta bundle carries data patches and no signature, and OPA cannot sign
 * one. OPA 1.21.3 and later refuse it when verification is asked for; earlier
 * versions loaded it unchecked and exited 0, which the tools catch from the
 * archive OPA wrote (`bundle-archive.ts`). Both report this.
 */
export const DELTA_BUNDLE_FAILURE: VerificationFailure = {
  reason: 'delta_bundle',
  summary: 'the bundle is a delta bundle, which carries no signature to verify',
  hint: 'A delta bundle (a patch.json of data operations) cannot be signed, so it cannot be verified. Verify the snapshot bundle it applies to.',
};

/**
 * Each pattern is text OPA prints, on stdout, for that failure: as of 1.19,
 * except the delta bundle and multiple signatures files messages, which 1.21.3
 * and 1.22 added, and the bundle root ones, which 1.23 added.
 *
 * The order follows what OPA does while loading a signed bundle: it reads the
 * key and algorithm, checks the JWT against the key, compares the scope claim,
 * then reads every file. A Rego file is hashed as written, so its digest is
 * compared before it is parsed. A data file or `.manifest` is hashed by parsed
 * value, so one that no longer parses fails BEFORE its digest is compared;
 * that is why an unparseable data file is `file_unparseable` (possibly
 * modified) and not a load error of signed content. Rego parse errors come
 * last, after the signature and every digest passed. Where messages overlap,
 * the more specific rule is listed first.
 */
const FAILURE_RULES: ReadonlyArray<VerificationFailure & { pattern: RegExp }> = [
  {
    reason: 'key_invalid',
    pattern: KEY_OR_ALGORITHM_ERROR,
    summary: 'the verification key or algorithm could not be used',
    hint: 'verificationKey must be a PEM public key, and signingAlg one OPA supports. For an HMAC-signed bundle pass signingAlg (HS256, HS384 or HS512) so the file is read as the secret rather than as PEM.',
  },
  {
    ...DELTA_BUNDLE_FAILURE,
    pattern: /delta bundles do not support signature verification/i,
  },
  {
    reason: 'not_a_bundle',
    pattern: /archive read failed|bundle read failed/i,
    summary: 'the path is not a bundle directory or a .tar.gz archive',
  },
  {
    reason: 'signature_invalid',
    pattern: /failed to verify JWT signature|verification error/i,
    summary: 'the signature does not verify with this key',
    hint: 'Check the key and pass signingAlg matching how the bundle was signed. OPA verifies against the single key given regardless of the signature keyid claim, so this is the key or the algorithm, not the key id.',
  },
  {
    reason: 'scope_mismatch',
    pattern: /scope mismatch/i,
    summary: 'the scope given does not match the scope claim in the signature',
    hint: 'Pass scope with exactly the value the bundle was signed with, and no scope if it was signed without one.',
  },
  {
    reason: 'file_modified',
    pattern: /digest mismatch/i,
    summary: 'a signed file was modified after signing',
  },
  {
    reason: 'file_missing',
    pattern: /specified in bundle signatures but not found/i,
    summary: 'a file the signature covers is missing from the bundle',
  },
  {
    reason: 'file_added',
    pattern: /not included in bundle signature/i,
    summary: 'the bundle contains a file the signature does not cover',
  },
  {
    reason: 'signatures_malformed',
    pattern: /multiple signatures files/i,
    summary: 'the bundle holds more than one .signatures.json',
  },
  {
    // OPA 1.23 and later read .signatures.json, .manifest and patch.json only
    // at the bundle root, and refuse a bundle with one anywhere below it.
    reason: 'signatures_malformed',
    pattern: /\.signatures\.json"? must be at the bundle root/i,
    summary: 'the bundle holds a .signatures.json below its root',
    hint: 'OPA 1.23 and later read .signatures.json only at the bundle root, the folder holding .manifest. Remove the nested copy.',
  },
  {
    reason: 'bundle_load_error',
    pattern: /must be at the bundle root/i,
    summary: 'the bundle holds a patch.json below its root',
    hint: 'OPA 1.23 and later read patch.json only at the bundle root, the folder holding .manifest. Move it there or remove it.',
  },
  {
    reason: 'unsigned',
    pattern: /missing \.signatures\.json/i,
    summary: 'the bundle has no .signatures.json',
  },
  {
    reason: 'signatures_malformed',
    pattern:
      /signatures decode|missing JWT|base64 decode JWT|split compact JWT|unexpected end of JSON input|\.signatures\.json/i,
    summary: '.signatures.json is not a valid signature file',
  },
  {
    reason: 'file_unparseable',
    pattern: /yaml:/i,
    summary: 'a data file or .manifest could not be parsed, so its digest was never compared',
    hint: 'OPA hashes data files by parsed value and stops at the first one it cannot parse, before comparing digests. The file may have been modified after signing. Restore it, or fix it and sign again.',
  },
  {
    reason: 'bundle_load_error',
    pattern: /rego_\w+_error|errors? occurred|manifest roots/i,
    summary: 'the bundle could not be loaded, so verification did not complete',
    hint: 'OPA parses Rego after the signature and every digest passed, so the policy is signed and unmodified but does not load under Rego v1. A policy written for Rego v0 verifies with v0Compatible.',
  },
  {
    // A JWT payload that decodes but is not JSON: OPA prints only the JSON
    // error, with none of the prefixes matched above.
    reason: 'signatures_malformed',
    pattern: /invalid character/i,
    summary: '.signatures.json is not a valid signature file',
  },
];

/**
 * Is this an OPA that names a directory's signed files relative to the bundle
 * root? 1.23 made that change; before it, a directory's files were named
 * under the directory name opa was given. Undefined when the version is not
 * known.
 */
function namesFromRoot(opaVersion: string | null | undefined): boolean | undefined {
  const m = /^v?(\d+)\.(\d+)/.exec(opaVersion ?? '');
  if (!m) return undefined;
  return Number(m[1]) * 1000 + Number(m[2]) >= 1023;
}

/**
 * A signature that names files differently from the OPA reading it reports a
 * file as added or missing, which is what renaming a directory signed before
 * 1.23 does, and what any directory signed on the other side of 1.23 does.
 */
function namingHint(opaVersion: string | null | undefined): string {
  switch (namesFromRoot(opaVersion)) {
    case true:
      return "This OPA names a bundle directory's files relative to its root, the folder holding .manifest. A directory signed by OPA before 1.23 names them under the directory name, so it fails this way until it is signed again with this OPA.";
    case false:
      return "This OPA names a directory's files under the directory name it was given, so a directory verified under another name than it was signed with fails this way; moving it under the same name is fine. A directory signed by OPA 1.23 or later names them relative to the bundle root and fails this way here too: sign it again with this OPA. A signed archive from opa_bundle_build survives renaming.";
    default:
      return "OPA before 1.23 names a directory's files under the directory name, so a renamed directory fails this way, and OPA 1.23 and later name them relative to the bundle root, so a directory signed under one fails under the other. Sign it again with the OPA that verifies it.";
  }
}

/**
 * Classify OPA's stdout+stderr from a failed verification. `opaVersion`, from
 * `opa version`, picks the hint for a file reported added or missing.
 */
export function classifyVerificationFailure(
  output: string,
  opaVersion?: string | null,
): VerificationFailure {
  for (const rule of FAILURE_RULES) {
    if (rule.pattern.test(output)) {
      const { pattern: _pattern, ...failure } = rule;
      if (failure.reason === 'file_added') failure.hint = namingHint(opaVersion);
      if (failure.reason === 'file_missing') {
        failure.hint = `If no file was removed, the signature names files differently from this OPA. ${namingHint(opaVersion)}`;
      }
      return failure;
    }
  }
  return {
    reason: 'unknown',
    summary: 'OPA rejected the bundle for a reason this tool does not recognise',
  };
}
