/**
 * How `conftest pull` reads its URL, as far as the server has to know it to
 * keep the pull inside the allowed folders.
 *
 * conftest 0.71 hands the URL to go-getter 1.8 with these detectors, in this
 * order: its own OCI detector, then GitHub, Git (scp-like `git@host:path`),
 * Bitbucket, S3, GCS, and last the file detector, which takes anything the
 * others did not as a path on this machine. Three of go-getter's behaviours
 * reach local files:
 *
 * - a local path, a `file::` source or a `file://` URL, and `git::` with any of
 *   those, links to or clones the local folder;
 * - an HTTP URL whose path ends in `/` lets the server answer with an
 *   `X-Terraform-Get` header naming another source, a local path included;
 * - `?checksum=file:<url>` fetches a checksum file from `<url>`, which may be
 *   local, and a mismatch prints the value it read.
 *
 * Those are refused. A `//subfolder` is taken off the URL and kept by the
 * tool itself: go-getter deletes the target before it copies a subfolder in,
 * and the tool checks the whole source in a staging folder before anything
 * reaches the target.
 *
 * The functions mirror go-getter's code (`detect.go`, `source.go`,
 * `detect_*.go`, `helper/url`) and conftest's `downloader` package; where they
 * cannot be exact they err towards calling a source local.
 */

export interface PullSource {
  /** The URL handed to conftest: the caller's, without its subfolder. */
  url: string;
  /** The subfolder to keep, '' for the whole source, '/'-separated. */
  subdir: string;
}

export type PullSourceResult =
  { ok: true; source: PullSource } | { ok: false; message: string; hint: string };

/**
 * go-getter's `forcedRegexp`: `getter::rest`. Go's `.` matches every
 * character but a newline, which `[^\n]` spells in JavaScript.
 */
const FORCED = /^([A-Za-z0-9]+)::([^\n]+)$/;

/** go-getter's `sshPattern`, used by its Git detector. */
const SSH_PATTERN = /^(?:([^@]+)@)?([^:]+):\/?([^\n]+)$/;

/** conftest's `containsOCIRegistry` patterns. */
const OCI_REGISTRIES = [
  /azurecr\.io/,
  /gcr\.io/,
  /registry\.gitlab\.com/,
  /pkg\.dev/,
  /[0-9]{12}\.dkr\.ecr\.[a-z0-9-]*\.amazonaws\.com/,
  /^quay\.io/,
];

/** conftest's `containsLocalRegistry`, with `(?i:localhost)` spelled out. */
const LOCAL_REGISTRY = /(?:::1|127\.0\.0\.1|[Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]):\d{1,5}/;

const LOCAL_HINT =
  'Pull from an OCI registry (oci://...) or a Git host instead. Policies already on this machine need no pull: pass their folder to conftest_test as `policy`.';

/** go-getter's `getForcedGetter`. */
function forcedGetter(src: string): [string, string] {
  const m = FORCED.exec(src);
  return m ? [m[1]!, m[2]!] : ['', src];
}

/** go-getter's `SourceDirSubdir`: split `src//subdir?query`. */
export function sourceDirSubdir(src: string): [string, string] {
  let stop = src.indexOf('?');
  if (stop === -1) stop = src.length;
  let offset = 0;
  const scheme = src.slice(0, stop).indexOf('://');
  if (scheme > -1) offset = scheme + 3;
  let idx = src.slice(offset, stop).indexOf('//');
  if (idx === -1) return [src, ''];
  idx += offset;
  let subdir = src.slice(idx + 2);
  let rest = src.slice(0, idx);
  const q = subdir.indexOf('?');
  if (q > -1) {
    rest += subdir.slice(q);
    subdir = subdir.slice(0, q);
  }
  return [rest, subdir];
}

/**
 * The scheme Go's `net/url` would read, lower-cased, or '' for none. A
 * second character of `:` is a Windows drive to go-getter, which turns it
 * into a `file://` URL; that is applied on every platform, since calling a
 * source local can only refuse a pull, never let one through.
 */
function urlScheme(raw: string): string {
  if (raw.length > 1 && raw[1] === ':') return 'file';
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    if (/[A-Za-z]/.test(c)) continue;
    if (/[0-9+.-]/.test(c)) {
      if (i === 0) return '';
      continue;
    }
    if (c === ':') return i === 0 ? '' : raw.slice(0, i).toLowerCase();
    return '';
  }
  return '';
}

/** A `%` not followed by two hex digits: Go's parser refuses it. */
const BAD_ESCAPE = /%(?![0-9A-Fa-f]{2})/;

const isAlnum = (c: string) => /^[A-Za-z0-9]$/.test(c);

/** Go's `validUserinfo`. */
function validUserinfo(s: string): boolean {
  return [...s].every((c) => isAlnum(c) || "-._:~!$&'()*+,;=%@".includes(c));
}

/** Go's `validOptionalPort`. */
function validOptionalPort(port: string): boolean {
  return port === '' || /^:[0-9]*$/.test(port);
}

/**
 * Go's `parseHost` and its host unescaping, or stricter: a bracketed host
 * must hold only an IPv6 address, and no `%` escape is accepted at all.
 */
function validHost(host: string): boolean {
  let name = host;
  if (host.startsWith('[')) {
    const close = host.lastIndexOf(']');
    if (close < 0 || !validOptionalPort(host.slice(close + 1))) return false;
    if (!/^\[[0-9A-Fa-f:.]+$/.test(host.slice(0, close))) return false;
    name = '';
  } else {
    const colon = host.lastIndexOf(':');
    if (colon !== -1) {
      if (!validOptionalPort(host.slice(colon))) return false;
      name = host.slice(0, colon);
    }
  }
  return [...name].every(
    (c) => c.codePointAt(0)! >= 0x80 || isAlnum(c) || '-_.~!$&\'()*+,;=<>"'.includes(c),
  );
}

interface GoUrl {
  /** Go's `URL.Path`, decoded; '' for an opaque URL. */
  path: string;
}

/**
 * Go's `net/url.Parse` for a string with a scheme, as far as whether it
 * fails and what path it reads; undefined when it would fail (or might).
 * A failure matters: go-getter then hands the string to its detectors, and
 * the last of those reads it as a path on this machine.
 */
function goParse(raw: string): GoUrl | undefined {
  const hash = raw.indexOf('#');
  if (hash !== -1 && BAD_ESCAPE.test(raw.slice(hash + 1))) return undefined;
  const beforeHash = hash === -1 ? raw : raw.slice(0, hash);
  const q = beforeHash.indexOf('?');
  const noQuery = q === -1 ? beforeHash : beforeHash.slice(0, q);
  const rest = noQuery.slice(noQuery.indexOf(':') + 1);
  // `scheme:opaque` is kept as it is, with no path.
  if (!rest.startsWith('/')) return { path: '' };
  let path = rest;
  if (rest.startsWith('//')) {
    const after = rest.slice(2);
    const slash = after.indexOf('/');
    const authority = slash === -1 ? after : after.slice(0, slash);
    path = slash === -1 ? '' : after.slice(slash);
    const at = authority.lastIndexOf('@');
    if (at !== -1) {
      const userinfo = authority.slice(0, at);
      if (!validUserinfo(userinfo) || BAD_ESCAPE.test(userinfo)) return undefined;
    }
    const host = authority.slice(at + 1);
    if (host.includes('%') || !validHost(host)) return undefined;
  }
  if (BAD_ESCAPE.test(path)) return undefined;
  try {
    return { path: decodeURIComponent(path) };
  } catch {
    // Valid escapes that are not UTF-8: Go decodes them to bytes, and a
    // trailing %2F still ends the path in a slash.
    return { path: path.replace(/%2F/gi, '/') };
  }
}

interface Detected {
  /** The getter go-getter will use: file, git, hg, http, https, oci, s3, gcs, ... */
  getter: string;
  /** The source names a path on this machine. */
  local: boolean;
  /** The scheme of the URL the getter receives. */
  scheme?: string;
  /** A subfolder the detector itself split off (GitHub `org/repo/sub`). */
  impliedSubdir: string;
  /** The source with that subfolder removed. */
  src: string;
}

/** go-getter's `Detect`, reduced to what decides where the source is. */
function detect(src: string): Detected {
  const [force, rest] = forcedGetter(src);
  const getSrc = sourceDirSubdir(rest)[0];
  const forced = force.toLowerCase();
  const base = { impliedSubdir: '', src };

  const scheme = urlScheme(getSrc);
  if (scheme === 'file') return { ...base, getter: forced || scheme, local: true };
  // A URL Go cannot parse goes to the detectors, as one without a scheme.
  if (scheme !== '' && goParse(getSrc) !== undefined) {
    return { ...base, getter: forced || scheme, local: forced === 'file', scheme };
  }

  // No scheme: the detectors, in conftest's order. Each one that matches
  // names a remote source, or fails; only the last one names a local path.
  if (OCI_REGISTRIES.some((r) => r.test(getSrc)) || LOCAL_REGISTRY.test(getSrc)) {
    return { ...base, getter: forced || 'oci', local: forced === 'file', scheme: 'oci' };
  }
  if (getSrc.startsWith('github.com/')) {
    // `github.com/org/repo/a/b` means the subfolder `a/b` of org/repo.
    const q = getSrc.indexOf('?');
    const path = q === -1 ? getSrc : getSrc.slice(0, q);
    const query = q === -1 ? '' : getSrc.slice(q);
    const parts = path.split('/');
    if (parts.length < 3) {
      return { ...base, getter: forced || 'git', local: forced === 'file', scheme: 'https' };
    }
    // Handed on as the Git URL go-getter would build. Left as shorthand,
    // conftest splits the whole string on /, query included, so a ref such
    // as feature/policies turned into a subfolder.
    const repo = parts.slice(0, 3).join('/');
    const subdir = sourceDirSubdir(rest)[1];
    return {
      getter: forced || 'git',
      local: forced === 'file',
      scheme: 'https',
      impliedSubdir: parts.slice(3).join('/'),
      src:
        `${force || 'git'}::https://${repo}${repo.endsWith('.git') ? '' : '.git'}` +
        (subdir ? `//${subdir}` : '') +
        query,
    };
  }
  const ssh = SSH_PATTERN.exec(getSrc);
  if (ssh && ssh[1] === 'git') {
    return { ...base, getter: forced || 'git', local: forced === 'file', scheme: 'ssh' };
  }
  if (getSrc.startsWith('bitbucket.org/')) {
    return { ...base, getter: forced || 'git', local: forced === 'file', scheme: 'https' };
  }
  if (getSrc.includes('.amazonaws.com/')) {
    return { ...base, getter: forced || 's3', local: forced === 'file', scheme: 'https' };
  }
  if (getSrc.includes('.googleapis.com/')) {
    return { ...base, getter: forced || 'gcs', local: forced === 'file', scheme: 'https' };
  }
  return { ...base, getter: forced || 'file', local: true, scheme: 'file' };
}

/**
 * `ghcr.io/org/policies:v1`, the form conftest push takes: a host with a dot
 * in its name, then a repository. conftest knows only a few registries by
 * their host, and takes the rest for a folder.
 */
function looksLikeRegistry(url: string): boolean {
  return /^[a-z0-9](?:[a-z0-9-]*\.)+[a-z]{2,}\/[\w./-]+(?::[\w.-]+|@sha256:[0-9a-f]+)?$/i.test(url);
}

/** Every value of a query parameter, from a source string. */
function queryValues(src: string, name: string): string[] {
  const q = src.indexOf('?');
  if (q === -1) return [];
  try {
    return new URLSearchParams(src.slice(q + 1)).getAll(name);
  } catch {
    return [];
  }
}

/**
 * Split a `conftest pull` URL into what conftest fetches and the subfolder
 * the tool keeps, or say why it is refused.
 */
export function readPullSource(url: string): PullSourceResult {
  // Go's URL parser refuses control characters, and a source that fails to
  // parse falls through to the file detector. No real URL holds one.
  if ([...url].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)) {
    return {
      ok: false,
      message: 'The URL holds a control character.',
      hint: 'Give the URL on one line, without tabs or other control characters.',
    };
  }
  // conftest's own first step.
  const src = url.includes('localhost') ? url.replaceAll('localhost', '127.0.0.1') : url;
  const found = detect(src);

  if (found.local) {
    return {
      ok: false,
      message: `conftest pull would read a path on this machine: ${url}`,
      hint: looksLikeRegistry(url)
        ? `For an OCI registry, name the scheme: oci://${url}. A folder on this machine needs no pull: pass it to conftest_test as \`policy\`.`
        : `conftest links to or copies a local path, a file:// URL or a git:: source on this machine, which reaches files outside the allowed folders. ${LOCAL_HINT}`,
    };
  }
  if (found.getter === 'hg') {
    return {
      ok: false,
      message: `Mercurial sources are not supported: ${url}`,
      hint: 'A Mercurial repository can name subrepositories on this machine. Pull from an OCI registry or a Git host instead.',
    };
  }

  for (const value of queryValues(sourceDirSubdir(forcedGetter(found.src)[1])[0], 'checksum')) {
    if (!value.startsWith('file:')) continue;
    const target = detect(value.slice('file:'.length));
    if (target.local || target.getter === 'hg') {
      return {
        ok: false,
        message: `The checksum file is on this machine: ${value}`,
        hint: `conftest reads a checksum=file: source with the same rules as the policy URL, and prints what it read when the checksum does not match. Give the checksum value itself (checksum=sha256:...) or a remote checksum file. ${LOCAL_HINT}`,
      };
    }
  }

  const [force, rest] = forcedGetter(found.src);
  const [fetched, explicitSubdir] = sourceDirSubdir(rest);

  // git clones with the git command, whose other transports (ext::, fd::,
  // a path) run programs or read this machine. GIT_ALLOW_PROTOCOL refuses
  // them too; this says why before anything runs.
  if (found.getter === 'git' && !['https', 'http', 'ssh', 'git'].includes(found.scheme ?? '')) {
    return {
      ok: false,
      message: `A Git source must be an https://, http://, ssh:// or git@host:path URL: ${url}`,
      hint: 'Give the repository as https://host/org/repo.git, git@host:org/repo.git or github.com/org/repo.',
    };
  }

  if (found.getter === 'http' || found.getter === 'https') {
    // The detectors keep a source's trailing slash in the URL they build, so
    // a source without a scheme is judged by its own text as well.
    const path = goParse(fetched)?.path;
    const raw = fetched.split(/[?#]/)[0]!;
    if (path === undefined || path.endsWith('/') || /(?:\/|%2f)$/i.test(raw)) {
      return {
        ok: false,
        message: `An HTTP source ending in / is not supported: ${url}`,
        hint: 'For a URL whose path ends in /, conftest asks the server where the policies are (an X-Terraform-Get header), and the answer can name a path on this machine. Give the URL of an archive (.tar.gz, .zip) or of a file instead.',
      };
    }
  }

  const subdir = joinSubdirs(found.impliedSubdir, explicitSubdir);
  if (subdir === undefined) {
    return {
      ok: false,
      message: `The subfolder in the URL leaves the downloaded source: ${url}`,
      hint: 'Name a subfolder inside the repository or archive, without .. segments.',
    };
  }
  return { ok: true, source: { url: (force ? `${force}::` : '') + fetched, subdir } };
}

/**
 * The two subfolder parts joined and cleaned, or undefined when either climbs
 * with `..` (go-getter refuses those too).
 */
function joinSubdirs(implied: string, explicit: string): string | undefined {
  const out: string[] = [];
  for (const part of [implied, explicit]) {
    for (const segment of part.split(/[\\/]/)) {
      if (segment === '' || segment === '.') continue;
      if (segment === '..') return undefined;
      out.push(segment);
    }
  }
  return out.join('/');
}
