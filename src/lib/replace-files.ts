/**
 * Replacing policy files with a changed text, all of them or none.
 */
import { readFile, writeFile } from 'node:fs/promises';

import type { ToolEnvelope } from '../types.js';
import { err } from './errors.js';

/** Text with the line endings the original has, which opa fmt does not keep. */
const withLineEndings = (text: string, original: string): string =>
  original.includes('\r\n') && !/(^|[^\r])\n/.test(original)
    ? text.replace(/\r?\n/g, '\r\n')
    : text;

/**
 * Replace every file or none: a failure part way puts the originals back. A
 * file that changed since it was read stops the write before it starts.
 */
export async function replaceFiles(
  files: ReadonlyArray<{ path: string; from: string; to: string }>,
  /** `asIs`: write the text with the line endings it has, not those of the file. */
  options: { asIs?: boolean } = {},
): Promise<ToolEnvelope<never> | undefined> {
  // Kept as bytes, so that what is put back is what was there.
  const originals = new Map<string, Buffer>();
  for (const { path, from } of files) {
    const bytes = await readFile(path);
    if (!bytes.equals(Buffer.from(from, 'utf8'))) {
      return bytes.toString('utf8') === from
        ? err('INVALID_REGO', `${path} is not UTF-8 text; nothing was written.`)
        : err('INVALID_INPUT', `${path} changed while it was read; nothing was written.`, {
            hint: 'Run it again.',
          });
    }
    originals.set(path, bytes);
  }
  const touched: string[] = [];
  try {
    for (const file of files) {
      touched.push(file.path);
      const text = options.asIs ? file.to : withLineEndings(file.to, file.from);
      await writeFile(file.path, text, 'utf8');
    }
    return undefined;
  } catch (e) {
    const { path: failed = '', code } = e as NodeJS.ErrnoException;
    const message = e instanceof Error ? e.message : String(e);
    const stuck: string[] = [];
    for (const path of touched) {
      const original = originals.get(path)!;
      if ((await readFile(path).catch(() => undefined))?.equals(original)) continue;
      await writeFile(path, original).catch(() => stuck.push(path));
    }
    if (stuck.length > 0) {
      return err(
        'UNKNOWN_ERROR',
        `Writing failed (${message}), and these files could not be put back: ${stuck.join(', ')}`,
        { hint: 'Restore them from version control.' },
      );
    }
    return code === 'EACCES' || code === 'EPERM' || code === 'EROFS'
      ? err('PATH_NOT_WRITABLE', `The server cannot write ${failed}. Every file is as it was.`, {
          hint: 'Check that the user the server runs as may write the file and that it is not read-only.',
        })
      : err('UNKNOWN_ERROR', `Writing failed, and every file is as it was: ${message}`);
  }
}
