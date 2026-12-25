/**
 * What an app leaves in an environment variable for a setting that has no
 * value. Claude Desktop passes an extension setting as `${user_config.name}`
 * and keeps that text when there is nothing to put in its place; Docker's MCP
 * gateway sets a secret the user has not saved to `<UNKNOWN>`. Either would
 * otherwise be read as a real token, URL or folder.
 */
const UNSET_PLACEHOLDER_RE = /^(?:\$\{user_config\.[^}]*\}|<UNKNOWN>)$/;

/** What a setting that is on or off may say. Anything else is not guessed at. */
export const ON_OFF: Readonly<Record<string, boolean>> = {
  1: true,
  true: true,
  yes: true,
  on: true,
  0: false,
  false: false,
  no: false,
  off: false,
};

/** The value, trimmed, or undefined when it is blank or an app's placeholder. */
export function settingValue(raw: string | undefined): string | undefined {
  const value = raw?.trim();
  return value && !UNSET_PLACEHOLDER_RE.test(value) ? value : undefined;
}
