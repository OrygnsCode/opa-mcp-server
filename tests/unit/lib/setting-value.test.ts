import { describe, expect, it } from 'vitest';

import { settingValue } from '../../../src/lib/setting-value.js';

describe('settingValue()', () => {
  it('returns a real value, trimmed', () => {
    expect(settingValue('http://opa:8181')).toBe('http://opa:8181');
    expect(settingValue('  token  ')).toBe('token');
  });

  it('reads blank as unset', () => {
    expect(settingValue(undefined)).toBeUndefined();
    expect(settingValue('')).toBeUndefined();
    expect(settingValue('   ')).toBeUndefined();
  });

  it("reads an app's placeholder for an empty setting as unset", () => {
    // Claude Desktop extension setting with no value.
    expect(settingValue('${user_config.opa_token}')).toBeUndefined();
    // Docker MCP gateway secret the user has not saved.
    expect(settingValue('<UNKNOWN>')).toBeUndefined();
    expect(settingValue(' <UNKNOWN> ')).toBeUndefined();
  });

  it('keeps values that only contain a placeholder-like piece', () => {
    expect(settingValue('prefix-<UNKNOWN>')).toBe('prefix-<UNKNOWN>');
    expect(settingValue('${user_config.x}/suffix')).toBe('${user_config.x}/suffix');
  });
});
