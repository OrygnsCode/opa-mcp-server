import { describe, expect, it } from 'vitest';

import { withV2Import } from '../../../src/lib/rego-v2.js';

describe('withV2Import', () => {
  it('takes the place of import rego.v1', () => {
    expect(withV2Import('package a\n\nimport rego.v1 # keep\n\nallow := true\n')).toEqual({
      text: 'package a\n\nimport rego.v2 # keep\n\nallow := true\n',
      edit: 'replaced',
    });
  });

  it('goes after the package otherwise, apart from other imports', () => {
    expect(withV2Import('# head\n\npackage a.b\n\n\nimport data.lib\n\nx := 1\n')).toEqual({
      text: '# head\n\npackage a.b\n\nimport rego.v2\n\nimport data.lib\n\nx := 1\n',
      edit: 'added',
    });
    expect(withV2Import('package a # note').text).toBe('package a # note\n\nimport rego.v2\n');
  });

  it('keeps CRLF line endings', () => {
    expect(withV2Import('package a\r\n\r\nx := 1\r\n').text).toBe(
      'package a\r\n\r\nimport rego.v2\r\n\r\nx := 1\r\n',
    );
    expect(withV2Import('package a\r\nimport rego.v1\r\n').text).toBe(
      'package a\r\nimport rego.v2\r\n',
    );
  });

  it('reads past a long comment that no package follows', () => {
    const text = `${'# licence\r\n'.repeat(5000)}x := 1`;
    expect(withV2Import(text)).toEqual({ text, edit: 'present' });
    expect(withV2Import(`${'#\r\n'.repeat(3)}package a\r\n`).text).toBe(
      '#\r\n#\r\n#\r\npackage a\r\n\r\nimport rego.v2\r\n',
    );
  });

  it('leaves a module that has it, and is not taken in by comments or strings', () => {
    const has = 'package a\n\nimport rego.v2\n';
    expect(withV2Import(has)).toEqual({ text: has, edit: 'present' });
    const quoted = 'package a\n\n# import rego.v1\nx := `\nimport rego.v1x\n`\n';
    expect(withV2Import(quoted).edit).toBe('added');
    expect(withV2Import('# package old\npackage a\n').text).toBe(
      '# package old\npackage a\n\nimport rego.v2\n',
    );
  });
});
