import { describe, expect, it } from 'vitest';

import { documentsUnread, yamlDocuments } from '../../../src/lib/yaml-documents.js';

const texts = (yaml: string) => yamlDocuments(yaml).map((d) => d.text.trim());

describe('yamlDocuments', () => {
  it('splits a manifest at its document markers', () => {
    expect(texts('kind: Service\n---\nkind: Pod\n')).toEqual(['kind: Service', '---\nkind: Pod']);
  });

  it('does not count the marker a file starts with as an empty document', () => {
    expect(texts('---\nkind: Service\n---\nkind: Pod\n')).toHaveLength(2);
    expect(texts('# a comment\n\n---\nkind: Service\n')).toEqual(['---\nkind: Service']);
  });

  it('gives each document back with the line ends it had', () => {
    const whole = 'a: |+\n  x\n\n---\nb: |+\n  y\n\n';
    expect(yamlDocuments(whole).map((d) => d.text)).toEqual([
      'a: |+\n  x\n\n',
      '---\nb: |+\n  y\n\n',
    ]);
  });

  it('reads CRLF line ends and a byte order mark', () => {
    expect(texts('\uFEFFa: 1\r\n---\r\nb: 2\r\n')).toEqual(['a: 1', '---\nb: 2']);
  });

  it('keeps content on the marker line', () => {
    expect(texts('--- {a: 1}\n--- |\n  text\n')).toEqual(['--- {a: 1}', '--- |\n  text']);
  });

  it('takes only a marker at the start of a line, standing alone, for one', () => {
    const text = 'a: |\n  text\n  ---\n  more\n---x: 1\nb: "---"\n';
    expect(yamlDocuments(text)).toHaveLength(1);
  });

  it('ends a document at `...` and hands directives to the document after them', () => {
    expect(texts('a: 1\n...\n%YAML 1.2\n---\nb: 2\n')).toEqual(['a: 1', '%YAML 1.2\n---\nb: 2']);
    expect(texts('a: 1\n...\nb: 2\n')).toEqual(['a: 1', 'b: 2']);
  });

  it('marks a document of comments as empty', () => {
    const documents = yamlDocuments('---\n# Source: a.yaml\n---\nkind: Pod\n---\n');
    expect(documents.map((d) => d.empty)).toEqual([true, false, true]);
  });

  it('finds none in a file with nothing in it', () => {
    expect(yamlDocuments('')).toEqual([]);
    expect(yamlDocuments('# only this\n')).toEqual([]);
  });
});

describe('documentsUnread', () => {
  it('counts those after the first that hold something', () => {
    expect(documentsUnread(yamlDocuments('a: 1\n---\n# none\n---\nb: 2\n---\n'))).toBe(1);
    expect(documentsUnread(yamlDocuments('a: 1\n---\n'))).toBe(0);
    expect(documentsUnread([])).toBe(0);
  });
});

it('reads a file of blank lines in one pass, without a copy of each', () => {
  const started = Date.now();
  expect(yamlDocuments(`a: 1${'\n'.repeat(20_000_000)}---\nb: 2\n`)).toHaveLength(2);
  expect(Date.now() - started).toBeLessThan(5000);
});
