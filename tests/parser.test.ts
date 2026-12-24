import { describe, expect, it } from 'vitest';
import { isPlaceholderValue, maskSecret, parseEnv } from '../src/parser.js';

describe('parseEnv', () => {
  it('parses basic, quoted, exported, inline-commented, and empty entries', () => {
    const content = [
      '# Database configuration',
      'APP_NAME="My App"',
      "APP_DESC='Single quoted # not comment'",
      'export PORT=3000 # inline comment',
      'EMPTY_VAR=',
      'ESCAPED="line1\\nline2\\t\\"ok\\""',
    ].join('\n');

    const parsed = parseEnv(content);

    expect(parsed.entries).toHaveLength(5);
    expect(parsed.map.APP_NAME?.value).toBe('My App');
    expect(parsed.map.APP_NAME?.quoted).toBe('double');
    expect(parsed.map.APP_DESC?.value).toBe('Single quoted # not comment');
    expect(parsed.map.APP_DESC?.quoted).toBe('single');
    expect(parsed.map.PORT?.value).toBe('3000');
    expect(parsed.map.PORT?.line).toBe(4);
    expect(parsed.map.EMPTY_VAR?.value).toBe('');
    expect(parsed.map.ESCAPED?.value).toBe('line1\nline2\t"ok"');
  });

  it('supports CRLF and multiline double-quoted values', () => {
    const content = 'PRIVATE_CERT="line-one\r\nline-two"\r\nAPP_ENV=local\r\n';
    const parsed = parseEnv(content);

    expect(parsed.map.PRIVATE_CERT?.value).toBe('line-one\nline-two');
    expect(parsed.map.PRIVATE_CERT?.line).toBe(1);
    expect(parsed.map.APP_ENV?.value).toBe('local');
    expect(parsed.map.APP_ENV?.line).toBe(3);
  });

  it('tracks duplicate keys with last-wins semantics', () => {
    const content = ['APP_ENV=local', 'PORT=3000', 'APP_ENV=production'].join('\n');
    const parsed = parseEnv(content);

    expect(parsed.map.APP_ENV?.value).toBe('production');
    expect(parsed.duplicates).toEqual([{ key: 'APP_ENV', lines: [1, 3] }]);
  });
});

describe('maskSecret and isPlaceholderValue', () => {
  it('masks secrets safely without leaking middle bytes', () => {
    expect(maskSecret('')).toBe('');
    expect(maskSecret('short')).toBe('****');
    expect(maskSecret('12345678')).toBe('****');
    expect(maskSecret('abcdefghij')).toBe('abcd****ij');
  });

  it('identifies common placeholder patterns', () => {
    expect(isPlaceholderValue('changeme')).toBe(true);
    expect(isPlaceholderValue('your_api_key')).toBe(true);
    expect(isPlaceholderValue('<INSERT_TOKEN>')).toBe(true);
    expect(isPlaceholderValue('secret_here')).toBe(true);
    expect(isPlaceholderValue('${DB_PASSWORD}')).toBe(true);
    expect(isPlaceholderValue('production-strong-random-value-99')).toBe(false);
  });
});
