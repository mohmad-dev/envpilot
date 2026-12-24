import type { DuplicateKey, EnvEntry, ParsedEnv } from './types.js';

const PLACEHOLDER_EXACT = new Set([
  'changeme',
  'change_me',
  'change-me',
  'replace_me',
  'replace-me',
  'replaceme',
  'todo',
  'example',
  'dummy',
  'placeholder',
  'secret_here',
  'api_key_here',
  'your_key_here',
  'your_secret_here',
  'your_token_here',
  '123456',
  '12345678',
  'password',
  'pass',
  'secret',
  'null',
  'none',
]);

/**
 * Parses a `.env` file string into structured entries, last-wins map, and duplicate records.
 */
export function parseEnv(content: string): ParsedEnv {
  const normalized = content.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');

  const entries: EnvEntry[] = [];
  const map: Record<string, EnvEntry> = {};
  const lineTracker = new Map<string, number[]>();

  let index = 0;
  while (index < lines.length) {
    const startLineNumber = index + 1;
    const rawLine = lines[index] ?? '';
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith('#')) {
      index += 1;
      continue;
    }

    let lineContent = rawLine.trimStart();
    if (lineContent.startsWith('export ') || lineContent.startsWith('export\t')) {
      lineContent = lineContent.slice(6).trimStart();
    }

    const eqIdx = lineContent.indexOf('=');
    if (eqIdx <= 0) {
      index += 1;
      continue;
    }

    const key = lineContent.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(key)) {
      index += 1;
      continue;
    }

    let rawValue = lineContent.slice(eqIdx + 1);
    const trimmedLeftValue = rawValue.trimStart();

    let value = '';
    let quoted: EnvEntry['quoted'] = 'none';
    let rawLength = 0;

    if (trimmedLeftValue.startsWith('"') || trimmedLeftValue.startsWith("'")) {
      const quoteChar = trimmedLeftValue[0] as '"' | "'";
      quoted = quoteChar === '"' ? 'double' : 'single';
      let collected = trimmedLeftValue.slice(1);
      let closed = false;
      let parsedValue = '';

      while (true) {
        let escaped = false;
        let closePos = -1;

        for (let i = 0; i < collected.length; i += 1) {
          const ch = collected[i];
          if (quoteChar === '"' && ch === '\\' && !escaped) {
            escaped = true;
            continue;
          }
          if (ch === quoteChar && !escaped) {
            closePos = i;
            break;
          }
          escaped = false;
        }

        if (closePos !== -1) {
          parsedValue += collected.slice(0, closePos);
          closed = true;
          break;
        }

        parsedValue += collected;
        if (index + 1 < lines.length) {
          index += 1;
          parsedValue += '\n';
          collected = lines[index] ?? '';
        } else {
          break;
        }
      }

      rawLength = parsedValue.length;
      if (quoteChar === '"' && closed) {
        value = unescapeDoubleQuoted(parsedValue);
      } else if (quoteChar === '"') {
        value = unescapeDoubleQuoted(parsedValue);
      } else {
        value = parsedValue;
      }
    } else {
      rawValue = stripInlineComment(rawValue).trim();
      rawLength = rawValue.length;
      value = rawValue;
    }

    const entry: EnvEntry = {
      key,
      value,
      line: startLineNumber,
      quoted,
      rawLength,
    };

    entries.push(entry);
    map[key] = entry;

    const existingLines = lineTracker.get(key) ?? [];
    existingLines.push(startLineNumber);
    lineTracker.set(key, existingLines);

    index += 1;
  }

  const duplicates: DuplicateKey[] = [];
  for (const [key, keyLines] of lineTracker.entries()) {
    if (keyLines.length > 1) {
      duplicates.push({ key, lines: keyLines });
    }
  }

  return { entries, map, duplicates };
}

function unescapeDoubleQuoted(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n') {
        out += '\n';
        i += 1;
        continue;
      }
      if (next === 'r') {
        out += '\r';
        i += 1;
        continue;
      }
      if (next === 't') {
        out += '\t';
        i += 1;
        continue;
      }
      if (next === '"' || next === '\\') {
        out += next;
        i += 1;
        continue;
      }
    }
    out += ch ?? '';
  }
  return out;
}

function stripInlineComment(raw: string): string {
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === '#' && (i === 0 || /\s/.test(raw[i - 1] ?? ''))) {
      return raw.slice(0, i);
    }
  }
  return raw;
}

/**
 * Masks sensitive values so raw secrets never appear in findings or logs.
 */
export function maskSecret(value: string): string {
  if (!value) {
    return '';
  }
  if (value.length <= 8) {
    return '****';
  }
  return `${value.slice(0, 4)}****${value.slice(-2)}`;
}

/**
 * Detects common placeholder values left behind from `.env.example` templates.
 */
export function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) {
    return false;
  }

  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_EXACT.has(lower)) {
    return true;
  }

  if (/^your_[a-z0-9_]+$/i.test(trimmed)) {
    return true;
  }
  if (/^your-[a-z0-9-]+$/i.test(trimmed)) {
    return true;
  }
  if (/^<[^<>]{1,64}>$/.test(trimmed)) {
    return true;
  }
  if (/^\$\{[A-Za-z0-9_]+\}$/.test(trimmed)) {
    return true;
  }
  if (/^(x{3,}|\*{3,}|example[-_]?[a-z0-9_]*)$/i.test(trimmed)) {
    return true;
  }
  if (/^(change[-_]?me|replace[-_]?me|insert[-_]?here|put[-_]?.*here)/i.test(trimmed)) {
    return true;
  }
  if (/(?:_here|-here)$/i.test(trimmed) && trimmed.length <= 40) {
    return true;
  }

  return false;
}
