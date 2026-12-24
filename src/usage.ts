import fs from 'node:fs';
import path from 'node:path';
import type { ParsedEnv, UsageReference, UsageResult } from './types.js';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  '.next',
  'build',
  'coverage',
  'storage',
  '.turbo',
  '.vercel',
  '.output',
]);

const RUNTIME_ENV_IGNORE = new Set([
  'NODE_ENV',
  'PWD',
  'HOME',
  'PATH',
  'CI',
  'TZ',
  'PORT',
  'HOST',
  'HOSTNAME',
  'SHELL',
  'USER',
  'LANG',
  'TERM',
  'APP_RUNNING_IN_CONSOLE',
]);

const NODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);

/**
 * Scans project source files for `process.env.*` and Laravel `env(...)` references.
 */
export function scanCodeUsage(
  cwd: string,
  env?: ParsedEnv,
  example?: ParsedEnv
): UsageResult {
  const resolvedRoot = path.resolve(cwd);
  const references: UsageReference[] = [];
  const referencedKeys = new Set<string>();

  if (fs.existsSync(resolvedRoot)) {
    walkSourceFiles(resolvedRoot, resolvedRoot, (relPath, fullPath, ext) => {
      let content: string;
      try {
        content = fs.readFileSync(fullPath, 'utf8');
      } catch {
        return;
      }

      const lines = content.replace(/\r\n?/g, '\n').split('\n');
      const isPhp = ext === '.php';

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i] ?? '';
        if (!line) {
          continue;
        }

        if (isPhp) {
          const phpRe = /\benv\(\s*['"]([A-Z][A-Z0-9_]+)['"]/g;
          let m: RegExpExecArray | null;
          while ((m = phpRe.exec(line)) !== null) {
            const key = m[1];
            if (key && !RUNTIME_ENV_IGNORE.has(key)) {
              referencedKeys.add(key);
              references.push({ key, file: relPath, line: i + 1, framework: 'laravel' });
            }
          }
        } else {
          const dotRe = /\bprocess\.env\.([A-Z][A-Z0-9_]*)\b/g;
          const bracketRe = /\bprocess\.env\[\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\]/g;
          let m: RegExpExecArray | null;

          while ((m = dotRe.exec(line)) !== null) {
            const key = m[1];
            if (key && !RUNTIME_ENV_IGNORE.has(key)) {
              referencedKeys.add(key);
              references.push({ key, file: relPath, line: i + 1, framework: 'node' });
            }
          }

          while ((m = bracketRe.exec(line)) !== null) {
            const key = m[1];
            if (key && !RUNTIME_ENV_IGNORE.has(key)) {
              referencedKeys.add(key);
              references.push({ key, file: relPath, line: i + 1, framework: 'node' });
            }
          }
        }
      }
    });
  }

  const sortedKeys = Array.from(referencedKeys).sort();
  const missingInExample = example
    ? sortedKeys.filter((k) => example.map[k] === undefined)
    : [];
  const missingInEnv = env
    ? sortedKeys.filter((k) => env.map[k] === undefined)
    : [];

  return {
    references,
    missingInExample,
    missingInEnv,
  };
}

function walkSourceFiles(
  rootDir: string,
  currentDir: string,
  onFile: (relPath: string, fullPath: string, ext: string) => void
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) {
        continue;
      }
      walkSourceFiles(rootDir, path.join(currentDir, entry.name), onFile);
      continue;
    }

    if (!entry.isFile()) {
      continue;
    }

    const ext = path.extname(entry.name).toLowerCase();
    if (ext !== '.php' && !NODE_EXTENSIONS.has(ext)) {
      continue;
    }

    const fullPath = path.join(currentDir, entry.name);
    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
    onFile(relPath, fullPath, ext);
  }
}
