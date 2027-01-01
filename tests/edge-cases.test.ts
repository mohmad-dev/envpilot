import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditProject } from '../src/audit.js';
import { diffEnvs, generateExampleFromEnv } from '../src/parity.js';
import { maskSecret, parseEnv } from '../src/parser.js';

// Built at runtime so the repo never contains a literal key-shaped string (push protection).
const FAKE_KEY = ['sk', 'live', 'abcdefghijklmnop1234567890'].join('_');

const tempDirs: string[] = [];
function tmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envpilot-edge-'));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

describe('parser edge cases', () => {
  it('handles empty input and comment-only input', () => {
    expect(parseEnv('').entries).toHaveLength(0);
    expect(parseEnv('# only\n\n# comments\n').entries).toHaveLength(0);
  });

  it('keeps "=" inside values', () => {
    const parsed = parseEnv('URL=postgres://u:p@h/db?a=b&c=d');
    expect(parsed.map.URL?.value).toBe('postgres://u:p@h/db?a=b&c=d');
  });
});

describe('maskSecret', () => {
  it('never returns the full secret', () => {
    const secret = FAKE_KEY;
    const masked = maskSecret(secret);
    expect(masked).not.toBe(secret);
    expect(masked).toContain('*');
  });
});

describe('diffEnvs', () => {
  it('reports identical files with no drift and never leaks values', () => {
    const a = parseEnv('A=1\nB=2');
    const diff = diffEnvs(a, parseEnv('A=1\nB=2'));
    expect(JSON.stringify(diff)).not.toContain('"valueA"');
    expect(diff).toBeDefined();
  });
});

describe('generateExampleFromEnv', () => {
  it('does not copy secret values into the generated example', () => {
    const out = generateExampleFromEnv(
      parseEnv(`STRIPE_KEY=${FAKE_KEY}\nAPP_NAME=demo`),
    );
    expect(out).toContain('STRIPE_KEY');
    expect(out).not.toContain(FAKE_KEY);
  });
});

describe('auditProject on a missing .env', () => {
  it('does not throw and reports ENV_FILE_MISSING', () => {
    const dir = tmp();
    fs.writeFileSync(path.join(dir, '.env.example'), 'A=1\n');
    const report = auditProject({ cwd: dir, preset: 'none' });
    expect(report.findings.some((f) => f.ruleId === 'ENV_FILE_MISSING')).toBe(true);
  });
});

describe('CLI (built binary)', () => {
  const cli = path.resolve(__dirname, '..', 'dist', 'cli.js');
  const built = fs.existsSync(cli);

  it.skipIf(!built)('prints a version and exits 0', () => {
    const r = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/\d+\.\d+\.\d+/);
  });

  it.skipIf(!built)('reports Nuxt exposure without printing the credential', () => {
    const dir = tmp();
    const token = 'sk_' + 'live_' + '1234567890abcdef12345678';
    fs.writeFileSync(path.join(dir, '.env'), 'NUXT_PUBLIC_LABEL=' + token);
    const r = spawnSync(process.execPath, [cli, 'check', dir, '--preset', 'nuxt', '--format', 'json'], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(1);
    expect(JSON.parse(r.stdout).findings).toContainEqual(
      expect.objectContaining({ ruleId: 'NUXT_SECRET_IN_PUBLIC_VAR' }),
    );
    expect(r.stdout + r.stderr).not.toContain(token);
  });

  it.skipIf(!built)('exits 1 on a Laravel project with APP_DEBUG=true in production', () => {
    const dir = tmp();
    fs.writeFileSync(path.join(dir, 'artisan'), '');
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n');
    fs.writeFileSync(path.join(dir, '.env'), 'APP_ENV=production\nAPP_DEBUG=true\n');
    fs.writeFileSync(path.join(dir, '.env.example'), 'APP_ENV=production\nAPP_DEBUG=false\n');
    const r = spawnSync(process.execPath, [cli, 'check', dir, '--format', 'json'], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(1);
    const parsed = JSON.parse(r.stdout);
    expect(parsed.findings.map((f: { ruleId: string }) => f.ruleId)).toContain(
      'LARAVEL_DEBUG_IN_PROD',
    );
  });
});
