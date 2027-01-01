import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseEnv } from '../src/parser.js';
import { isLaravelProject, runLaravelChecks } from '../src/presets/laravel.js';
import { isNextjsProject, runNextjsChecks } from '../src/presets/nextjs.js';
import { isViteProject, runViteChecks } from '../src/presets/vite.js';
import { auditProject } from '../src/audit.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envpilot-presets-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Laravel preset', () => {
  it('auto-detects Laravel via artisan or composer.json', () => {
    const dir = makeTempDir();
    expect(isLaravelProject(dir)).toBe(false);
    fs.writeFileSync(path.join(dir, 'artisan'), '#!/usr/bin/env php', 'utf8');
    expect(isLaravelProject(dir)).toBe(true);
  });

  it('catches production Laravel misconfigurations', () => {
    const env = parseEnv(
      [
        'APP_ENV=production',
        'APP_KEY=invalid',
        'APP_DEBUG=true',
        'APP_URL=http://localhost:8000',
        'DB_CONNECTION=mysql',
        'DB_PASSWORD=secret',
        'SESSION_SECURE_COOKIE=false',
        'LOG_LEVEL=debug',
        'SANCTUM_STATEFUL_DOMAINS=localhost:3000',
        'MAIL_MAILER=log',
      ].join('\n')
    );

    const findings = runLaravelChecks(env);
    const rules = findings.map((f) => f.ruleId);

    expect(rules).toContain('LARAVEL_APP_KEY_INVALID');
    expect(rules).toContain('LARAVEL_DEBUG_IN_PROD');
    expect(rules).toContain('LARAVEL_INSECURE_APP_URL');
    expect(rules).toContain('LARAVEL_WEAK_DB_PASSWORD');
    expect(rules).toContain('LARAVEL_SESSION_INSECURE');
    expect(rules).toContain('LARAVEL_LOG_LEVEL_DEBUG');
    expect(rules).toContain('LARAVEL_SANCTUM_LOCALHOST_IN_PROD');
    expect(rules).toContain('LARAVEL_MAIL_LOG_IN_PROD');
  });

  it('passes valid production Laravel config', () => {
    const validKey = 'base64:' + Buffer.alloc(32, 7).toString('base64');
    const env = parseEnv(
      [
        'APP_ENV=production',
        `APP_KEY=${validKey}`,
        'APP_DEBUG=false',
        'APP_URL=https://api.example.com',
        'DB_CONNECTION=pgsql',
        'DB_PASSWORD=9f8a7b6c5d4e3f2a1b0c9d8e',
        'SESSION_SECURE_COOKIE=true',
        'LOG_LEVEL=warning',
        'SANCTUM_STATEFUL_DOMAINS=app.example.com',
        'MAIL_MAILER=ses',
      ].join('\n')
    );

    expect(runLaravelChecks(env)).toHaveLength(0);
  });
});

describe('Next.js preset', () => {
  it('auto-detects Next.js via next.config.ts', () => {
    const dir = makeTempDir();
    expect(isNextjsProject(dir)).toBe(false);
    fs.writeFileSync(path.join(dir, 'next.config.ts'), 'export default {};', 'utf8');
    expect(isNextjsProject(dir)).toBe(true);
  });

  it('detects NEXT_PUBLIC_ secret leaks, weak NEXTAUTH_SECRET, and localhost prod URLs', () => {
    const fakeStripe = 'sk_' + 'live_' + '1234567890abcdef12345678';
    const env = parseEnv(
      [
        'NODE_ENV=production',
        'NEXT_PUBLIC_STRIPE_SECRET=abc',
        `NEXT_PUBLIC_PUBLIC_LABEL=${fakeStripe}`,
        'NEXTAUTH_SECRET=short',
        'NEXTAUTH_URL=http://localhost:3000',
        'NEXT_PUBLIC_DEBUG=true',
      ].join('\n')
    );

    const findings = runNextjsChecks(env);
    const rules = findings.map((f) => f.ruleId);

    expect(rules.filter((r) => r === 'NEXTJS_SECRET_IN_PUBLIC_VAR')).toHaveLength(2);
    expect(rules).toContain('NEXTJS_AUTH_SECRET_WEAK');
    expect(rules).toContain('NEXTJS_LOCALHOST_URL_IN_PROD');
    expect(rules).toContain('NEXTJS_DEBUG_IN_PROD');
    expect(findings.every((f) => !f.message.includes(fakeStripe))).toBe(true);
  });

  it('passes valid production Next.js config', () => {
    const env = parseEnv(
      [
        'NODE_ENV=production',
        'NEXT_PUBLIC_APP_URL=https://app.example.com',
        'NEXTAUTH_URL=https://app.example.com',
        'NEXTAUTH_SECRET=this-is-a-very-long-random-nextauth-secret-value-123456',
      ].join('\n')
    );

    expect(runNextjsChecks(env)).toHaveLength(0);
  });
});

describe('Vite preset', () => {
  it('auto-detects Vite via vite.config.ts, package.json, or VITE_* keys', () => {
    const dir = makeTempDir();
    expect(isViteProject(dir)).toBe(false);
    expect(isViteProject(dir, parseEnv('VITE_API_URL=https://api.example.com').map)).toBe(true);

    fs.writeFileSync(path.join(dir, 'vite.config.ts'), 'export default {};', 'utf8');
    expect(isViteProject(dir)).toBe(true);
  });

  it('detects VITE_* secret leaks without exposing raw values', () => {
    const fakeToken = 'sk_' + 'live_' + '1234567890abcdef12345678';
    const env = parseEnv(
      [
        'VITE_API_SECRET=fake-secret-value',
        `VITE_PUBLIC_LABEL=${fakeToken}`,
        'VITE_APP_NAME=DemoApp',
      ].join('\n')
    );

    const findings = runViteChecks(env);
    expect(findings.filter((f) => f.ruleId === 'VITE_SECRET_IN_PUBLIC_VAR')).toHaveLength(2);
    expect(findings.every((f) => !f.message.includes(fakeToken))).toBe(true);
    expect(findings.every((f) => f.maskedValue !== fakeToken)).toBe(true);
  });

  it('wires into auditProject auto-detection', () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, 'vite.config.ts'), 'export default {};', 'utf8');
    fs.writeFileSync(path.join(dir, '.env'), 'VITE_API_SECRET=fake-value\n', 'utf8');
    fs.writeFileSync(path.join(dir, '.env.example'), 'VITE_API_SECRET=\n', 'utf8');

    const report = auditProject({ cwd: dir, preset: 'auto' });
    expect(report.detectedFrameworks).toContain('vite');
    expect(report.findings.some((f) => f.ruleId === 'VITE_SECRET_IN_PUBLIC_VAR')).toBe(true);
  });
});

describe('Nuxt preset', () => {
  it.each(['ts', 'js', 'mjs'])('detects nuxt.config.%s without executing it', (ext) => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, 'nuxt.config.' + ext), 'throw new Error()');
    expect(auditProject({ cwd: dir }).detectedFrameworks).toContain('nuxt');
  });

  it.each(['dependencies', 'devDependencies'])('recognizes nuxt in %s', (field) => {
    const dir = makeTempDir();
    const pkg = path.join(dir, 'package.json');
    fs.writeFileSync(pkg, '{');
    expect(auditProject({ cwd: dir }).detectedFrameworks).not.toContain('nuxt');
    fs.writeFileSync(pkg, JSON.stringify({ [field]: { nuxt: '^3' } }));
    expect(auditProject({ cwd: dir }).detectedFrameworks).toContain('nuxt');
  });

  it('flags sensitive names and masks matching values only in public variables', () => {
    const dir = makeTempDir();
    const token = 'sk_' + 'live_' + '1234567890abcdef12345678';
    fs.writeFileSync(path.join(dir, '.env'), [
      'NUXT_PUBLIC_TOKEN=synthetic-value',
      'NUXT_PUBLIC_LABEL=' + token,
      'NUXT_PUBLIC_SITE_NAME=Demo',
      'NUXT_API_SECRET=server-only',
    ].join('\n'));

    for (const preset of ['auto', 'nuxt'] as const) {
      const report = auditProject({ cwd: dir, preset });
      const hits = report.findings.filter(f => f.ruleId === 'NUXT_SECRET_IN_PUBLIC_VAR');
      expect(hits.map(f => f.key).sort()).toEqual(['NUXT_PUBLIC_LABEL', 'NUXT_PUBLIC_TOKEN']);
      expect(hits.every(f => f.severity === 'critical' && f.maskedValue?.includes('****'))).toBe(true);
      expect(JSON.stringify(report)).not.toContain(token);
      expect(JSON.stringify(report)).not.toContain('synthetic-value');
    }
    expect(auditProject({ cwd: dir, preset: 'none' }).detectedFrameworks).not.toContain('nuxt');
  });
});
