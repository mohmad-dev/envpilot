import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditProject } from '../src/audit.js';
import { formatReport } from '../src/formatters.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envpilot-e2e-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('auditProject, formatters, and usage scan', () => {
  it('audits a full-stack Laravel + Next.js project with usage and SARIF output', () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, 'artisan'), '', 'utf8');
    fs.writeFileSync(path.join(dir, 'next.config.mjs'), 'export default {};', 'utf8');
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n', 'utf8');

    const validKey = 'base64:' + Buffer.alloc(32, 3).toString('base64');
    fs.writeFileSync(
      path.join(dir, '.env'),
      [
        'APP_ENV=local',
        `APP_KEY=${validKey}`,
        'APP_DEBUG=true',
        'DB_CONNECTION=mysql',
        'NEXT_PUBLIC_APP_NAME=EnvPilotApp',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, '.env.example'),
      [
        'APP_ENV=local',
        'APP_KEY=',
        'APP_DEBUG=true',
        'DB_CONNECTION=mysql',
        'NEXT_PUBLIC_APP_NAME=EnvPilotApp',
      ].join('\n'),
      'utf8'
    );

    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'src', 'mailer.ts'),
      'export const apiKey = process.env.RESEND_API_KEY;\n',
      'utf8'
    );

    const report = auditProject({ cwd: dir, checkUsage: true });

    expect(report.detectedFrameworks).toEqual(['laravel', 'nextjs']);
    expect(report.usage?.missingInEnv).toContain('RESEND_API_KEY');
    expect(report.usage?.missingInExample).toContain('RESEND_API_KEY');
    expect(report.findings.some((f) => f.ruleId === 'CODE_ENV_MISSING_IN_ENV')).toBe(true);
    expect(report.passed).toBe(false);

    const sarifRaw = formatReport(report, 'sarif');
    const sarif = JSON.parse(sarifRaw) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('EnvPilot');
    expect(sarif.runs[0]?.results.length).toBeGreaterThan(0);

    const pretty = formatReport(report, 'pretty', { color: false });
    expect(pretty).toContain('EnvPilot v1.0.0');
    expect(pretty).toContain('CODE_ENV_MISSING_IN_ENV');
  });

  it('passes cleanly when built CLI runs --version and init on a clean project', () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n', 'utf8');
    fs.writeFileSync(path.join(dir, '.env'), 'PORT=3000\nSECRET_TOKEN=top-secret-9911\n', 'utf8');

    const cliDist = path.resolve(process.cwd(), 'dist', 'cli.js');
    if (!fs.existsSync(cliDist)) {
      return;
    }

    const ver = execFileSync(process.execPath, [cliDist, '--version'], { encoding: 'utf8' }).trim();
    expect(ver).toBe('1.0.0');

    execFileSync(process.execPath, [cliDist, 'init', dir], { encoding: 'utf8' });
    const generated = fs.readFileSync(path.join(dir, '.env.example'), 'utf8');
    expect(generated).toContain('PORT=3000');
    expect(generated).toContain('SECRET_TOKEN=');
    expect(generated).not.toContain('top-secret-9911');
  });
});
