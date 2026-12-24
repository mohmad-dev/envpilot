import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseEnv } from '../src/parser.js';
import {
  checkGitignore,
  matchesSecretPattern,
  scanDirectorySecrets,
  scanEnvSecrets,
} from '../src/secrets.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envpilot-secrets-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('secret detection and masking', () => {
  it('detects provider token formats and avoids false positives on localhost DB URLs', () => {
    const fakeAws = 'AKIA' + '9988776655443322';
    const fakeStripe = 'sk_' + 'live_' + '1234567890abcdef12345678';
    const fakeGh = 'ghp' + '_' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123456';
    const fakeSlack = 'xoxb' + '-1234567890-1234567890-abcdefghijklmnop';
    const fakeOpenAi = 'sk-' + 'proj-' + 'abcdefghijklmnopqrstuvwxyz123456';
    const fakeAnthropic = 'sk-' + 'ant-' + 'api03-abcdefghijklmnopqrstuvwxyz1234';
    const fakeSendgrid = 'SG.' + 'abcdefghijklmnopqr.' + '1234567890abcdefghij';

    expect(matchesSecretPattern(fakeAws)?.pattern.id).toBe('AWS_ACCESS_KEY');
    expect(matchesSecretPattern(fakeStripe)?.pattern.id).toBe('STRIPE_LIVE_KEY');
    expect(matchesSecretPattern(fakeGh)?.pattern.id).toBe('GITHUB_TOKEN');
    expect(matchesSecretPattern(fakeSlack)?.pattern.id).toBe('SLACK_TOKEN');
    expect(matchesSecretPattern(fakeOpenAi)?.pattern.id).toBe('OPENAI_KEY');
    expect(matchesSecretPattern(fakeAnthropic)?.pattern.id).toBe('ANTHROPIC_KEY');
    expect(matchesSecretPattern(fakeSendgrid)?.pattern.id).toBe('SENDGRID_KEY');

    expect(
      matchesSecretPattern('postgres://postgres:password@localhost:5432/mydb')
    ).toBeNull();
    expect(
      matchesSecretPattern('postgres://appuser:' + 'Sup3rS3cr3tPass!' + '@db.prod.example.com:5432/mydb')?.pattern
        .id
    ).toBe('DB_URL_WITH_CREDENTIALS');
  });

  it('flags secrets in .env.example as critical and masks the value in output', () => {
    const fakeStripe = 'sk_' + 'live_' + '99887766554433221100aabb';
    const parsed = parseEnv(`STRIPE_SECRET=${fakeStripe}\n`);
    const findings = scanEnvSecrets(parsed, { isExampleFile: true });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('SECRET_IN_EXAMPLE_FILE');
    expect(findings[0]?.severity).toBe('critical');
    expect(findings[0]?.message).not.toContain(fakeStripe);
    expect(findings[0]?.maskedValue).toBe('sk_l****bb');
  });

  it('flags live Stripe key in local .env as warning', () => {
    const fakeStripe = 'sk_' + 'live_' + '99887766554433221100aabb';
    const parsed = parseEnv(`APP_ENV=local\nSTRIPE_SECRET=${fakeStripe}\n`);
    const findings = scanEnvSecrets(parsed, { isExampleFile: false });

    expect(findings.some((f) => f.ruleId === 'LIVE_SECRET_IN_LOCAL_ENV')).toBe(true);
    expect(findings[0]?.message).not.toContain(fakeStripe);
  });

  it('scans source files for hardcoded secrets while ignoring .env and node_modules', () => {
    const dir = makeTempDir();
    const fakeAws = 'AKIA' + '1234567890ABCDEF';
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'node_modules', 'pkg'), { recursive: true });

    fs.writeFileSync(path.join(dir, '.env'), `AWS_KEY=${fakeAws}\n`, 'utf8');
    fs.writeFileSync(
      path.join(dir, 'node_modules', 'pkg', 'index.js'),
      `const k = "${fakeAws}";\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'config.ts'),
      `export const awsKey = "${fakeAws}";\n`,
      'utf8'
    );

    const findings = scanDirectorySecrets(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('HARDCODED_SECRET');
    expect(findings[0]?.file).toBe('src/config.ts');
    expect(findings[0]?.line).toBe(1);
    expect(findings[0]?.message).not.toContain(fakeAws);
  });

  it('verifies .gitignore covers .env', () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, '.env'), 'APP_ENV=local\n', 'utf8');
    expect(checkGitignore(dir)[0]?.ruleId).toBe('GITIGNORE_MISSING');

    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n', 'utf8');
    expect(checkGitignore(dir)[0]?.ruleId).toBe('ENV_NOT_GITIGNORED');

    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n.env\n', 'utf8');
    expect(checkGitignore(dir)).toHaveLength(0);
  });
});
