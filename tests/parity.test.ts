import { describe, expect, it } from 'vitest';
import { checkParity, diffEnvs, generateExampleFromEnv } from '../src/parity.js';
import { parseEnv } from '../src/parser.js';

describe('checkParity', () => {
  it('detects missing, undocumented, empty, placeholder, and duplicate keys', () => {
    const example = parseEnv(
      [
        'APP_NAME=MyApp',
        'STRIPE_SECRET=your_stripe_secret',
        'REQUIRED_API_KEY=example_key',
        'OPTIONAL_FLAG=',
      ].join('\n')
    );

    const env = parseEnv(
      [
        'APP_NAME=MyApp',
        'APP_NAME=MyAppProd',
        'STRIPE_SECRET=changeme',
        'OPTIONAL_FLAG=',
        'EXTRA_LOCAL_VAR=1',
      ].join('\n')
    );

    const findings = checkParity(env, example);
    const rules = findings.map((f) => f.ruleId);

    expect(rules).toContain('ENV_DUPLICATE_KEY');
    expect(rules).toContain('ENV_MISSING_KEY');
    expect(rules).toContain('ENV_PLACEHOLDER_VALUE');
    expect(rules).toContain('ENV_UNDOCUMENTED_KEY');
    expect(rules).toContain('ENV_EMPTY_VALUE');

    const missing = findings.find((f) => f.ruleId === 'ENV_MISSING_KEY');
    expect(missing?.key).toBe('REQUIRED_API_KEY');
    expect(missing?.severity).toBe('error');
  });

  it('passes cleanly when env and example match with real values', () => {
    const example = parseEnv('APP_NAME=MyApp\nPORT=3000\nAPI_KEY=');
    const env = parseEnv('APP_NAME=MyApp\nPORT=3000\nAPI_KEY=real-random-token-9481');

    const findings = checkParity(env, example);
    expect(findings).toHaveLength(0);
  });
});

describe('diffEnvs', () => {
  it('computes drift categories without exposing values', () => {
    const envA = parseEnv('SHARED=1\nDRIFT=alpha\nEMPTY_MISMATCH=\nONLY_A=yes');
    const envB = parseEnv('SHARED=1\nDRIFT=beta\nEMPTY_MISMATCH=set\nONLY_B=yes');

    const diff = diffEnvs(envA, envB);

    expect(diff.identical).toEqual(['SHARED']);
    expect(diff.valueDiff).toEqual(['DRIFT']);
    expect(diff.emptyMismatch).toEqual([{ key: 'EMPTY_MISMATCH', aEmpty: true, bEmpty: false }]);
    expect(diff.onlyInA).toEqual(['ONLY_A']);
    expect(diff.onlyInB).toEqual(['ONLY_B']);
  });
});

describe('generateExampleFromEnv', () => {
  it('redacts secrets and database credentials while keeping safe defaults', () => {
    const fakeStripe = 'sk_' + 'live_' + '1234567890abcdef12345678';
    const env = parseEnv(
      [
        'APP_ENV=local',
        'PORT=3000',
        `STRIPE_KEY=${fakeStripe}`,
        'DATABASE_URL=' + 'postgres://admin:' + 'RealPass99' + '@prod.db.internal:5432/app',
        'JWT_SECRET=super-secret-value-1234567890',
      ].join('\n')
    );

    const generated = generateExampleFromEnv(env);
    expect(generated).toContain('APP_ENV=local');
    expect(generated).toContain('PORT=3000');
    expect(generated).toContain('STRIPE_KEY=');
    expect(generated).not.toContain(fakeStripe);
    expect(generated).not.toContain('RealPass99');
    expect(generated).not.toContain('super-secret-value-1234567890');
    expect(generated).toContain('DATABASE_URL=postgres://user:password@localhost:5432/app_db');
  });
});
