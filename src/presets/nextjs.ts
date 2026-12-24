import fs from 'node:fs';
import path from 'node:path';
import { isPlaceholderValue, maskSecret } from '../parser.js';
import { matchesSecretPattern } from '../secrets.js';
import type { EnvEntry, Finding, ParsedEnv } from '../types.js';

const SENSITIVE_PUBLIC_NAME_RE =
  /(SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|SERVICE_ROLE|DATABASE_URL|DB_PASS|JWT|API_SECRET|ACCESS_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY)/i;

const NEXT_CONFIG_FILES = [
  'next.config.js',
  'next.config.mjs',
  'next.config.ts',
  'next.config.cjs',
];

const URL_KEYS_FOR_PROD = [
  'NEXTAUTH_URL',
  'AUTH_URL',
  'NEXT_PUBLIC_APP_URL',
  'NEXT_PUBLIC_SITE_URL',
  'NEXT_PUBLIC_API_URL',
];

/**
 * Detects whether the project or env map belongs to a Next.js application.
 */
export function isNextjsProject(cwd: string, envMap?: Record<string, EnvEntry>): boolean {
  for (const cfg of NEXT_CONFIG_FILES) {
    if (fs.existsSync(path.join(cwd, cfg))) {
      return true;
    }
  }

  const pkgPath = path.join(cwd, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      if (pkg.dependencies?.next || pkg.devDependencies?.next) {
        return true;
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  if (envMap) {
    for (const key of Object.keys(envMap)) {
      if (key.startsWith('NEXT_PUBLIC_') || key === 'NEXTAUTH_SECRET' || key === 'NEXTAUTH_URL') {
        return true;
      }
    }
  }

  return false;
}

/**
 * Runs Next.js-specific security checks on client bundle exposure and auth configuration.
 */
export function runNextjsChecks(
  env: ParsedEnv,
  options?: { file?: string; forceProd?: boolean }
): Finding[] {
  const file = options?.file ?? '.env';
  const findings: Finding[] = [];
  const map = env.map;

  const nodeEnv = (map.NODE_ENV?.value ?? '').trim().toLowerCase();
  const isProd = Boolean(options?.forceProd || nodeEnv === 'production');

  for (const entry of env.entries) {
    if (!entry.key.startsWith('NEXT_PUBLIC_')) {
      continue;
    }

    const secretHit = matchesSecretPattern(entry.value);
    const hasSensitiveName = SENSITIVE_PUBLIC_NAME_RE.test(entry.key);

    if (hasSensitiveName || secretHit) {
      const reason = secretHit
        ? `contains a ${secretHit.pattern.name} (${maskSecret(secretHit.match)})`
        : `has a sensitive variable name`;

      findings.push({
        ruleId: 'NEXTJS_SECRET_IN_PUBLIC_VAR',
        severity: 'critical',
        category: 'nextjs',
        key: entry.key,
        file,
        line: entry.line,
        maskedValue: entry.value ? maskSecret(entry.value) : undefined,
        message: `Client-exposed variable "${entry.key}" ${reason}. Any NEXT_PUBLIC_* variable is inlined into browser JavaScript bundles.`,
        suggestion: `Rename ${entry.key} without the NEXT_PUBLIC_ prefix and access it strictly in server-side code/API routes.`,
      });
    }
  }

  const authSecretEntry = map.NEXTAUTH_SECRET ?? map.AUTH_SECRET;
  const authUrlEntry = map.NEXTAUTH_URL ?? map.AUTH_URL;
  if (authSecretEntry) {
    const val = authSecretEntry.value.trim();
    if (!val || val.length < 32 || isPlaceholderValue(val)) {
      findings.push({
        ruleId: 'NEXTJS_AUTH_SECRET_WEAK',
        severity: isProd ? 'critical' : 'warning',
        category: 'nextjs',
        key: authSecretEntry.key,
        file,
        line: authSecretEntry.line,
        message: `${authSecretEntry.key} is empty, a placeholder, or shorter than 32 characters.`,
        suggestion: `Generate a strong random secret (e.g. "openssl rand -base64 32") for ${authSecretEntry.key}.`,
      });
    }
  } else if (authUrlEntry) {
    findings.push({
      ruleId: 'NEXTJS_AUTH_SECRET_WEAK',
      severity: isProd ? 'critical' : 'warning',
      category: 'nextjs',
      key: authUrlEntry.key === 'NEXTAUTH_URL' ? 'NEXTAUTH_SECRET' : 'AUTH_SECRET',
      file,
      line: authUrlEntry.line,
      message: `${authUrlEntry.key} is configured without a corresponding NEXTAUTH_SECRET or AUTH_SECRET.`,
      suggestion: `Set a strong 32+ character NEXTAUTH_SECRET or AUTH_SECRET.`,
    });
  }

  if (isProd) {
    for (const urlKey of URL_KEYS_FOR_PROD) {
      const entry = map[urlKey];
      if (entry?.value && /(?:localhost|127\.0\.0\.1)/i.test(entry.value)) {
        findings.push({
          ruleId: 'NEXTJS_LOCALHOST_URL_IN_PROD',
          severity: 'error',
          category: 'nextjs',
          key: urlKey,
          file,
          line: entry.line,
          message: `${urlKey} points to localhost/127.0.0.1 while running in production mode.`,
          suggestion: `Update ${urlKey} to your canonical production https:// URL.`,
        });
      }
    }

    const publicDebug = map.NEXT_PUBLIC_DEBUG;
    if (publicDebug?.value.trim().toLowerCase() === 'true') {
      findings.push({
        ruleId: 'NEXTJS_DEBUG_IN_PROD',
        severity: 'warning',
        category: 'nextjs',
        key: 'NEXT_PUBLIC_DEBUG',
        file,
        line: publicDebug.line,
        message: `NEXT_PUBLIC_DEBUG=true enables client-side debug output in production.`,
        suggestion: `Remove NEXT_PUBLIC_DEBUG or set it to false in production.`,
      });
    }

    const debugVar = map.DEBUG;
    if (debugVar?.value.trim() === '*') {
      findings.push({
        ruleId: 'NEXTJS_DEBUG_IN_PROD',
        severity: 'warning',
        category: 'nextjs',
        key: 'DEBUG',
        file,
        line: debugVar.line,
        message: `DEBUG=* in production can flood logs and leak internal diagnostics.`,
        suggestion: `Unset DEBUG or scope it cleanly in production.`,
      });
    }
  }

  return findings;
}
