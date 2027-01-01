import fs from 'node:fs';
import path from 'node:path';
import { maskSecret } from '../parser.js';
import { matchesSecretPattern } from '../secrets.js';
import type { EnvEntry, Finding, ParsedEnv } from '../types.js';

const SENSITIVE_PUBLIC_NAME_RE =
  /(SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|SERVICE_ROLE|DATABASE_URL|DB_PASS|JWT|API_SECRET|ACCESS_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY)/i;

const NUXT_CONFIG_FILES = ['nuxt.config.ts', 'nuxt.config.js', 'nuxt.config.mjs'];

/**
 * Detects whether the project or env map belongs to a Nuxt application.
 */
export function isNuxtProject(cwd: string, envMap?: Record<string, EnvEntry>): boolean {
  for (const cfg of NUXT_CONFIG_FILES) {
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
      if (pkg.dependencies?.nuxt || pkg.devDependencies?.nuxt) {
        return true;
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  if (envMap) {
    for (const key of Object.keys(envMap)) {
      if (key.startsWith('NUXT_PUBLIC_')) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Runs Nuxt-specific security checks on client bundle exposure.
 */
export function runNuxtChecks(env: ParsedEnv, options?: { file?: string }): Finding[] {
  const file = options?.file ?? '.env';
  const findings: Finding[] = [];

  for (const entry of env.entries) {
    if (!entry.key.startsWith('NUXT_PUBLIC_')) {
      continue;
    }

    const secretHit = matchesSecretPattern(entry.value);
    const hasSensitiveName = SENSITIVE_PUBLIC_NAME_RE.test(entry.key);

    if (hasSensitiveName || secretHit) {
      const reason = secretHit
        ? `contains a ${secretHit.pattern.name} (${maskSecret(secretHit.match)})`
        : `has a sensitive variable name`;

      findings.push({
        ruleId: 'NUXT_SECRET_IN_PUBLIC_VAR',
        severity: 'critical',
        category: 'nuxt',
        key: entry.key,
        file,
        line: entry.line,
        maskedValue: entry.value ? maskSecret(entry.value) : undefined,
        message: `Client-exposed variable "${entry.key}" ${reason}. Nuxt public runtime configuration is visible in the browser.`,
        suggestion: `Move this value to private runtimeConfig and access it only on the server.`,
      });
    }
  }

  return findings;
}
