import fs from 'node:fs';
import path from 'node:path';
import { isPlaceholderValue } from '../parser.js';
import type { EnvEntry, Finding, ParsedEnv } from '../types.js';

const WEAK_DB_PASSWORDS = new Set([
  'secret',
  'password',
  'pass',
  'root',
  '123456',
  '12345678',
  'laravel',
  'admin',
]);

/**
 * Detects whether the project or env map belongs to a Laravel application.
 */
export function isLaravelProject(cwd: string, envMap?: Record<string, EnvEntry>): boolean {
  if (fs.existsSync(path.join(cwd, 'artisan'))) {
    return true;
  }

  const composerPath = path.join(cwd, 'composer.json');
  if (fs.existsSync(composerPath)) {
    try {
      const composerRaw = fs.readFileSync(composerPath, 'utf8');
      if (composerRaw.includes('laravel/framework')) {
        return true;
      }
    } catch {
      // Ignore unreadable composer.json
    }
  }

  if (envMap && envMap.APP_KEY !== undefined && envMap.DB_CONNECTION !== undefined) {
    return true;
  }

  return false;
}

/**
 * Runs Laravel-specific environment security and configuration checks.
 */
export function runLaravelChecks(
  env: ParsedEnv,
  options?: { file?: string; forceProd?: boolean }
): Finding[] {
  const file = options?.file ?? '.env';
  const findings: Finding[] = [];
  const map = env.map;

  const appEnv = (map.APP_ENV?.value ?? '').trim().toLowerCase();
  const isProd = Boolean(options?.forceProd || appEnv === 'production' || appEnv === 'prod');

  const appKeyEntry = map.APP_KEY;
  const appKey = appKeyEntry?.value.trim() ?? '';

  if (!appKey) {
    findings.push({
      ruleId: 'LARAVEL_APP_KEY_MISSING',
      severity: isProd ? 'critical' : 'error',
      category: 'laravel',
      key: 'APP_KEY',
      file,
      line: appKeyEntry?.line,
      message: `Laravel APP_KEY is missing or empty.`,
      suggestion: `Generate an encryption key with "php artisan key:generate".`,
    });
  } else if (!isValidLaravelAppKey(appKey)) {
    findings.push({
      ruleId: 'LARAVEL_APP_KEY_INVALID',
      severity: 'error',
      category: 'laravel',
      key: 'APP_KEY',
      file,
      line: appKeyEntry?.line,
      message: `Laravel APP_KEY format is invalid (expected "base64:<32-byte-key>" or 32-character cipher key).`,
      suggestion: `Regenerate APP_KEY using "php artisan key:generate".`,
    });
  }

  const appDebug = map.APP_DEBUG;
  if (isProd && appDebug?.value.trim().toLowerCase() === 'true') {
    findings.push({
      ruleId: 'LARAVEL_DEBUG_IN_PROD',
      severity: 'critical',
      category: 'laravel',
      key: 'APP_DEBUG',
      file,
      line: appDebug.line,
      message: `APP_DEBUG=true in production exposes stack traces, environment variables, and request internals.`,
      suggestion: `Set APP_DEBUG=false in production.`,
    });
  }

  const appUrl = map.APP_URL;
  if (isProd && appUrl?.value.trim()) {
    const val = appUrl.value.trim().toLowerCase();
    if (val.startsWith('http://') || val.includes('localhost') || val.includes('127.0.0.1')) {
      findings.push({
        ruleId: 'LARAVEL_INSECURE_APP_URL',
        severity: 'error',
        category: 'laravel',
        key: 'APP_URL',
        file,
        line: appUrl.line,
        message: `APP_URL uses plain HTTP or a localhost address in production.`,
        suggestion: `Set APP_URL to your canonical https:// production domain.`,
      });
    }
  }

  const dbConnection = (map.DB_CONNECTION?.value ?? '').trim().toLowerCase();
  const dbPassword = map.DB_PASSWORD;
  if (isProd && dbConnection !== 'sqlite') {
    const passVal = dbPassword?.value.trim() ?? '';
    if (!passVal || isPlaceholderValue(passVal) || WEAK_DB_PASSWORDS.has(passVal.toLowerCase())) {
      findings.push({
        ruleId: 'LARAVEL_WEAK_DB_PASSWORD',
        severity: 'error',
        category: 'laravel',
        key: 'DB_PASSWORD',
        file,
        line: dbPassword?.line,
        message: `Production database (${dbConnection || 'default'}) has an empty, weak, or placeholder DB_PASSWORD.`,
        suggestion: `Set a strong, randomly generated DB_PASSWORD for production.`,
      });
    }
  }

  const sessionSecure = map.SESSION_SECURE_COOKIE;
  const sessionDriver = map.SESSION_DRIVER;
  if (
    isProd &&
    (sessionSecure?.value.trim().toLowerCase() === 'false' ||
      sessionDriver?.value.trim().toLowerCase() === 'array')
  ) {
    const targetEntry = sessionSecure?.value.trim().toLowerCase() === 'false' ? sessionSecure : sessionDriver;
    findings.push({
      ruleId: 'LARAVEL_SESSION_INSECURE',
      severity: 'warning',
      category: 'laravel',
      key: targetEntry?.key,
      file,
      line: targetEntry?.line,
      message: `Session configuration is unsafe for production (SESSION_SECURE_COOKIE=false or SESSION_DRIVER=array).`,
      suggestion: `Set SESSION_SECURE_COOKIE=true and use a persistent SESSION_DRIVER (redis, database, or cookie).`,
    });
  }

  const logLevel = map.LOG_LEVEL;
  if (isProd && logLevel?.value.trim().toLowerCase() === 'debug') {
    findings.push({
      ruleId: 'LARAVEL_LOG_LEVEL_DEBUG',
      severity: 'warning',
      category: 'laravel',
      key: 'LOG_LEVEL',
      file,
      line: logLevel.line,
      message: `LOG_LEVEL=debug in production can bloat logs and risk logging sensitive payload data.`,
      suggestion: `Set LOG_LEVEL=warning or LOG_LEVEL=error in production.`,
    });
  }

  const sanctumDomains = map.SANCTUM_STATEFUL_DOMAINS;
  if (
    isProd &&
    sanctumDomains?.value &&
    /(?:localhost|127\.0\.0\.1)/i.test(sanctumDomains.value)
  ) {
    findings.push({
      ruleId: 'LARAVEL_SANCTUM_LOCALHOST_IN_PROD',
      severity: 'error',
      category: 'laravel',
      key: 'SANCTUM_STATEFUL_DOMAINS',
      file,
      line: sanctumDomains.line,
      message: `SANCTUM_STATEFUL_DOMAINS includes localhost or 127.0.0.1 in production.`,
      suggestion: `Restrict SANCTUM_STATEFUL_DOMAINS to your production frontend domains.`,
    });
  }

  const mailMailer = map.MAIL_MAILER;
  if (
    isProd &&
    mailMailer?.value &&
    ['log', 'array'].includes(mailMailer.value.trim().toLowerCase())
  ) {
    findings.push({
      ruleId: 'LARAVEL_MAIL_LOG_IN_PROD',
      severity: 'warning',
      category: 'laravel',
      key: 'MAIL_MAILER',
      file,
      line: mailMailer.line,
      message: `MAIL_MAILER=${mailMailer.value.trim()} in production will not deliver real emails.`,
      suggestion: `Configure a transactional mailer (smtp, ses, postmark, resend) in production.`,
    });
  }

  return findings;
}

function isValidLaravelAppKey(value: string): boolean {
  if (isPlaceholderValue(value)) {
    return false;
  }

  if (value.startsWith('base64:')) {
    const b64 = value.slice(7);
    if (!/^[A-Za-z0-9+/=]+$/.test(b64)) {
      return false;
    }
    const decoded = Buffer.from(b64, 'base64');
    return decoded.length === 32 || decoded.length === 16;
  }

  return value.length === 32;
}
