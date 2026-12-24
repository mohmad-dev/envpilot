import fs from 'node:fs';
import path from 'node:path';
import { isPlaceholderValue, maskSecret } from './parser.js';
import type { Finding, ParsedEnv, Severity } from './types.js';

export interface SecretPattern {
  id: string;
  name: string;
  severity: Severity;
  regex: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'AWS_ACCESS_KEY',
    name: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: 'STRIPE_LIVE_KEY',
    name: 'Stripe Live Secret/Restricted Key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/,
  },
  {
    id: 'STRIPE_WEBHOOK_SECRET',
    name: 'Stripe Webhook Secret',
    severity: 'critical',
    regex: /\bwhsec_[0-9a-zA-Z]{16,}\b/,
  },
  {
    id: 'GITHUB_TOKEN',
    name: 'GitHub Personal/App Token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  },
  {
    id: 'GITHUB_FINE_GRAINED_TOKEN',
    name: 'GitHub Fine-Grained Token',
    severity: 'critical',
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  },
  {
    id: 'SLACK_TOKEN',
    name: 'Slack Token',
    severity: 'critical',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    id: 'ANTHROPIC_KEY',
    name: 'Anthropic API Key',
    severity: 'critical',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'OPENAI_KEY',
    name: 'OpenAI API Key',
    severity: 'critical',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'GOOGLE_API_KEY',
    name: 'Google API Key',
    severity: 'critical',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    id: 'SENDGRID_KEY',
    name: 'SendGrid API Key',
    severity: 'critical',
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
  },
  {
    id: 'PRIVATE_KEY_BLOCK',
    name: 'PEM Private Key',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
  },
  {
    id: 'DB_URL_WITH_CREDENTIALS',
    name: 'Database Connection URL with Embedded Password',
    severity: 'critical',
    regex: /(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s"']+:([^@\s"']+)@([^\s"']+)/i,
  },
];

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

const SCANNABLE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.php',
  '.json',
  '.yml',
  '.yaml',
  '.toml',
  '.ini',
  '.conf',
  '.sh',
  '.md',
]);

const LOCAL_HOST_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|mysql|postgres|redis)(?::\d+)?(?:\/|$)/i;
const WEAK_PLACEHOLDER_PASSWORDS = new Set([
  'password',
  'pass',
  'secret',
  'root',
  'changeme',
  'change_me',
  'example',
  'dummy',
  'placeholder',
  '123456',
  'postgres',
  'mysql',
  'laravel',
]);

/**
 * Returns the first matching secret pattern for a text value, avoiding false positives on local/placeholder DB URLs.
 */
export function matchesSecretPattern(
  text: string
): { pattern: SecretPattern; match: string } | null {
  if (!text || isPlaceholderValue(text)) {
    return null;
  }

  for (const pattern of SECRET_PATTERNS) {
    const m = text.match(pattern.regex);
    if (!m) {
      continue;
    }

    if (pattern.id === 'DB_URL_WITH_CREDENTIALS') {
      const password = m[1] ?? '';
      const host = m[2] ?? '';
      if (
        isPlaceholderValue(password) ||
        WEAK_PLACEHOLDER_PASSWORDS.has(password.toLowerCase()) ||
        LOCAL_HOST_RE.test(host)
      ) {
        continue;
      }
    }

    return { pattern, match: m[0] };
  }

  return null;
}

/**
 * Scans a parsed `.env` or `.env.example` for leaked secrets or unsafe local live credentials.
 */
export function scanEnvSecrets(
  parsed: ParsedEnv,
  options?: { file?: string; isExampleFile?: boolean }
): Finding[] {
  const file = options?.file ?? (options?.isExampleFile ? '.env.example' : '.env');
  const isExampleFile = options?.isExampleFile ?? false;
  const findings: Finding[] = [];

  const envName = (parsed.map.APP_ENV?.value ?? parsed.map.NODE_ENV?.value ?? '').toLowerCase();
  const isLocalEnv = envName === 'local' || envName === 'development' || envName === 'dev';

  for (const entry of parsed.entries) {
    if (!entry.value.trim()) {
      continue;
    }

    const hit = matchesSecretPattern(entry.value);
    if (!hit) {
      continue;
    }

    const masked = maskSecret(hit.match);

    if (isExampleFile) {
      findings.push({
        ruleId: 'SECRET_IN_EXAMPLE_FILE',
        severity: 'critical',
        category: 'secret',
        key: entry.key,
        file,
        line: entry.line,
        maskedValue: masked,
        message: `${hit.pattern.name} detected in ${file} for key "${entry.key}" (${masked}). Example files are committed to git and must never contain real credentials.`,
        suggestion: `Remove the credential from ${file}, replace it with an empty value or placeholder, and rotate the exposed ${hit.pattern.name}.`,
      });
      continue;
    }

    if (isLocalEnv && (hit.pattern.id === 'STRIPE_LIVE_KEY' || hit.pattern.id === 'AWS_ACCESS_KEY')) {
      findings.push({
        ruleId: 'LIVE_SECRET_IN_LOCAL_ENV',
        severity: 'warning',
        category: 'secret',
        key: entry.key,
        file,
        line: entry.line,
        maskedValue: masked,
        message: `Live ${hit.pattern.name} (${masked}) detected in ${file} while environment is "${envName}".`,
        suggestion: `Use sandbox/test credentials in local development instead of live production keys.`,
      });
    }

    if (hit.pattern.id === 'PRIVATE_KEY_BLOCK') {
      findings.push({
        ruleId: 'PRIVATE_KEY_INLINE',
        severity: 'warning',
        category: 'secret',
        key: entry.key,
        file,
        line: entry.line,
        maskedValue: masked,
        message: `Inline PEM private key detected in ${file} for "${entry.key}".`,
        suggestion: `Prefer loading private keys from a mounted secret path or KMS rather than inline .env variables where possible.`,
      });
    }
  }

  return findings;
}

/**
 * Recursively scans project source and config files for hardcoded secrets.
 */
export function scanDirectorySecrets(
  cwd: string,
  options?: { maxFileSizeBytes?: number }
): Finding[] {
  const maxBytes = options?.maxFileSizeBytes ?? 512 * 1024;
  const findings: Finding[] = [];
  const resolvedRoot = path.resolve(cwd);

  if (!fs.existsSync(resolvedRoot)) {
    return findings;
  }

  walkFiles(resolvedRoot, resolvedRoot, maxBytes, (relPath, fullPath) => {
    const base = path.basename(fullPath);
    if (base === '.env' || (base.startsWith('.env.') && base !== '.env.example' && base !== '.env.template')) {
      return;
    }

    const ext = path.extname(base).toLowerCase();
    if (!SCANNABLE_EXTENSIONS.has(ext) && base !== '.env.example' && base !== '.env.template') {
      return;
    }

    let content: string;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch {
      return;
    }

    const lines = content.replace(/\r\n?/g, '\n').split('\n');
    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineText = lines[idx] ?? '';
      if (!lineText.trim()) {
        continue;
      }

      const hit = matchesSecretPattern(lineText);
      if (!hit) {
        continue;
      }

      const masked = maskSecret(hit.match);
      findings.push({
        ruleId: 'HARDCODED_SECRET',
        severity: 'critical',
        category: 'secret',
        file: relPath,
        line: idx + 1,
        maskedValue: masked,
        message: `Hardcoded ${hit.pattern.name} (${masked}) found in ${relPath}:${idx + 1}.`,
        suggestion: `Move this credential to environment variables, reference it via process.env / env(), and rotate the secret.`,
      });
    }
  });

  return findings;
}

/**
 * Verifies `.gitignore` protects `.env` files from accidental git commits.
 */
export function checkGitignore(cwd: string): Finding[] {
  const resolvedRoot = path.resolve(cwd);
  const gitignorePath = path.join(resolvedRoot, '.gitignore');
  const envExists = fs.existsSync(path.join(resolvedRoot, '.env'));

  if (!fs.existsSync(gitignorePath)) {
    if (!envExists) {
      return [];
    }
    return [
      {
        ruleId: 'GITIGNORE_MISSING',
        severity: 'warning',
        category: 'gitignore',
        file: '.gitignore',
        message: `No .gitignore file found while .env exists in project root.`,
        suggestion: `Create a .gitignore file and include ".env" and ".env.*.local" (keep ".env.example" tracked).`,
      },
    ];
  }

  let content = '';
  try {
    content = fs.readFileSync(gitignorePath, 'utf8');
  } catch {
    return [];
  }

  const rules = content
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'));

  let ignoresEnv = false;
  for (const rule of rules) {
    if (rule === '!.env') {
      ignoresEnv = false;
      continue;
    }
    const normalized = rule.replace(/^\//, '');
    if (
      normalized === '.env' ||
      normalized === '.env*' ||
      normalized === '.env.*' ||
      normalized === '*.env'
    ) {
      ignoresEnv = true;
    }
  }

  if (!ignoresEnv) {
    return [
      {
        ruleId: 'ENV_NOT_GITIGNORED',
        severity: 'critical',
        category: 'gitignore',
        file: '.gitignore',
        message: `.gitignore does not ignore ".env" — local secrets are at risk of being committed.`,
        suggestion: `Add ".env" and ".env.local" to .gitignore immediately.`,
      },
    ];
  }

  return [];
}

function walkFiles(
  rootDir: string,
  currentDir: string,
  maxBytes: number,
  onFile: (relPath: string, fullPath: string) => void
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
      walkFiles(rootDir, path.join(currentDir, entry.name), maxBytes, onFile);
      continue;
    }

    if (!entry.isFile()) {
      continue;
    }

    const fullPath = path.join(currentDir, entry.name);
    try {
      const stat = fs.statSync(fullPath);
      if (stat.size > maxBytes) {
        continue;
      }
    } catch {
      continue;
    }

    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
    onFile(relPath, fullPath);
  }
}
