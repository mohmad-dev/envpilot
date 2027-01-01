#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditProject } from './audit.js';
import { ENVPILOT_VERSION, formatDiff, formatReport } from './formatters.js';
import { diffEnvs, generateExampleFromEnv } from './parity.js';
import { parseEnv } from './parser.js';
import { scanDirectorySecrets } from './secrets.js';
import type { AuditReport, FrameworkPreset } from './types.js';

function printHelp(): void {
  console.log(`EnvPilot v${ENVPILOT_VERSION} — .env auditor, secret detector, env drift & Laravel/Next.js validator

Usage:
  envpilot [check] [dir] [options]    Audit .env, .env.example, .gitignore, and framework presets
  envpilot diff <fileA> <fileB>       Compare two .env files for key/empty/value drift (secrets redacted)
  envpilot scan [dir] [options]       Scan source files recursively for hardcoded secrets
  envpilot init [dir] [options]       Generate a sanitized .env.example from .env

Options:
  --env <path>         Path to env file (default: .env)
  --example <path>     Path to example file (default: .env.example)
  --preset <name>      auto | laravel | nextjs | vite | nuxt | both | none (default: auto)
  --prod               Enforce production security checks regardless of APP_ENV/NODE_ENV
  --format <fmt>       pretty | json | sarif (default: pretty)
  --strict             Treat warnings as failures (exit code 1)
  --usage              Check code process.env / env() references against .env & .env.example
  --scan-code          Also scan source files for hardcoded secrets during check
  --out <path>         Output file path for init (default: .env.example)
  --stdout             Print init output to stdout instead of writing a file
  --force              Overwrite existing .env.example when running init
  --no-color           Disable ANSI colors
  -h, --help           Show this help
  -v, --version        Show version
`);
}

interface ParsedArgs {
  command: 'check' | 'diff' | 'scan' | 'init';
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--no-color') {
      flags['no-color'] = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (
          ['env', 'example', 'preset', 'format', 'out'].includes(key) &&
          next !== undefined &&
          !next.startsWith('-')
        ) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
      continue;
    }
    if (arg === '-h') {
      flags.help = true;
      continue;
    }
    if (arg === '-v') {
      flags.version = true;
      continue;
    }
    positionals.push(arg);
  }

  const first = positionals[0];
  let command: ParsedArgs['command'] = 'check';
  let rest = positionals;

  if (first === 'check' || first === 'diff' || first === 'scan' || first === 'init') {
    command = first;
    rest = positionals.slice(1);
  }

  return { command, positionals: rest, flags };
}

function main(): void {
  const args = parseCliArgs(process.argv.slice(2));

  if (args.flags.help) {
    printHelp();
    process.exit(0);
  }

  if (args.flags.version) {
    console.log(ENVPILOT_VERSION);
    process.exit(0);
  }

  const color = !args.flags['no-color'] && Boolean(process.stdout.isTTY);
  const rawFormat = typeof args.flags.format === 'string' ? args.flags.format : 'pretty';
  if (!['pretty', 'json', 'sarif'].includes(rawFormat)) {
    console.error(`Unsupported format: ${rawFormat}. Use pretty, json, or sarif.`);
    process.exit(2);
  }
  const format = rawFormat as 'pretty' | 'json' | 'sarif';

  if (args.command === 'diff') {
    const fileA = args.positionals[0];
    const fileB = args.positionals[1];
    if (!fileA || !fileB) {
      console.error('Usage: envpilot diff <fileA> <fileB> [--format pretty|json]');
      process.exit(2);
    }

    const absA = path.resolve(fileA);
    const absB = path.resolve(fileB);
    if (!fs.existsSync(absA) || !fs.existsSync(absB)) {
      console.error(`Both files must exist: ${fileA}, ${fileB}`);
      process.exit(2);
    }

    const envA = parseEnv(fs.readFileSync(absA, 'utf8'));
    const envB = parseEnv(fs.readFileSync(absB, 'utf8'));
    const diff = diffEnvs(envA, envB);
    const diffFmt = format === 'json' ? 'json' : 'pretty';
    console.log(formatDiff(diff, fileA, fileB, diffFmt, { color }));
    const hasDrift =
      diff.onlyInA.length > 0 || diff.onlyInB.length > 0 || diff.emptyMismatch.length > 0;
    process.exit(hasDrift && args.flags.strict ? 1 : 0);
  }

  if (args.command === 'scan') {
    const dir = path.resolve(args.positionals[0] ?? process.cwd());
    const findings = scanDirectorySecrets(dir);
    const summary = {
      critical: findings.filter((f) => f.severity === 'critical').length,
      error: findings.filter((f) => f.severity === 'error').length,
      warning: findings.filter((f) => f.severity === 'warning').length,
      info: findings.filter((f) => f.severity === 'info').length,
      total: findings.length,
    };
    const report: AuditReport = {
      cwd: dir,
      envFile: '.env',
      exampleFile: '.env.example',
      detectedFrameworks: [],
      findings,
      summary,
      score: Math.max(0, 100 - summary.critical * 25 - summary.error * 12 - summary.warning * 4),
      passed: summary.critical === 0 && summary.error === 0,
    };
    console.log(formatReport(report, format, { color }));
    process.exit(report.passed ? 0 : 1);
  }

  if (args.command === 'init') {
    const dir = path.resolve(args.positionals[0] ?? process.cwd());
    const envPath =
      typeof args.flags.env === 'string'
        ? path.resolve(dir, args.flags.env)
        : path.join(dir, '.env');
    if (!fs.existsSync(envPath)) {
      console.error(`Source env file not found: ${envPath}`);
      process.exit(2);
    }

    const parsed = parseEnv(fs.readFileSync(envPath, 'utf8'));
    const output = generateExampleFromEnv(parsed);

    if (args.flags.stdout) {
      process.stdout.write(output);
      process.exit(0);
    }

    const outPath =
      typeof args.flags.out === 'string'
        ? path.resolve(dir, args.flags.out)
        : path.join(dir, '.env.example');

    if (fs.existsSync(outPath) && !args.flags.force) {
      console.error(`Target already exists: ${outPath}. Pass --force to overwrite.`);
      process.exit(2);
    }

    fs.writeFileSync(outPath, output, 'utf8');
    console.log(`Generated sanitized template at ${outPath}`);
    process.exit(0);
  }

  const presetRaw = typeof args.flags.preset === 'string' ? args.flags.preset : 'auto';
  if (!['auto', 'laravel', 'nextjs', 'vite', 'nuxt', 'both', 'none'].includes(presetRaw)) {
    console.error(`Invalid preset: ${presetRaw}. Use auto, laravel, nextjs, vite, nuxt, both, or none.`);
    process.exit(2);
  }

  const report = auditProject({
    cwd: args.positionals[0] ?? process.cwd(),
    envPath: typeof args.flags.env === 'string' ? args.flags.env : '.env',
    examplePath: typeof args.flags.example === 'string' ? args.flags.example : '.env.example',
    preset: presetRaw as FrameworkPreset,
    forceProd: Boolean(args.flags.prod),
    strict: Boolean(args.flags.strict),
    scanCode: Boolean(args.flags['scan-code']),
    checkUsage: Boolean(args.flags.usage),
  });

  console.log(formatReport(report, format, { color }));
  process.exit(report.passed ? 0 : 1);
}

main();
