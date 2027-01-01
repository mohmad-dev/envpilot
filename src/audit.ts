import fs from 'node:fs';
import path from 'node:path';
import { checkParity } from './parity.js';
import { parseEnv } from './parser.js';
import { isLaravelProject, runLaravelChecks } from './presets/laravel.js';
import { isNextjsProject, runNextjsChecks } from './presets/nextjs.js';
import { isViteProject, runViteChecks } from './presets/vite.js';
import { isNuxtProject, runNuxtChecks } from './presets/nuxt.js';
import { checkGitignore, scanDirectorySecrets, scanEnvSecrets } from './secrets.js';
import type { AuditOptions, AuditReport, AuditSummary, Finding, ParsedEnv } from './types.js';
import { scanCodeUsage } from './usage.js';

const SEVERITY_ORDER: Record<Finding['severity'], number> = {
  critical: 0,
  error: 1,
  warning: 2,
  info: 3,
};

/**
 * Runs a complete environment, secret, parity, and framework security audit on a project directory.
 */
export function auditProject(options: AuditOptions = {}): AuditReport {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const envFile = options.envPath ?? '.env';
  const exampleFile = options.examplePath ?? '.env.example';

  const resolvedEnvPath = path.isAbsolute(envFile) ? envFile : path.join(cwd, envFile);
  const resolvedExamplePath = path.isAbsolute(exampleFile)
    ? exampleFile
    : path.join(cwd, exampleFile);

  const findings: Finding[] = [];

  const envExists = fs.existsSync(resolvedEnvPath);
  const exampleExists = fs.existsSync(resolvedExamplePath);

  let parsedEnv: ParsedEnv | undefined;
  let parsedExample: ParsedEnv | undefined;

  if (envExists) {
    parsedEnv = parseEnv(fs.readFileSync(resolvedEnvPath, 'utf8'));
  } else {
    findings.push({
      ruleId: 'ENV_FILE_MISSING',
      severity: exampleExists ? 'warning' : 'error',
      category: 'parity',
      file: envFile,
      message: `Environment file "${envFile}" was not found in ${cwd}.`,
      suggestion: exampleExists
        ? `Copy ${exampleFile} to ${envFile} and populate required local values.`
        : `Create ${envFile} or pass --env <path> to specify a different file.`,
    });
  }

  if (exampleExists) {
    parsedExample = parseEnv(fs.readFileSync(resolvedExamplePath, 'utf8'));
  } else {
    findings.push({
      ruleId: 'EXAMPLE_FILE_MISSING',
      severity: 'warning',
      category: 'parity',
      file: exampleFile,
      message: `Template file "${exampleFile}" was not found in ${cwd}.`,
      suggestion: `Run "envpilot init" to generate a sanitized ${exampleFile} from ${envFile}.`,
    });
  }

  if (parsedExample) {
    findings.push(
      ...scanEnvSecrets(parsedExample, { file: exampleFile, isExampleFile: true })
    );
  }

  if (parsedEnv) {
    findings.push(
      ...scanEnvSecrets(parsedEnv, { file: envFile, isExampleFile: false })
    );
  }

  if (parsedEnv && parsedExample) {
    findings.push(...checkParity(parsedEnv, parsedExample, { envFile, exampleFile }));
  }

  if (options.checkGitignore !== false) {
    findings.push(...checkGitignore(cwd));
  }

  if (options.scanCode) {
    findings.push(...scanDirectorySecrets(cwd));
  }

  const preset = options.preset ?? 'auto';
  const envMap = parsedEnv?.map ?? parsedExample?.map;
  const detectedFrameworks: Array<'laravel' | 'nextjs' | 'vite' | 'nuxt'> = [];

  const runLaravel =
    preset === 'laravel' ||
    preset === 'both' ||
    (preset === 'auto' && isLaravelProject(cwd, envMap));

  const runNextjs =
    preset === 'nextjs' ||
    preset === 'both' ||
    (preset === 'auto' && isNextjsProject(cwd, envMap));

  const runVite = preset === 'vite' || (preset === 'auto' && isViteProject(cwd, envMap));
  const runNuxt = preset === 'nuxt' || (preset === 'auto' && isNuxtProject(cwd, envMap));

  if (runLaravel) {
    detectedFrameworks.push('laravel');
    if (parsedEnv) {
      findings.push(
        ...runLaravelChecks(parsedEnv, { file: envFile, forceProd: options.forceProd })
      );
    }
  }

  if (runNextjs) {
    detectedFrameworks.push('nextjs');
    if (parsedEnv) {
      findings.push(
        ...runNextjsChecks(parsedEnv, { file: envFile, forceProd: options.forceProd })
      );
    }
  }

  if (runVite) {
    detectedFrameworks.push('vite');
    if (parsedEnv) {
      findings.push(...runViteChecks(parsedEnv, { file: envFile }));
    }
  }

  if (runNuxt) {
    detectedFrameworks.push('nuxt');
    if (parsedEnv) {
      findings.push(...runNuxtChecks(parsedEnv, { file: envFile }));
    }
  }

  let usage = undefined;
  if (options.checkUsage) {
    usage = scanCodeUsage(cwd, parsedEnv, parsedExample);

    const firstRefByKey = new Map<string, { file: string; line: number }>();
    for (const ref of usage.references) {
      if (!firstRefByKey.has(ref.key)) {
        firstRefByKey.set(ref.key, { file: ref.file, line: ref.line });
      }
    }

    for (const key of usage.missingInExample) {
      const loc = firstRefByKey.get(key);
      findings.push({
        ruleId: 'CODE_ENV_MISSING_IN_EXAMPLE',
        severity: 'warning',
        category: 'usage',
        key,
        file: loc?.file,
        line: loc?.line,
        message: `Variable "${key}" is referenced in source code (${loc?.file}:${loc?.line}) but missing from ${exampleFile}.`,
        suggestion: `Add ${key}= to ${exampleFile}.`,
      });
    }

    for (const key of usage.missingInEnv) {
      const loc = firstRefByKey.get(key);
      findings.push({
        ruleId: 'CODE_ENV_MISSING_IN_ENV',
        severity: 'error',
        category: 'usage',
        key,
        file: loc?.file,
        line: loc?.line,
        message: `Variable "${key}" is referenced in source code (${loc?.file}:${loc?.line}) but missing from ${envFile}.`,
        suggestion: `Define ${key} in ${envFile}.`,
      });
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const summary: AuditSummary = {
    critical: 0,
    error: 0,
    warning: 0,
    info: 0,
    total: findings.length,
  };

  for (const f of findings) {
    summary[f.severity] += 1;
  }

  const penalty = summary.critical * 25 + summary.error * 12 + summary.warning * 4;
  const score = Math.max(0, 100 - penalty);
  const passed = options.strict
    ? summary.critical === 0 && summary.error === 0 && summary.warning === 0
    : summary.critical === 0 && summary.error === 0;

  return {
    cwd,
    envFile,
    exampleFile,
    detectedFrameworks,
    findings,
    summary,
    score,
    passed,
    ...(usage ? { usage } : {}),
  };
}
