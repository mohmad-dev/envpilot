import type { AuditReport, DiffResult, Finding, Severity } from './types.js';

export const ENVPILOT_VERSION = '1.0.0';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  bgRed: '\x1b[41m',
};

function paint(text: string, code: string, enabled: boolean): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function formatBadge(severity: Severity, color: boolean): string {
  switch (severity) {
    case 'critical':
      return paint(' CRITICAL ', `${ANSI.bold}${ANSI.bgRed}`, color);
    case 'error':
      return paint('ERROR   ', `${ANSI.bold}${ANSI.red}`, color);
    case 'warning':
      return paint('WARNING ', `${ANSI.bold}${ANSI.yellow}`, color);
    case 'info':
      return paint('INFO    ', ANSI.cyan, color);
  }
}

/**
 * Formats an `AuditReport` in pretty terminal text, JSON, or SARIF 2.1.0.
 */
export function formatReport(
  report: AuditReport,
  format: 'pretty' | 'json' | 'sarif' = 'pretty',
  options?: { color?: boolean }
): string {
  if (format === 'json') {
    return JSON.stringify(report, null, 2);
  }

  if (format === 'sarif') {
    return formatSarif(report);
  }

  const color = options?.color ?? Boolean(process.stdout.isTTY);
  const lines: string[] = [];

  lines.push(paint(`EnvPilot v${ENVPILOT_VERSION} — Environment & Secret Audit`, ANSI.bold, color));
  lines.push(
    paint(
      `Target: ${report.cwd} | Presets: ${report.detectedFrameworks.length ? report.detectedFrameworks.join(', ') : 'generic'}`,
      ANSI.dim,
      color
    )
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(paint('✓ No issues found. Environment configuration looks healthy.', ANSI.green, color));
  } else {
    for (const f of report.findings) {
      lines.push(formatPrettyFinding(f, color));
    }
  }

  lines.push('');
  const statusLabel = report.passed
    ? paint('PASSED', `${ANSI.bold}${ANSI.green}`, color)
    : paint('FAILED', `${ANSI.bold}${ANSI.red}`, color);

  lines.push(
    `Result: ${statusLabel} | Health Score: ${report.score}/100 | ` +
      `Critical: ${report.summary.critical}, Errors: ${report.summary.error}, Warnings: ${report.summary.warning}, Info: ${report.summary.info}`
  );

  return lines.join('\n');
}

function formatPrettyFinding(finding: Finding, color: boolean): string {
  const badge = formatBadge(finding.severity, color);
  const location = finding.file
    ? finding.line
      ? `${finding.file}:${finding.line}`
      : finding.file
    : '';
  const locPart = location ? paint(` (${location})`, ANSI.dim, color) : '';
  const rulePart = paint(`[${finding.ruleId}]`, ANSI.cyan, color);

  const out = [`${badge} ${rulePart}${locPart}`, `  ${finding.message}`];
  if (finding.suggestion) {
    out.push(paint(`  ↳ Fix: ${finding.suggestion}`, ANSI.dim, color));
  }
  return out.join('\n');
}

/**
 * Formats a `DiffResult` between two env files in pretty text or JSON.
 */
export function formatDiff(
  diff: DiffResult,
  fileA: string,
  fileB: string,
  format: 'pretty' | 'json' = 'pretty',
  options?: { color?: boolean }
): string {
  if (format === 'json') {
    return JSON.stringify({ fileA, fileB, ...diff }, null, 2);
  }

  const color = options?.color ?? Boolean(process.stdout.isTTY);
  const lines: string[] = [];
  lines.push(paint(`EnvPilot Drift Diff: ${fileA} ↔ ${fileB}`, ANSI.bold, color));
  lines.push('');

  if (diff.onlyInA.length > 0) {
    lines.push(paint(`Only in ${fileA} (${diff.onlyInA.length}):`, ANSI.yellow, color));
    for (const k of diff.onlyInA) {
      lines.push(`  - ${k}`);
    }
    lines.push('');
  }

  if (diff.onlyInB.length > 0) {
    lines.push(paint(`Only in ${fileB} (${diff.onlyInB.length}):`, ANSI.cyan, color));
    for (const k of diff.onlyInB) {
      lines.push(`  + ${k}`);
    }
    lines.push('');
  }

  if (diff.emptyMismatch.length > 0) {
    lines.push(paint(`Empty vs populated mismatch (${diff.emptyMismatch.length}):`, ANSI.red, color));
    for (const item of diff.emptyMismatch) {
      const desc = item.aEmpty ? `${fileA} empty, ${fileB} set` : `${fileA} set, ${fileB} empty`;
      lines.push(`  ! ${item.key} (${desc})`);
    }
    lines.push('');
  }

  if (diff.valueDiff.length > 0) {
    lines.push(paint(`Different values (${diff.valueDiff.length}, values redacted):`, ANSI.dim, color));
    for (const k of diff.valueDiff) {
      lines.push(`  ~ ${k}`);
    }
    lines.push('');
  }

  lines.push(
    `Summary: ${diff.identical.length} identical, ${diff.valueDiff.length} value-diff, ${diff.emptyMismatch.length} empty-mismatch, ${diff.onlyInA.length} only-in-A, ${diff.onlyInB.length} only-in-B`
  );

  return lines.join('\n');
}

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'error') {
    return 'error';
  }
  if (severity === 'warning') {
    return 'warning';
  }
  return 'note';
}

function formatSarif(report: AuditReport): string {
  const ruleMap = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.ruleId.replace(/_/g, ' ') },
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'EnvPilot',
            version: ENVPILOT_VERSION,
            informationUri: 'https://github.com/mohmad-dev/envpilot',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: {
            text: f.suggestion ? `${f.message} Fix: ${f.suggestion}` : f.message,
          },
          locations: f.file
            ? [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: f.file.replace(/\\/g, '/'),
                    },
                    region: {
                      startLine: f.line ?? 1,
                    },
                  },
                },
              ]
            : undefined,
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
