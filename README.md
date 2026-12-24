# EnvPilot (`@mohmad-dev/envpilot`)

[![CI](https://github.com/mohmad-dev/envpilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mohmad-dev/envpilot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)

**Zero-dependency `.env` auditor, secret leak detector, env drift comparator, and Laravel / Next.js configuration validator** — built as both a fast CLI and a typed TypeScript library.

---

## Why EnvPilot?

Production outages and credential leaks frequently trace back to environment drift and misconfiguration:
- Missing keys between `.env.example` and `.env` (or forgotten `process.env.*` / `env()` references in code)
- Real API keys or database passwords accidentally committed in `.env.example` or hardcoded in source files
- `.env` missing from `.gitignore`
- **Laravel** deployed with `APP_DEBUG=true`, missing/invalid `APP_KEY`, `http://` `APP_URL`, weak `DB_PASSWORD`, or `SANCTUM_STATEFUL_DOMAINS=localhost`
- **Next.js** accidentally exposing server secrets via `NEXT_PUBLIC_*` variables into client JS bundles, or running with weak `NEXTAUTH_SECRET`

EnvPilot runs **100% locally with zero network calls**, automatically masks detected credentials, and outputs **pretty terminal reports**, **JSON**, or **SARIF 2.1.0** for GitHub Code Scanning.

---

## Installation & Quick Start

```bash
# Run directly with npx
npx @mohmad-dev/envpilot

# Or install globally
npm install -g @mohmad-dev/envpilot
envpilot check
```

### Programmatic API (TypeScript / ESM / CJS)

```ts
import { auditProject, diffEnvs, parseEnv, formatReport } from '@mohmad-dev/envpilot';

const report = auditProject({
  cwd: process.cwd(),
  preset: 'auto', // 'auto' | 'laravel' | 'nextjs' | 'both' | 'none'
  forceProd: true,
  checkUsage: true,
});

console.log(formatReport(report, 'pretty'));
if (!report.passed) {
  process.exit(1);
}
```

---

## CLI Commands & Flags

| Command | Purpose | Key Options |
|---|---|---|
| `envpilot [check] [dir]` | Audit `.env`, `.env.example`, `.gitignore`, and framework presets | `--env`, `--example`, `--preset`, `--prod`, `--strict`, `--usage`, `--scan-code`, `--format pretty\|json\|sarif` |
| `envpilot diff <fileA> <fileB>` | Compare two env files for missing keys, empty mismatches, and value drift (values redacted) | `--format pretty\|json`, `--strict` |
| `envpilot scan [dir]` | Recursively scan source files for hardcoded credentials | `--format pretty\|json\|sarif` |
| `envpilot init [dir]` | Generate a sanitized `.env.example` from `.env` (secrets stripped) | `--env`, `--out`, `--stdout`, `--force` |

Global flags: `--no-color`, `-h` / `--help`, `-v` / `--version`.

---

## Built-in Rules

### Parity & Drift
- `ENV_FILE_MISSING` / `EXAMPLE_FILE_MISSING`: Missing `.env` or `.env.example`
- `ENV_MISSING_KEY`: Declared in `.env.example`, missing in `.env`
- `ENV_UNDOCUMENTED_KEY`: Present in `.env`, missing from `.env.example`
- `ENV_EMPTY_VALUE`: Empty value in `.env` (elevated to `error` for sensitive keys when `.env.example` provides a hint)
- `ENV_PLACEHOLDER_VALUE`: Unreplaced template values (`changeme`, `your_api_key`, `<token>`, etc.)
- `ENV_DUPLICATE_KEY`: Repeated key in `.env` (last value wins)
- `CODE_ENV_MISSING_IN_EXAMPLE` / `CODE_ENV_MISSING_IN_ENV`: Variables referenced via `process.env` or Laravel `env()` missing from config files (`--usage`)

### Secrets & `.gitignore`
- `SECRET_IN_EXAMPLE_FILE`: AWS, Stripe, GitHub, Slack, OpenAI, Anthropic, Google API, SendGrid, PEM private keys, or non-local DB URLs with embedded passwords inside `.env.example`
- `HARDCODED_SECRET`: Hardcoded credentials in source/config files (`--scan-code` or `envpilot scan`)
- `LIVE_SECRET_IN_LOCAL_ENV`: Live Stripe/AWS keys inside `local` / `development` `.env`
- `ENV_NOT_GITIGNORED` / `GITIGNORE_MISSING`: `.env` not covered by `.gitignore`

### Laravel Preset (`--preset laravel` or auto-detected via `artisan` / `composer.json`)
- `LARAVEL_APP_KEY_MISSING` / `LARAVEL_APP_KEY_INVALID`: Missing or malformed `APP_KEY` (`base64:<32-bytes>` or 32 chars)
- `LARAVEL_DEBUG_IN_PROD`: `APP_DEBUG=true` in production
- `LARAVEL_INSECURE_APP_URL`: `http://` or `localhost` `APP_URL` in production
- `LARAVEL_WEAK_DB_PASSWORD`: Empty, weak, or placeholder `DB_PASSWORD` (non-SQLite) in production
- `LARAVEL_SESSION_INSECURE`: `SESSION_SECURE_COOKIE=false` or `SESSION_DRIVER=array` in production
- `LARAVEL_LOG_LEVEL_DEBUG`: `LOG_LEVEL=debug` in production
- `LARAVEL_SANCTUM_LOCALHOST_IN_PROD`: `SANCTUM_STATEFUL_DOMAINS` contains `localhost`/`127.0.0.1` in production
- `LARAVEL_MAIL_LOG_IN_PROD`: `MAIL_MAILER=log` or `array` in production

### Next.js Preset (`--preset nextjs` or auto-detected via `next.config.*` / `package.json`)
- `NEXTJS_SECRET_IN_PUBLIC_VAR`: `NEXT_PUBLIC_*` variable with a sensitive name (`SECRET`, `TOKEN`, `PASSWORD`, `SERVICE_ROLE`, `DATABASE_URL`, etc.) or matching a secret pattern
- `NEXTJS_AUTH_SECRET_WEAK`: `NEXTAUTH_SECRET` / `AUTH_SECRET` missing, placeholder, or `< 32` characters
- `NEXTJS_LOCALHOST_URL_IN_PROD`: `NEXTAUTH_URL`, `AUTH_URL`, or `NEXT_PUBLIC_*_URL` pointing to localhost in production
- `NEXTJS_DEBUG_IN_PROD`: `NEXT_PUBLIC_DEBUG=true` or `DEBUG=*` in production

---

## GitHub Actions CI Integration

```yaml
name: Env Audit
on: [push, pull_request]

jobs:
  envpilot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - name: Run EnvPilot (SARIF)
        run: npx @mohmad-dev/envpilot check --prod --scan-code --format sarif > envpilot.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: envpilot.sarif
```

---

## Security & Privacy Guarantee

- **Zero runtime dependencies** — uses only Node.js built-ins (`node:fs`, `node:path`).
- **Offline by design** — makes zero network requests and never transmits `.env` contents anywhere.
- **Automatic secret masking** — detected credentials are always masked (e.g. `sk_l****78`) in CLI output, JSON reports, and SARIF results.

---

## License

MIT © [mohmad-dev](https://github.com/mohmad-dev)
