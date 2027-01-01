# EnvPilot (`@mohmad-dev/envpilot`)

[![CI](https://github.com/mohmad-dev/envpilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mohmad-dev/envpilot/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@mohmad-dev/envpilot.svg)](https://www.npmjs.com/package/@mohmad-dev/envpilot)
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

### Demo (real output)

Captured by running `envpilot check --no-color` (v1.0.0) in a small Laravel project (an `artisan` file, `.gitignore` without `.env`, `APP_ENV=production`, `APP_DEBUG=true`, empty `APP_KEY`, `APP_URL=http://localhost`, `DB_PASSWORD=secret`). Exit code was `1`.

```text
EnvPilot v1.0.0 — Environment & Secret Audit
Target: …/epdemo | Presets: laravel

 CRITICAL  [ENV_NOT_GITIGNORED] (.gitignore)
  .gitignore does not ignore ".env" — local secrets are at risk of being committed.
  ↳ Fix: Add ".env" and ".env.local" to .gitignore immediately.
 CRITICAL  [LARAVEL_APP_KEY_MISSING] (.env:3)
  Laravel APP_KEY is missing or empty.
  ↳ Fix: Generate an encryption key with "php artisan key:generate".
 CRITICAL  [LARAVEL_DEBUG_IN_PROD] (.env:2)
  APP_DEBUG=true in production exposes stack traces, environment variables, and request internals.
  ↳ Fix: Set APP_DEBUG=false in production.
ERROR    [ENV_PLACEHOLDER_VALUE] (.env:5)
  Key "DB_PASSWORD" still contains a placeholder value in .env.
ERROR    [ENV_MISSING_KEY] (.env)
  Key "MAIL_HOST" is declared in .env.example (line 6) but missing from .env.
ERROR    [LARAVEL_INSECURE_APP_URL] (.env:4)
  APP_URL uses plain HTTP or a localhost address in production.
ERROR    [LARAVEL_WEAK_DB_PASSWORD] (.env:5)
  Production database (default) has an empty, weak, or placeholder DB_PASSWORD.
WARNING  [ENV_EMPTY_VALUE] (.env:3)
  Key "APP_KEY" is empty in .env.
WARNING  [ENV_UNDOCUMENTED_KEY] (.env.example:6)
  Key "STRIPE_KEY" exists in .env (line 6) but is not documented in .env.example.

Result: FAILED | Health Score: 0/100 | Critical: 3, Errors: 4, Warnings: 2, Info: 0
```

(`Fix:` lines for the ERROR/WARNING entries are omitted here for brevity; the tool prints them.)

`envpilot diff .env .env.example` on the same project (values are redacted):

```text
EnvPilot Drift Diff: .env ↔ .env.example

Only in .env (1):
  - STRIPE_KEY

Only in .env.example (1):
  + MAIL_HOST

Empty vs populated mismatch (2):
  ! APP_URL (.env set, .env.example empty)
  ! DB_PASSWORD (.env set, .env.example empty)

Different values (1, values redacted):
  ~ APP_DEBUG

Summary: 2 identical, 1 value-diff, 2 empty-mismatch, 1 only-in-A, 1 only-in-B
```

The process exits non-zero when the audit fails, so it can gate CI.

### Programmatic API (TypeScript / ESM / CJS)

```ts
import { auditProject, diffEnvs, parseEnv, formatReport } from '@mohmad-dev/envpilot';

const report = auditProject({
  cwd: process.cwd(),
  preset: 'auto', // 'auto' | 'laravel' | 'nextjs' | 'vite' | 'nuxt' | 'both' | 'none'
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

### Nuxt Preset (`--preset nuxt`)
Envpilot detects `nuxt.config.ts`, `.js` or `.mjs`, a `nuxt` dependency or dev dependency, or a `NUXT_PUBLIC_` key.
- `NUXT_SECRET_IN_PUBLIC_VAR` flags public variables with sensitive names or values matching a secret pattern. Findings show masked values. Keep credentials in private `runtimeConfig` on the server.

### Vite Preset (`--preset vite` or auto-detected via `vite.config.*` / `package.json`)
- `VITE_SECRET_IN_PUBLIC_VAR`: `VITE_*` variable with a sensitive name (`SECRET`, `TOKEN`, `PASSWORD`, `SERVICE_ROLE`, `DATABASE_URL`, etc.) or matching a secret pattern

---

## CI Integration

Examples for [GitHub Actions](#github-actions) and [GitLab CI](#gitlab-ci).

### GitHub Actions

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

### GitLab CI

Add this job to `.gitlab-ci.yml`. It checks `.env.example` itself, so no
real `.env` needs to be committed: the job fails on drift between the
variables referenced in code (`process.env` / `env()`) and the template,
on secrets committed to the template, and on `NEXT_PUBLIC_*` variables
with sensitive names, which would be inlined into browser bundles.

```yaml
envpilot:
  image: node:20
  stage: test
  script:
    - npx --yes @mohmad-dev/envpilot check --env .env.example --example .env.example --usage
```

Both flags point at the template on purpose: `--example` is the
schema/config path, and `--env` is the file the Laravel and Next.js
presets run against. If your template lives elsewhere, pass that path to
both flags, for example `--env config/.env.example --example
config/.env.example`. If CI has a real env file, pass it to `--env`
instead and keep `--example` on the template to check the two against
each other; add `--prod` in that case to enforce the production rules.
Leave `--prod` and `--strict` off for a template-only check, since empty
template values are expected and only reported as warnings.

### CircleCI

Add this job to `.circleci/config.yml`. Like the GitLab CI example, it checks `.env.example` itself, so no real `.env` needs to be committed.

```yaml
version: 2.1
jobs:
  envpilot:
    docker:
      - image: cimg/node:20.0
    steps:
      - checkout
      - run:
          name: Run EnvPilot
          command: npx --yes @mohmad-dev/envpilot check --env .env.example --example .env.example --usage
workflows:
  env-audit:
    jobs:
      - envpilot
```

---

## Limitations

- Detection is pattern/heuristic based (regex secret patterns, name heuristics); it can miss secrets and can produce false positives. It complements, not replaces, dedicated secret scanners.
- Presets only cover the Laravel, Next.js, Vite, and Nuxt rules listed above.
- Production-only rules apply when `APP_ENV`/`NODE_ENV` indicates production or `--prod` is passed.

## Development

```bash
npm install
npm run typecheck
npm run build   # CLI-based tests use dist/cli.js and are skipped if it is absent
npm test
```

## Security & Privacy Guarantee

- **Zero runtime dependencies** — uses only Node.js built-ins (`node:fs`, `node:path`).
- **Offline by design** — makes zero network requests and never transmits `.env` contents anywhere.
- **Automatic secret masking** — detected credentials are always masked (e.g. `sk_l****78`) in CLI output, JSON reports, and SARIF results.

---

## License

MIT © [mohmad-dev](https://github.com/mohmad-dev)
