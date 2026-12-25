# Contributing to EnvPilot

Thanks for helping improve EnvPilot! Contributions in English or Arabic
are both welcome — issues, docs, tests, and code alike.

EnvPilot is a zero-dependency `.env` auditor: secret-leak detection,
env drift comparison, and Laravel/Next.js config validation for CLI
and CI. Real-world cases are gold here — a leak pattern we miss, a
false positive on a legit value, a CI setup we do not document yet.

## Getting started

```bash
git clone https://github.com/mohmad-dev/envpilot.git
cd envpilot
npm install
npm test        # vitest suite
npm run build   # tsup ESM + CJS + types into dist/
```

Node.js 18+ is required. There are no runtime dependencies — please keep
it that way; a new dependency needs a strong justification in the PR.

## Picking something to work on

- Issues labeled [`good first issue`](https://github.com/mohmad-dev/envpilot/labels/good%20first%20issue)
  are scoped, self-contained, and include acceptance criteria.
- [`help wanted`](https://github.com/mohmad-dev/envpilot/labels/help%20wanted)
  issues are bigger and benefit from a quick design comment first.
- Comment on the issue before starting so work is not duplicated.
  Draft PRs are welcome — say what is still missing.

## Making a change

1. Fork, branch from `main`, keep the change focused on one thing.
2. Match the existing style: TypeScript, checks keep the existing
   diagnostic shape (severity, location, message, suggestion).
3. Add or update tests following the existing style — a new detection
   rule needs both a flagged case and a clean case.
4. Run `npm test` and `npm run build`; both must pass.
5. Update the README when you add a check, flag, or CI recipe.

## Security-sensitive reports

Never paste a real secret into an issue, PR, or test fixture — use a
clearly fake value with the same shape (e.g. `sk_test_000000000000`).
If you find a way EnvPilot itself could leak a value it was asked to
audit (in output, logs, or SARIF), open an issue describing the
scenario without the secret, and it will be prioritized.

## Reporting a false positive / missed leak

Open an issue with the smallest `.env` snippet that reproduces it
(fake values only), what EnvPilot reported, and what you expected.
That snippet usually becomes the regression test.

## Pull requests

- One logical change per PR; describe the why, not just the what.
- Paste the test command output in the PR description.
- Reviews aim to be friendly and specific. Small fixes may be pushed
  to your branch with your permission, or requested as changes.

By contributing you agree your work is licensed under the project's
MIT license.
