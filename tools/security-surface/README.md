# Attack surface invariants

A repository-local gate that understands this app's Supabase Functions layout instead of running generic signatures.

Industry scanners answer "is this dependency or this code pattern known-bad". This answers a different question: **did this PR change who can reach a function, what it can fetch, what it writes, and whose credential it forwards.** Those are the semantic exposures behind this repo's last two high findings, and none of the scanners in the pipeline look at them.

## What it reads

- `supabase/config.toml` — `verify_jwt` per function (internet exposure)
- `supabase/functions/*/index.ts` — in-code auth helpers, outbound `fetch`, database writes, CORS, caller-supplied credentials

No AST, no network, no account, no build. Roughly 250 lines of heuristics that a reviewer can read in one sitting.

## Invariants

| ID | Severity | Fires when |
|---|---|---|
| E1 | critical | A JWT-exempt function fetches a caller-controlled host with no SSRF guard |
| E2 | critical | A JWT-exempt function with no in-code auth writes control-plane tables |
| E3 | high | A proxy returns an upstream body fetched from a registered site URL, so that URL is the trust boundary |
| E4 | high | A function forwards a credential the caller supplied instead of a server-side one |
| E5 | low | Wildcard CORS on a function that authenticates |

## Baseline and waivers

- `security/surface.baseline.json` — violations accepted when the gate was adopted. Resolved violations are printed so the baseline gets tightened rather than growing stale.
- `security/surface.waivers.json` — time-boxed exceptions with `owner`, `expires`, reason and reference. Expired waivers are reported and stop suppressing.

A PR fails only when it introduces a violation that is neither baselined nor waived. Existing debt does not block every build, and new debt cannot be added quietly.

## Commands

```bash
node tools/security-surface/check.mjs                 # gate, exit 1 on new violations
node tools/security-surface/check.mjs --write         # regenerate the baseline
node tools/security-surface/check.mjs --root <repo>   # run against another checkout
```

## Limits

Heuristics are line-oriented. Aliasing a fetch through a helper the checker does not know, or building a URL far from the `fetch(` call, can hide a target. A pass means "no new violation of these invariants", not proof of safety. The audit and review stages still cover business-logic flaws.
