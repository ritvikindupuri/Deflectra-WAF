#!/usr/bin/env node
// Gate: fail when a Supabase function introduces a new attack-surface invariant
// violation. Accepted violations live in a baseline; time-boxed exceptions live
// in a waivers file with an owner and expiry.

import fs from "node:fs";
import path from "node:path";
import { buildSurface, evaluate } from "./model.mjs";

const args = process.argv.slice(2);
const opt = (flag, fallback = null) => {
  const i = args.indexOf(flag);
  return i === -1 ? fallback : args[i + 1];
};
const has = (flag) => args.includes(flag);

const root = path.resolve(opt("--root", process.cwd()));
const baselinePath = opt("--baseline", path.join(root, "security", "surface.baseline.json"));
const waiversPath = opt("--waivers", path.join(root, "security", "surface.waivers.json"));
const write = has("--write");

const surface = buildSurface(root);
const violations = surface.functions.flatMap(evaluate);

const readJson = (p, fallback) => (fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : fallback);
const baseline = readJson(baselinePath, { violations: [] });
const waivers = readJson(waiversPath, { waivers: [] });

const today = new Date().toISOString().slice(0, 10);
const key = (v) => `${v.id}:${v.function}`;

const activeWaivers = waivers.waivers.filter((w) => !w.expires || w.expires >= today);
const expiredWaivers = waivers.waivers.filter((w) => w.expires && w.expires < today);
const waived = new Set(activeWaivers.map((w) => `${w.id}:${w.function}`));
const accepted = new Set((baseline.violations || []).map(key));

const current = new Set(violations.map(key));
const newViolations = violations.filter((v) => !waived.has(key(v)) && !accepted.has(key(v)));
const resolved = (baseline.violations || []).filter((v) => !current.has(key(v)));
const unwaived = violations.filter((v) => !waived.has(key(v)));

const order = { critical: 0, high: 1, medium: 2, low: 3 };
violations.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || key(a).localeCompare(key(b)));

const line = (v, tag) =>
  `  ${tag.padEnd(9)} ${v.severity.toUpperCase().padEnd(8)} ${v.id}  ${v.function.padEnd(24)} ${v.title}\n            ${v.evidence}`;

console.log(`Security surface: ${surface.functions.length} functions, ${violations.length} invariant violations`);
if (violations.length) {
  console.log("\nAll current violations:");
  for (const v of violations) console.log(line(v, waived.has(key(v)) ? "waived" : accepted.has(key(v)) ? "baseline" : "NEW"));
}
if (resolved.length) {
  console.log("\nNo longer present (update the baseline):");
  for (const v of resolved) console.log(`  ${v.id}  ${v.function}  ${v.title}`);
}
for (const w of expiredWaivers) {
  console.log(`\nExpired waiver: ${w.id} ${w.function} (expired ${w.expires}, owner ${w.owner || "unassigned"})`);
}

if (write) {
  const sorted = [...violations].sort((a, b) => key(a).localeCompare(key(b)));
  fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
  fs.writeFileSync(
    baselinePath,
    JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        note: "Accepted at adoption time. Fix or waive these; new violations fail CI.",
        functions: surface.functions.map((f) => ({
          name: f.name,
          exposure: f.exposure,
          verifyJwt: f.verifyJwt,
          inCodeAuth: f.inCodeAuth,
          egress: f.egress.length,
          writes: f.writes.length,
          corsWildcard: f.corsWildcard,
        })),
        violations: sorted.map((v) => ({ id: v.id, function: v.function, severity: v.severity, title: v.title })),
      },
      null,
      2,
    ) + "\n",
  );
  console.log(`\nBaseline written to ${path.relative(root, baselinePath)} (${sorted.length} accepted).`);
  process.exit(0);
}

if (newViolations.length) {
  console.log(`\nFAIL: ${newViolations.length} new violation(s) not in the baseline or an active waiver.`);
  for (const v of newViolations) console.log(line(v, "NEW"));
  process.exit(1);
}

console.log(`\nPASS: no new violations. ${unwaived.length} known violation(s) remain accepted or waived.`);
