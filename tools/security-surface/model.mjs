// Reads a Supabase Functions codebase and derives its security surface:
// which functions are internet-reachable, what they can fetch, what they write,
// and whether the caller supplies the credential they forward.
// Deliberately dumb: line-oriented heuristics, no AST, no network.

import fs from "node:fs";
import path from "node:path";

const FUNCTIONS_DIR = path.join("supabase", "functions");
const CONFIG = path.join("supabase", "config.toml");

export function loadExposure(root) {
  const map = new Map();
  const p = path.join(root, CONFIG);
  if (!fs.existsSync(p)) return map;
  const lines = fs.readFileSync(p, "utf8").split(/\r?\n/);
  let current = null;
  lines.forEach((line, i) => {
    const section = line.match(/^\s*\[functions\.([A-Za-z0-9_-]+)\]\s*$/);
    if (section) {
      current = section[1];
      map.set(current, { verifyJwt: true, line: i + 1 });
      return;
    }
    if (!current) return;
    const jwt = line.match(/^\s*verify_jwt\s*=\s*(true|false)\s*$/);
    if (jwt) {
      map.set(current, { verifyJwt: jwt[1] === "true", line: i + 1 });
      current = null;
    }
  });
  return map;
}

function lineOf(content, index) {
  return content.slice(0, index).split(/\r?\n/).length;
}

function matchAll(content, re) {
  const out = [];
  let m;
  const global = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  while ((m = global.exec(content)) !== null) {
    out.push({ index: m.index, text: m[0], groups: m.slice(1) });
    if (m.index === global.lastIndex) global.lastIndex++;
  }
  return out;
}

const AUTH_RE = /authorizeDashboardUser|authorizeServiceCaller|auth\.getUser|\.getUser\(|requireUser|requireAuth|getUserFromRequest|authHeader\s*=|if\s*\(\s*!?\s*authHeader/;
const GUARD_RE = /assertSafeFetchUrl|assertPublicUrl|safeFetch|fetchPublic|isSafeFetchUrl/;
const CORS_WILDCARD_RE = /Access-Control-Allow-Origin["']?\s*:\s*["']\*/;
const CORS_ALLOWLIST_RE = /getCorsHeaders|isOriginAllowed|handleCorsPreflight/;
const SERVICE_KEY_RE = /SERVICE_ROLE_KEY/;

export function classifyFunction(content, name, exposure) {
  const authMatch = content.match(AUTH_RE);
  const verifyJwt = exposure?.verifyJwt ?? true;
  const exposureKind = verifyJwt
    ? "authenticated"
    : authMatch
      ? "public+in-code-auth"
      : "public";

  const egress = [];
  for (const m of matchAll(content, /fetch\(\s*([^,)\n]{1,200})/)) {
    const arg = (m.groups[0] || "").trim();
    const before = content.slice(Math.max(0, m.index - 300), m.index);
    const templateDynamic = arg.includes("${");
    const literalArg = /^["'`]/.test(arg) && !templateDynamic;
    const safeIdentifier = /^(safe|guard(ed)?|validated|checked)[A-Za-z0-9_]*\.(url|href)/.test(arg);
    // Only the host matters for SSRF: a literal host with a dynamic path is fixed-target.
    const hostPart = literalArg ? arg.slice(0, arg.search(/[/?#]/) === -1 ? arg.length : arg.search(/[/?#]/)) : arg;
    const hostDynamic = !literalArg || hostPart.includes("${");
    egress.push({
      arg: arg.replace(/\s+/g, " ").slice(0, 120),
      line: lineOf(content, m.index),
      dynamic: !literalArg,
      hostDynamic,
      guarded: GUARD_RE.test(before) || safeIdentifier,
      storedHost: /(site|upstream|webhook|target)\.(url|href)/i.test(arg),
    });
  }

  const writes = [];
  for (const m of matchAll(content, /\.from\(\s*["']([A-Za-z0-9_]+)["']\s*\)\s*\.(insert|update|upsert|delete)\(/)) {
    writes.push({ table: m.groups[0], op: m.groups[1], line: lineOf(content, m.index) });
  }

  const destructured = content.match(/const\s*\{([^}]{0,300})\}\s*=\s*await\s+req\.json\(\)/);
  const bodyKeys = destructured ? destructured[1].split(",").map((s) => s.trim().split(":").pop().trim()) : [];
  const credentialKey = bodyKeys.find((k) => /(api_?key|apikey|token|secret|password)/i.test(k)) || null;
  const callerSuppliedCredential = !!credentialKey && new RegExp(`Bearer\\s*\\$\\{\\s*${credentialKey}`).test(content);

  return {
    name,
    verifyJwt,
    exposure: exposureKind,
    inCodeAuth: !!authMatch,
    egress,
    writes,
    returnsUpstreamBody:
      /new Response\(\s*[A-Za-z0-9_.]*(originResponse|response|upstream|res)\.body/.test(content) ||
      /await\s+[A-Za-z0-9_.]*(originResponse|upstream|res)\.(text|json|arrayBuffer)\(\)/.test(content),
    referencesSiteUrl: /site\.url/.test(content),
    corsWildcard: CORS_WILDCARD_RE.test(content),
    corsAllowlist: CORS_ALLOWLIST_RE.test(content),
    serviceKey: SERVICE_KEY_RE.test(content),
    callerSuppliedCredential,
  };
}

export function buildSurface(root) {
  const exposure = loadExposure(root);
  const dir = path.join(root, FUNCTIONS_DIR);
  if (!fs.existsSync(dir)) return { functions: [], byName: {} };
  const functions = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith("_")) continue;
    const file = path.join(dir, entry.name, "index.ts");
    if (!fs.existsSync(file)) continue;
    const content = fs.readFileSync(file, "utf8");
    const fn = classifyFunction(content, entry.name, exposure.get(entry.name));
    fn.file = path.relative(root, file).replace(/\\/g, "/");
    functions.push(fn);
  }
  functions.sort((a, b) => a.name.localeCompare(b.name));
  return { functions, byName: Object.fromEntries(functions.map((f) => [f.name, f])) };
}

const CONTROL_TABLES = new Set([
  "waf_rules",
  "waf_settings",
  "rate_limit_rules",
  "api_endpoints",
  "protected_sites",
  "api_keys",
  "profiles",
]);

export function evaluate(fn) {
  const out = [];
  const push = (id, severity, title, evidence) =>
    out.push({ id, severity, function: fn.name, title, evidence, file: fn.file });

  const proxyLeak =
    fn.returnsUpstreamBody && fn.referencesSiteUrl && fn.egress.some((e) => e.dynamic);

  if (fn.exposure === "public" && !proxyLeak && fn.egress.some((e) => e.hostDynamic && !e.guarded)) {
    const call = fn.egress.find((e) => e.hostDynamic && !e.guarded);
    push(
      "E1",
      "critical",
      "Unauthenticated function fetches a caller-controlled URL with no SSRF guard",
      `${fn.file}:${call.line} fetch(${call.arg}`,
    );
  }

  const controlWrites = fn.writes.filter((w) => CONTROL_TABLES.has(w.table));
  if (fn.exposure === "public" && controlWrites.length > 0 && !fn.inCodeAuth) {
    push(
      "E2",
      "critical",
      "Unauthenticated function writes control-plane data",
      `${controlWrites[0].table}.${controlWrites[0].op} at ${fn.file}:${controlWrites[0].line}`,
    );
  }

  if (proxyLeak) {
    push(
      "E3",
      "high",
      "Proxy returns an upstream body fetched from a registered URL, so that URL is the trust boundary",
      `${fn.file} fetches site.url and returns the body; validate site.url at insert and fetch time`,
    );
  }

  if (fn.callerSuppliedCredential) {
    push(
      "E4",
      "high",
      "Caller supplies the third-party credential the function forwards (confused deputy)",
      `${fn.file} accepts a credential from the request body and sends it as a bearer token`,
    );
  }

  if (fn.corsWildcard && !fn.corsAllowlist && fn.inCodeAuth) {
    push("E5", "low", "Wildcard CORS on a function that authenticates", fn.file);
  }

  return out;
}
