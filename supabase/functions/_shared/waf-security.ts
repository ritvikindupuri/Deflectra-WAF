/**
 * Pure WAF checks shared by the edge proxy and the Vitest suite.
 * No Deno globals — callers pass environment values in.
 */

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const BLOCK_SEVERITIES = new Set(["critical", "high", "medium", "low"]);

export function safeHeaderValue(value: string): string {
  return value.replace(/[\r\n]/g, " ").slice(0, 180);
}

export function buildBlockPage(
  reason: string,
  severity: string,
  rule: string,
  ip: string,
  path: string,
  method: string,
): string {
  const safeSeverity = BLOCK_SEVERITIES.has(severity) ? severity : "high";
  const shown = {
    reason: escapeHtml(reason.slice(0, 500)),
    rule: escapeHtml(rule.slice(0, 200)),
    ip: escapeHtml(ip.slice(0, 200)),
    path: escapeHtml(path.slice(0, 500)),
    method: escapeHtml(method.slice(0, 40)),
    severity: safeSeverity,
    severityLabel: safeSeverity.toUpperCase(),
  };

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Blocked by Deflectra WAF</title>
  <style>
    *{margin:0;padding:0;box-sizing:border-box}
    body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0e1a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#e2e8f0;overflow:hidden}
    .bg-grid{position:fixed;inset:0;background-image:linear-gradient(rgba(59,130,246,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(59,130,246,.04) 1px,transparent 1px);background-size:40px 40px}
    .container{position:relative;z-index:1;text-align:center;max-width:520px;padding:2.5rem}
    .shield{width:80px;height:80px;margin:0 auto 1.5rem;position:relative}
    .shield svg{width:100%;height:100%;filter:drop-shadow(0 0 20px rgba(6,182,212,.4))}
    .badge{display:inline-block;padding:.25rem .75rem;border-radius:999px;font-size:.7rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-bottom:1rem}
    .badge.critical{background:rgba(239,68,68,.15);color:#f87171;border:1px solid rgba(239,68,68,.25)}
    .badge.high{background:rgba(249,115,22,.15);color:#fb923c;border:1px solid rgba(249,115,22,.25)}
    .badge.medium{background:rgba(234,179,8,.15);color:#facc15;border:1px solid rgba(234,179,8,.25)}
    .badge.low{background:rgba(34,197,94,.15);color:#4ade80;border:1px solid rgba(34,197,94,.25)}
    h1{font-size:1.5rem;font-weight:700;margin-bottom:.5rem;background:linear-gradient(135deg,#06b6d4,#3b82f6);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
    .subtitle{color:#94a3b8;font-size:.875rem;margin-bottom:2rem;line-height:1.6}
    .details{background:rgba(30,41,59,.6);border:1px solid rgba(51,65,85,.5);border-radius:12px;padding:1.25rem;text-align:left;margin-bottom:2rem;backdrop-filter:blur(8px)}
    .detail-row{display:flex;justify-content:space-between;padding:.4rem 0;border-bottom:1px solid rgba(51,65,85,.3)}
    .detail-row:last-child{border-bottom:none}
    .detail-label{color:#64748b;font-size:.75rem;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
    .detail-value{color:#e2e8f0;font-size:.8rem;font-family:monospace}
    .footer{color:#475569;font-size:.7rem;display:flex;align-items:center;justify-content:center;gap:.4rem}
    .footer svg{width:14px;height:14px;opacity:.5}
    .pulse{animation:pulse 2s ease-in-out infinite}
    @keyframes pulse{0%,100%{opacity:1}50%{opacity:.6}}
  </style>
</head>
<body>
  <div class="bg-grid"></div>
  <div class="container">
    <div class="shield">
      <svg viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M50 5L10 25V50C10 75 25 90 50 95C75 90 90 75 90 50V25L50 5Z" fill="url(#shieldGrad)" stroke="url(#strokeGrad)" stroke-width="2"/>
        <path d="M40 50L47 57L62 42" stroke="#0a0e1a" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" class="pulse"/>
        <defs>
          <linearGradient id="shieldGrad" x1="10" y1="5" x2="90" y2="95" gradientUnits="userSpaceOnUse">
            <stop stop-color="#06b6d4"/>
            <stop offset="1" stop-color="#3b82f6"/>
          </linearGradient>
          <linearGradient id="strokeGrad" x1="10" y1="5" x2="90" y2="95" gradientUnits="userSpaceOnUse">
            <stop stop-color="#22d3ee"/>
            <stop offset="1" stop-color="#60a5fa"/>
          </linearGradient>
        </defs>
      </svg>
    </div>
    <span class="badge ${shown.severity}">${shown.severityLabel} SEVERITY</span>
    <h1>Request Blocked</h1>
    <p class="subtitle">Deflectra WAF has detected a potential threat and blocked this request to protect the application.</p>
    <div class="details">
      <div class="detail-row"><span class="detail-label">Reason</span><span class="detail-value">${shown.reason}</span></div>
      <div class="detail-row"><span class="detail-label">Rule</span><span class="detail-value">${shown.rule}</span></div>
      <div class="detail-row"><span class="detail-label">Your IP</span><span class="detail-value">${shown.ip}</span></div>
      <div class="detail-row"><span class="detail-label">Path</span><span class="detail-value">${shown.path}</span></div>
      <div class="detail-row"><span class="detail-label">Method</span><span class="detail-value">${shown.method}</span></div>
    </div>
    <div class="footer">
      <svg viewBox="0 0 100 100" fill="none"><path d="M50 5L10 25V50C10 75 25 90 50 95C75 90 90 75 90 50V25L50 5Z" fill="#06b6d4"/></svg>
      Protected by Deflectra WAF
    </div>
  </div>
</body>
</html>`;
}

const PROXY_CONTROL_PARAMS = new Set(["site_id", "path"]);

export type UpstreamUrlResult =
  | { ok: true; url: string }
  | { ok: false; reason: "host_override" | "invalid_origin" };

/**
 * Build the origin URL with the site host pinned.
 * A path such as `@evil.com` must not be concatenated onto the origin:
 * `https://app.example` + `@evil.com` is `https://app.example@evil.com`.
 */
export function buildUpstreamUrl(
  siteUrl: string,
  targetPath: string,
  proxySearch: URLSearchParams = new URLSearchParams(),
): UpstreamUrlResult {
  let origin: URL;
  try {
    origin = new URL(siteUrl);
  } catch {
    return { ok: false, reason: "invalid_origin" };
  }
  if (origin.protocol !== "http:" && origin.protocol !== "https:") {
    return { ok: false, reason: "invalid_origin" };
  }
  if (origin.username || origin.password) {
    return { ok: false, reason: "host_override" };
  }

  const raw = targetPath || "/";
  if (/[\u0000-\u001f\u007f\s\\]/.test(raw) || raw.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(raw)) {
    return { ok: false, reason: "host_override" };
  }
  // "@" before the first slash is userinfo, which changes the host.
  if (!raw.startsWith("/") && raw.includes("@")) {
    return { ok: false, reason: "host_override" };
  }

  const hashless = raw.split("#")[0];
  const queryIndex = hashless.indexOf("?");
  let pathname = queryIndex >= 0 ? hashless.slice(0, queryIndex) : hashless;
  const pathQuery = queryIndex >= 0 ? hashless.slice(queryIndex + 1) : "";
  if (!pathname.startsWith("/")) pathname = `/${pathname}`;

  const basePath = origin.pathname.replace(/\/$/, "");
  const upstream = new URL(`${origin.protocol}//${origin.host}`);
  upstream.pathname = `${basePath}${pathname}`;

  const search = new URLSearchParams(pathQuery);
  for (const [key, value] of proxySearch.entries()) {
    if (PROXY_CONTROL_PARAMS.has(key)) continue;
    search.append(key, value);
  }
  const searchText = search.toString();
  if (searchText) upstream.search = searchText;

  if (
    upstream.host !== origin.host ||
    upstream.protocol !== origin.protocol ||
    upstream.username ||
    upstream.password
  ) {
    return { ok: false, reason: "host_override" };
  }
  return { ok: true, url: upstream.toString() };
}

export function inspectableQuery(searchParams: URLSearchParams): string {
  const kept = new URLSearchParams();
  for (const [key, value] of searchParams.entries()) {
    if (PROXY_CONTROL_PARAMS.has(key)) continue;
    kept.append(key, value);
  }
  return kept.toString();
}

export function peerIpFromConnInfo(
  connInfo: { remoteAddr?: { hostname?: string } | null } | null | undefined,
): string | null {
  const hostname = connInfo?.remoteAddr?.hostname;
  return typeof hostname === "string" ? hostname : null;
}

function isStrictIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

function parseIpv6Groups(input: string): number[] | null {
  let ip = input.toLowerCase();
  if (ip.includes(".")) {
    const lastColon = ip.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = ipv4ToInt(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const nums = groups.map((group) => {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return Number.NaN;
    return parseInt(group, 16);
  });
  if (nums.some((n) => Number.isNaN(n))) return null;
  return nums;
}

function isIpv6(value: string): boolean {
  return parseIpv6Groups(value) !== null;
}

export function normalizeIp(value: string | null | undefined): string | null {
  if (!value) return null;
  let ip = value.trim();
  if (!ip) return null;
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  if (ip.toLowerCase().startsWith("::ffff:") && ip.includes(".")) {
    const mapped = ip.slice("::ffff:".length);
    if (isStrictIpv4(mapped)) return mapped;
  }
  if (isStrictIpv4(ip)) return ip;
  if (isIpv6(ip)) return ip.toLowerCase();
  return null;
}

/**
 * Client address used for rate limits.
 * With trustedProxyHops = 0 (the default), X-Forwarded-For is ignored.
 * A non-zero hop count walks from the right of [forwarded..., peer] and
 * skips that many trusted proxy addresses.
 */
export function resolveClientIp(input: {
  peerIp?: string | null;
  forwardedFor?: string | null;
  trustedProxyHops?: number;
}): string {
  const peer = normalizeIp(input.peerIp);
  const hops = Number.isFinite(input.trustedProxyHops)
    ? Math.max(0, Math.floor(input.trustedProxyHops as number))
    : 0;
  if (hops === 0) return peer ?? "unknown";

  const forwarded = (input.forwardedFor ?? "")
    .split(",")
    .map((part) => normalizeIp(part))
    .filter((part): part is string => part !== null);
  const chain = peer ? [...forwarded, peer] : forwarded;
  let skip = hops;
  for (let i = chain.length - 1; i >= 0; i--) {
    if (skip > 0) {
      skip -= 1;
      continue;
    }
    return chain[i];
  }
  return "unknown";
}

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "proxy-connection",
  "content-encoding",
]);

const DROPPED_REQUEST_HEADERS = new Set([
  "x-forwarded-for",
  "x-forwarded-host",
  "forwarded",
  "x-real-ip",
  "x-deflectra-site-id",
]);

export function buildForwardHeaders(incoming: Headers, clientIp: string): Headers {
  const listed = (incoming.get("connection") ?? "")
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter(Boolean);
  const drop = new Set<string>([...HOP_BY_HOP, ...DROPPED_REQUEST_HEADERS, ...listed]);
  const out = new Headers();
  incoming.forEach((value, key) => {
    if (drop.has(key.toLowerCase())) return;
    out.set(key, value);
  });
  out.set("x-forwarded-for", clientIp);
  out.set("x-deflectra-verified", "true");
  return out;
}

export function buildInspectionText(input: {
  path: string;
  body: string;
  userAgent: string;
  query?: string;
}): string {
  return [input.path, input.query ?? "", input.userAgent, input.body].join("\n");
}

export function ruleMatches(
  pattern: string,
  input: { path: string; body: string; userAgent: string; query?: string },
): boolean {
  return new RegExp(pattern, "i").test(buildInspectionText(input));
}

export type JwtVerifyResult =
  | { ok: true; payload: Record<string, unknown> }
  | {
    ok: false;
    reason: "malformed" | "unsupported_alg" | "invalid_signature" | "expired" | "not_yet_valid" | "unverified";
  };

function base64UrlToBytes(input: string): Uint8Array | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

function decodeJson(bytes: Uint8Array): unknown {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return JSON.parse(text);
}

/** HS256 verification. An empty secret fails closed — the token is not accepted. */
export async function verifyJwtHs256(token: string, secret: string): Promise<JwtVerifyResult> {
  if (!secret) return { ok: false, reason: "unverified" };
  if (!token || token.length > 16_384) return { ok: false, reason: "malformed" };
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    return { ok: false, reason: "malformed" };
  }

  const headerBytes = base64UrlToBytes(parts[0]);
  const payloadBytes = base64UrlToBytes(parts[1]);
  const signature = base64UrlToBytes(parts[2]);
  if (!headerBytes || !payloadBytes || !signature) return { ok: false, reason: "malformed" };

  let header: { alg?: unknown };
  try {
    const parsed = decodeJson(headerBytes);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, reason: "malformed" };
    }
    header = parsed as { alg?: unknown };
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (header.alg !== "HS256") return { ok: false, reason: "unsupported_alg" };

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const valid = await crypto.subtle.verify("HMAC", key, signature, data);
  if (!valid) return { ok: false, reason: "invalid_signature" };

  let payload: Record<string, unknown>;
  try {
    const parsed = decodeJson(payloadBytes);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, reason: "malformed" };
    }
    payload = parsed as Record<string, unknown>;
  } catch {
    return { ok: false, reason: "malformed" };
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === "number" && payload.exp < now) {
    return { ok: false, reason: "expired" };
  }
  if (typeof payload.nbf === "number" && payload.nbf > now) {
    return { ok: false, reason: "not_yet_valid" };
  }
  return { ok: true, payload };
}

export type AuthDecision =
  | { ok: true; userId?: string }
  | { ok: false; status: 401; error: "Unauthorized" };

export function extractBearer(authorizationHeader: string | null | undefined): string | null {
  if (!authorizationHeader) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authorizationHeader.trim());
  return match?.[1] ?? null;
}

/** Gate for user-facing functions. verifyUser must reject tokens it cannot authenticate. */
export async function authorizeDashboardUser(
  authorizationHeader: string | null | undefined,
  verifyUser: (jwt: string) => Promise<{ id: string } | null>,
): Promise<AuthDecision> {
  const token = extractBearer(authorizationHeader);
  if (!token) return { ok: false, status: 401, error: "Unauthorized" };
  const user = await verifyUser(token);
  if (!user?.id) return { ok: false, status: 401, error: "Unauthorized" };
  return { ok: true, userId: user.id };
}

export function timingSafeEqualString(leftValue: string, rightValue: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(leftValue);
  const right = encoder.encode(rightValue);
  const length = Math.max(left.length, right.length);
  let diff = left.length === right.length ? 0 : 1;
  for (let i = 0; i < length; i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/** Gate for privileged jobs. The bearer must match the service role key or CRON_SECRET. */
export function authorizeServiceCaller(
  authorizationHeader: string | null | undefined,
  secrets: { serviceRoleKey?: string | null; cronSecret?: string | null },
): AuthDecision {
  const token = extractBearer(authorizationHeader);
  const candidates = [secrets.serviceRoleKey, secrets.cronSecret].filter(
    (value): value is string => typeof value === "string" && value.length > 0,
  );
  if (!token || candidates.length === 0) {
    return { ok: false, status: 401, error: "Unauthorized" };
  }
  let match = false;
  for (const secret of candidates) {
    match = timingSafeEqualString(token, secret) || match;
  }
  return match ? { ok: true } : { ok: false, status: 401, error: "Unauthorized" };
}

export class UnsafeUrlError extends Error {
  constructor(message = "URL is not allowed") {
    super(message);
    this.name = "UnsafeUrlError";
  }
}

export type UrlSafety =
  | { ok: true; url: URL }
  | { ok: false; reason: "scheme" | "private_or_metadata" | "unresolved" | "invalid" };

const BLOCKED_HOST_NAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
]);

function ipv4ToInt(ip: string): number | null {
  if (!isStrictIpv4(ip)) return null;
  let value = 0;
  for (const part of ip.split(".")) {
    value = (value * 256 + Number(part)) >>> 0;
  }
  return value;
}

function intToIpv4(value: number): string {
  const n = value >>> 0;
  return [
    (n >>> 24) & 255,
    (n >>> 16) & 255,
    (n >>> 8) & 255,
    n & 255,
  ].join(".");
}

function inCidr(value: number, base: number, bits: number): boolean {
  const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  return ((value >>> 0) & mask) === ((base >>> 0) & mask);
}

export function isBlockedIpv4(ip: string): boolean {
  const value = ipv4ToInt(ip);
  if (value === null) return true;
  return (
    inCidr(value, 0x00000000, 8) ||
    inCidr(value, 0x0a000000, 8) ||
    inCidr(value, 0x64400000, 10) ||
    inCidr(value, 0x7f000000, 8) ||
    inCidr(value, 0xa9fe0000, 16) ||
    inCidr(value, 0xac100000, 12) ||
    inCidr(value, 0xc0000000, 24) ||
    inCidr(value, 0xc0a80000, 16) ||
    inCidr(value, 0xc6120000, 15) ||
    inCidr(value, 0xe0000000, 4) ||
    inCidr(value, 0xf0000000, 4)
  );
}

function isBlockedIpv6(ip: string): boolean {
  const groups = parseIpv6Groups(ip);
  if (!groups) return true;
  const loopback = groups.slice(0, 7).every((group) => group === 0) && (groups[7] === 0 || groups[7] === 1);
  if (loopback) return true;
  const [first] = groups;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xff00) === 0xff00) return true;
  const mapped = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff;
  if (mapped) {
    return isBlockedIpv4(intToIpv4(((groups[6] & 0xffff) << 16) + (groups[7] & 0xffff)));
  }
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const normalized = normalizeIp(ip);
  if (!normalized) return true;
  if (normalized.includes(":")) return isBlockedIpv6(normalized);
  return isBlockedIpv4(normalized);
}

function parseEncodedIpv4(host: string): string | null {
  if (/^\d+$/.test(host)) {
    const value = Number(host);
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) return null;
    return intToIpv4(value);
  }
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const value = parseInt(host, 16);
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) return null;
    return intToIpv4(value);
  }
  if (!/^[\d.]+$/.test(host) && !/^[\da-fx.]+$/i.test(host)) return null;
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  if (!parts.every((part) => /^(0x[0-9a-f]+|\d+)$/i.test(part))) return null;
  const nums = parts.map((part) => {
    if (/^0x/i.test(part)) return parseInt(part, 16);
    if (part.length > 1 && part.startsWith("0")) return parseInt(part, 8);
    return Number(part);
  });
  if (nums.some((n) => !Number.isInteger(n) || n < 0)) return null;
  if (parts.length === 4 && nums.some((n) => n > 255)) return null;
  let value = 0;
  if (nums.length === 1) value = nums[0];
  else if (nums.length === 2) value = (nums[0] * 2 ** 24) + nums[1];
  else if (nums.length === 3) value = (nums[0] * 2 ** 24) + (nums[1] * 2 ** 16) + nums[2];
  else value = (nums[0] * 2 ** 24) + (nums[1] * 2 ** 16) + (nums[2] * 2 ** 8) + nums[3];
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) return null;
  return intToIpv4(value);
}

function hostIsBlockedName(hostname: string): boolean {
  return BLOCKED_HOST_NAMES.has(hostname)
    || hostname.endsWith(".localhost")
    || hostname.endsWith(".local")
    || hostname.endsWith(".metadata.google.internal");
}

function literalIps(hostname: string): string[] | null {
  if (isStrictIpv4(hostname)) return [hostname];
  if (hostname.includes(":")) return [hostname];
  const encoded = parseEncodedIpv4(hostname);
  if (encoded) return [encoded];
  return null;
}

export async function assertSafeFetchUrl(
  raw: string,
  resolveHost: (hostname: string) => Promise<string[]> = async () => [],
): Promise<UrlSafety> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, reason: "scheme" };
  }
  if (url.username || url.password) {
    return { ok: false, reason: "private_or_metadata" };
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || hostIsBlockedName(hostname)) {
    return { ok: false, reason: "private_or_metadata" };
  }

  const literals = literalIps(hostname);
  if (literals) {
    if (literals.some((ip) => isBlockedIp(ip))) {
      return { ok: false, reason: "private_or_metadata" };
    }
    return { ok: true, url };
  }

  let resolved: string[] = [];
  try {
    resolved = await resolveHost(hostname);
  } catch {
    resolved = [];
  }
  const normalized = resolved.map((ip) => normalizeIp(ip));
  if (normalized.length === 0 || normalized.some((ip) => !ip || isBlockedIp(ip))) {
    return { ok: false, reason: normalized.length === 0 ? "unresolved" : "private_or_metadata" };
  }
  return { ok: true, url };
}

export type WafAction = "block" | "challenge" | "log" | "allow";

export interface WafSettingsDecision {
  action: WafAction;
  forward: boolean;
  webhookUrl: string | null;
}

const SEVERITY_RANK: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function clampParanoia(level: number | null | undefined): number {
  const n = Number(level);
  if (!Number.isFinite(n)) return 1;
  return Math.min(4, Math.max(1, Math.floor(n)));
}

export function normalizeDefaultAction(action: string | null | undefined): "block" | "challenge" | "log" {
  if (action === "challenge" || action === "log" || action === "block") return action;
  return "block";
}

/** Rank required before AI enforcement. Level 1 is critical only; level 4 is any threat. */
export function paranoiaMinSeverityRank(level: number): number {
  return 5 - clampParanoia(level);
}

function publicWebhookUrl(raw: string | null | undefined): string | null {
  if (!raw?.trim()) return null;
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.username || url.password) return null;
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || hostIsBlockedName(hostname)) return null;
  const literals = literalIps(hostname);
  if (literals && literals.some((ip) => isBlockedIp(ip))) return null;
  return url.toString();
}

/**
 * Paranoia level and default action apply to AI detections.
 * Explicit regex rules keep their own action.
 * webhook_url is used for high and critical events when the URL is http(s) and not a private or metadata address.
 */
export function applyWafSettings(input: {
  paranoiaLevel: number | null | undefined;
  defaultAction: string | null | undefined;
  webhookUrl: string | null | undefined;
  ai: { isThreat: boolean; severity?: string | null } | null;
  threatSeverity?: string | null;
}): WafSettingsDecision {
  const minRank = paranoiaMinSeverityRank(input.paranoiaLevel ?? 1);
  const defaultAction = normalizeDefaultAction(input.defaultAction);
  let action: WafAction = "allow";
  if (input.ai?.isThreat) {
    const rank = SEVERITY_RANK[(input.ai.severity || "medium").toLowerCase()] ?? 2;
    if (rank >= minRank) action = defaultAction;
  }
  const severity = (input.threatSeverity || (action !== "allow" ? input.ai?.severity : "") || "").toLowerCase();
  const webhookUrl = severity === "high" || severity === "critical"
    ? publicWebhookUrl(input.webhookUrl)
    : null;
  return {
    action,
    forward: action === "allow" || action === "log",
    webhookUrl,
  };
}
