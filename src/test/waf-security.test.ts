import { readFileSync } from "node:fs";
import path from "node:path";
import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  applyWafSettings,
  assertSafeFetchUrl,
  authorizeDashboardUser,
  authorizeServiceCaller,
  buildBlockPage,
  buildForwardHeaders,
  buildUpstreamUrl,
  resolveClientIp,
  ruleMatches,
  verifyJwtHs256,
} from "../../supabase/functions/_shared/waf-security";

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto });
}

const SEEDED_SCANNER_PATTERN = "(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|metasploit)";
const proxySource = readFileSync(path.join(process.cwd(), "supabase/functions/waf-proxy/index.ts"), "utf8");
const generateSource = readFileSync(path.join(process.cwd(), "supabase/functions/auto-generate-fields/index.ts"), "utf8");
const weeklySource = readFileSync(path.join(process.cwd(), "supabase/functions/weekly-summary/index.ts"), "utf8");
const setupSource = readFileSync(path.join(process.cwd(), "supabase/functions/auto-setup-waf/index.ts"), "utf8");

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function jsonToBase64Url(value: object): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function signHs256(payload: object, secret: string): Promise<string> {
  const encoded = `${jsonToBase64Url({ alg: "HS256", typ: "JWT" })}.${jsonToBase64Url(payload)}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(encoded)));
  return `${encoded}.${bytesToBase64Url(signature)}`;
}

describe("block page escaping", () => {
  it("escapes request values written into the block page", () => {
    const html = buildBlockPage(
      `<script>alert(1)</script>`,
      `high"><img src=x onerror=alert(1)>`,
      `</span><img src=x onerror=alert(1)>`,
      `1.2.3.4`,
      `/search?q=<svg onload=alert(1)>`,
      `GET"><script>alert(1)</script>`,
    );

    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<svg onload");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;svg onload=alert(1)&gt;");
    expect(html).toContain("badge high");
    expect(html).not.toContain(`"><img`);
    expect(proxySource).toContain("buildBlockPage");
    expect(proxySource).not.toContain("function decodeJwt");
  });
});

describe("upstream host lock", () => {
  it("blocks a path that would redirect the forwarded request to another host", () => {
    const naive = new URL("https://app.example" + "@evil.com/admin");
    expect(naive.host).toBe("evil.com");

    const attacked = buildUpstreamUrl(
      "https://app.example",
      "@evil.com/admin",
      new URLSearchParams("site_id=abc&path=@evil.com/admin&q=1"),
    );
    expect(attacked.ok).toBe(false);
    if (attacked.ok === false) expect(attacked.reason).toBe("host_override");

    expect(buildUpstreamUrl("https://app.example", "https://evil.com/admin", new URLSearchParams()).ok).toBe(false);
    expect(buildUpstreamUrl("https://app.example", "//evil.com/admin", new URLSearchParams()).ok).toBe(false);

    const allowed = buildUpstreamUrl(
      "https://app.example",
      "/users/@me",
      new URLSearchParams("site_id=abc&path=/users/@me&q=hello&page=2"),
    );
    expect(allowed.ok).toBe(true);
    if (allowed.ok) {
      const url = new URL(allowed.url);
      expect(url.host).toBe("app.example");
      expect(url.pathname).toBe("/users/@me");
      expect(url.searchParams.get("q")).toBe("hello");
      expect(url.searchParams.get("page")).toBe("2");
      expect(url.searchParams.get("site_id")).toBeNull();
      expect(url.searchParams.get("path")).toBeNull();
    }
    expect(proxySource).toContain("buildUpstreamUrl");
  });
});

describe("client ip", () => {
  it("ignores a caller-supplied x-forwarded-for value", () => {
    expect(resolveClientIp({
      peerIp: "198.51.100.10",
      forwardedFor: "203.0.113.5",
      trustedProxyHops: 0,
    })).toBe("198.51.100.10");

    expect(resolveClientIp({
      peerIp: null,
      forwardedFor: "203.0.113.5, 198.51.100.8",
      trustedProxyHops: 0,
    })).toBe("unknown");

    expect(proxySource).toContain("resolveClientIp");
    expect(proxySource).not.toContain('req.headers.get("x-forwarded-for")?.split');
  });
});

describe("request forwarding", () => {
  it("forwards authorization, cookies, and extra query params and drops hop-by-hop headers", () => {
    const incoming = new Headers();
    incoming.set("authorization", "Bearer secret-token");
    incoming.set("cookie", "session=abc");
    incoming.set("user-agent", "Mozilla/5.0");
    incoming.set("connection", "close, x-custom");
    incoming.set("x-custom", "drop-me");
    incoming.set("keep-alive", "timeout=5");
    incoming.set("transfer-encoding", "chunked");
    incoming.set("x-forwarded-for", "203.0.113.5");

    const forwarded = buildForwardHeaders(incoming, "198.51.100.10");
    expect(forwarded.get("authorization")).toBe("Bearer secret-token");
    expect(forwarded.get("cookie")).toBe("session=abc");
    expect(forwarded.get("user-agent")).toBe("Mozilla/5.0");
    expect(forwarded.get("connection")).toBeNull();
    expect(forwarded.get("keep-alive")).toBeNull();
    expect(forwarded.get("transfer-encoding")).toBeNull();
    expect(forwarded.get("x-custom")).toBeNull();
    expect(forwarded.get("x-forwarded-for")).toBe("198.51.100.10");
    expect(proxySource).toContain("buildForwardHeaders");
  });
});

describe("jwt verification", () => {
  it("rejects a forged JWT and accepts one signed with the configured secret", async () => {
    const secret = "waf-jwt-secret-for-tests";
    const token = await signHs256({ sub: "user-1", exp: Math.floor(Date.now() / 1000) + 120 }, secret);
    const forged = await signHs256({ sub: "attacker", exp: Math.floor(Date.now() / 1000) + 120 }, "different-secret");
    const [header, payload, signature] = token.split(".");
    const mutated = `${header}.${payload}.${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;
    const noneAlg = `${jsonToBase64Url({ alg: "none", typ: "JWT" })}.${jsonToBase64Url({ sub: "attacker" })}.`;

    expect((await verifyJwtHs256(forged, secret)).ok).toBe(false);
    const mutatedResult = await verifyJwtHs256(mutated, secret);
    expect(mutatedResult.ok).toBe(false);
    if (mutatedResult.ok === false) expect(mutatedResult.reason).toBe("invalid_signature");
    expect((await verifyJwtHs256(noneAlg, secret)).ok).toBe(false);
    const unsigned = await verifyJwtHs256(token, "");
    expect(unsigned.ok).toBe(false);
    if (unsigned.ok === false) expect(unsigned.reason).toBe("unverified");

    const accepted = await verifyJwtHs256(token, secret);
    expect(accepted.ok).toBe(true);
    if (accepted.ok) expect(accepted.payload.sub).toBe("user-1");
    expect(proxySource).toContain("verifyJwtHs256");
  });
});

describe("function auth and ssrf", () => {
  it("rejects unauthenticated function calls", async () => {
    const dashboard = await authorizeDashboardUser(null, async () => {
      throw new Error("verifier should not run without a bearer token");
    });
    expect(dashboard).toEqual({ ok: false, status: 401, error: "Unauthorized" });

    const forged = await authorizeDashboardUser("Bearer forged.jwt.token", async () => null);
    expect(forged.ok).toBe(false);
    if (forged.ok === false) expect(forged.status).toBe(401);

    const weekly = authorizeServiceCaller(null, { serviceRoleKey: "real-service-role-key" });
    expect(weekly.ok).toBe(false);
    const weeklyForged = authorizeServiceCaller("Bearer forged-token", { serviceRoleKey: "real-service-role-key" });
    expect(weeklyForged.ok).toBe(false);
    if (weeklyForged.ok === false) expect(weeklyForged.status).toBe(401);
    expect(authorizeServiceCaller("Bearer real-service-role-key", { serviceRoleKey: "real-service-role-key" }).ok).toBe(true);

    expect(generateSource).toContain("authorizeDashboardUser");
    expect(weeklySource).toContain("authorizeServiceCaller");
  });

  it("blocks SSRF to the metadata address 169.254.169.254", async () => {
    const metadata = await assertSafeFetchUrl("http://169.254.169.254/latest/meta-data/");
    expect(metadata.ok).toBe(false);
    if (metadata.ok === false) expect(metadata.reason).toBe("private_or_metadata");

    expect((await assertSafeFetchUrl("https://169.254.169.254/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://169.254.169.254", async () => ["1.1.1.1"])).ok).toBe(false);
    expect((await assertSafeFetchUrl("file:///etc/passwd")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://127.0.0.1/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://2852039166/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://10.1.2.3/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://192.168.1.1/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://172.16.0.1/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://[::1]/")).ok).toBe(false);
    expect((await assertSafeFetchUrl("http://metadata.google.internal/")).ok).toBe(false);

    const rebinding = await assertSafeFetchUrl("http://evil.example/latest/meta-data/", async () => ["169.254.169.254"]);
    expect(rebinding.ok).toBe(false);

    const publicIp = await assertSafeFetchUrl("http://8.8.8.8/");
    expect(publicIp.ok).toBe(true);

    expect(generateSource).toContain("assertSafeFetchUrl");
    expect(setupSource).toContain("assertSafeFetchUrl");
    expect(setupSource).not.toContain('redirect: "follow"');
  });
});

describe("dashboard settings and scanner user-agent", () => {
  it("honors paranoia level, default action, and webhook URL", () => {
    const blocked = applyWafSettings({
      paranoiaLevel: 2,
      defaultAction: "block",
      webhookUrl: "https://hooks.example/alert",
      ai: { isThreat: true, severity: "high" },
      threatSeverity: "high",
    });
    expect(blocked.action).toBe("block");
    expect(blocked.forward).toBe(false);
    expect(blocked.webhookUrl).toBe("https://hooks.example/alert");

    const belowThreshold = applyWafSettings({
      paranoiaLevel: 1,
      defaultAction: "block",
      webhookUrl: "https://hooks.example/alert",
      ai: { isThreat: true, severity: "high" },
      threatSeverity: "high",
    });
    expect(belowThreshold.action).toBe("allow");
    expect(belowThreshold.forward).toBe(true);

    const logOnly = applyWafSettings({
      paranoiaLevel: 4,
      defaultAction: "log",
      webhookUrl: "https://hooks.example/alert",
      ai: { isThreat: true, severity: "critical" },
      threatSeverity: "critical",
    });
    expect(logOnly.action).toBe("log");
    expect(logOnly.forward).toBe(true);
    expect(logOnly.webhookUrl).toBe("https://hooks.example/alert");

    const challenge = applyWafSettings({
      paranoiaLevel: 3,
      defaultAction: "challenge",
      webhookUrl: "http://169.254.169.254/latest",
      ai: { isThreat: true, severity: "medium" },
      threatSeverity: "medium",
    });
    expect(challenge.action).toBe("challenge");
    expect(challenge.forward).toBe(false);
    expect(challenge.webhookUrl).toBeNull();
    expect(proxySource).toContain("applyWafSettings");
  });

  it("matches the seeded scanner-name rule against the User-Agent header", () => {
    expect(ruleMatches(SEEDED_SCANNER_PATTERN, {
      path: "/",
      body: "",
      userAgent: "sqlmap/1.7.0#stable (http://sqlmap.org)",
    })).toBe(true);

    expect(ruleMatches(SEEDED_SCANNER_PATTERN, {
      path: "/index.html",
      body: "hello",
      userAgent: "Mozilla/5.0",
    })).toBe(false);

    const pathAndBodyOnly = `/ ${""}`;
    expect(new RegExp(SEEDED_SCANNER_PATTERN, "i").test(pathAndBodyOnly)).toBe(false);
    expect(proxySource).toContain("ruleMatches");
    expect(proxySource).not.toContain("const checkString = `${targetPath} ${requestBody}`");
  });
});
