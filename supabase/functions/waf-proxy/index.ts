import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  applyWafSettings,
  assertSafeFetchUrl,
  buildBlockPage,
  buildForwardHeaders,
  buildUpstreamUrl,
  escapeHtml,
  inspectableQuery,
  peerIpFromConnInfo,
  resolveClientIp,
  ruleMatches,
  safeHeaderValue,
  verifyJwtHs256,
} from "../_shared/waf-security.ts";

// ──────────────────────────────────────────────
// GEO-IP CACHE & RATE LIMITING
// ──────────────────────────────────────────────
interface GeoResult {
  lat: number | null;
  lng: number | null;
  country: string | null;
  source: "ip-api" | "unavailable";
  cachedAt: number;
}

const GEO_CACHE = new Map<string, GeoResult>();
const GEO_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const GEO_CACHE_MAX = 2000;
let geoRequestsThisMinute = 0;
let geoMinuteWindowStart = Date.now();
const GEO_RATE_LIMIT_PER_MINUTE = 40; // ip-api free tier: 45/min, keep headroom

function evictStaleGeoCache() {
  const now = Date.now();
  for (const [key, val] of GEO_CACHE) {
    if (now - val.cachedAt > GEO_CACHE_TTL_MS) GEO_CACHE.delete(key);
  }
  // Hard cap
  if (GEO_CACHE.size > GEO_CACHE_MAX) {
    const oldest = [...GEO_CACHE.entries()].sort((a, b) => a[1].cachedAt - b[1].cachedAt);
    for (let i = 0; i < oldest.length - GEO_CACHE_MAX; i++) GEO_CACHE.delete(oldest[i][0]);
  }
}

async function lookupGeoIp(ip: string): Promise<GeoResult> {
  // Check cache first
  const cached = GEO_CACHE.get(ip);
  if (cached && Date.now() - cached.cachedAt < GEO_CACHE_TTL_MS) return cached;

  // Rate limit check
  const now = Date.now();
  if (now - geoMinuteWindowStart > 60_000) {
    geoRequestsThisMinute = 0;
    geoMinuteWindowStart = now;
  }
  if (geoRequestsThisMinute >= GEO_RATE_LIMIT_PER_MINUTE) {
    const fallback: GeoResult = { lat: null, lng: null, country: null, source: "unavailable", cachedAt: now };
    return fallback;
  }

  // Skip private/invalid IPs
  if (!ip || ip === "unknown" || ip === "127.0.0.1" || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("172.")) {
    const fallback: GeoResult = { lat: null, lng: null, country: null, source: "unavailable", cachedAt: now };
    GEO_CACHE.set(ip, fallback);
    return fallback;
  }

  geoRequestsThisMinute++;

  try {
    const geoRes = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,lat,lon`, {
      signal: AbortSignal.timeout(2500),
    });
    if (geoRes.ok) {
      const geo = await geoRes.json();
      if (geo.status === "success") {
        const result: GeoResult = { lat: geo.lat, lng: geo.lon, country: geo.country, source: "ip-api", cachedAt: now };
        GEO_CACHE.set(ip, result);
        evictStaleGeoCache();
        return result;
      }
    }
  } catch (e) {
    console.error("Geo-IP lookup failed:", e);
  }

  const fallback: GeoResult = { lat: null, lng: null, country: null, source: "unavailable", cachedAt: now };
  GEO_CACHE.set(ip, fallback);
  return fallback;
}

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-deflectra-site-id, x-forwarded-for, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, PATCH, OPTIONS",
};

function returnBlocked(reason: string, severity: string, rule: string, ip: string, path: string, method: string, action: "blocked" | "challenged" = "blocked") {
  return new Response(buildBlockPage(reason, severity, rule, ip, path, method), {
    status: 403,
    headers: {
      ...corsHeaders,
      "Content-Type": "text/html; charset=utf-8",
      "X-Deflectra-Action": action,
      "X-Deflectra-Rule": safeHeaderValue(rule),
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "Referrer-Policy": "no-referrer",
    },
  });
}

async function resolveHost(hostname: string): Promise<string[]> {
  const lookups = await Promise.all([
    Deno.resolveDns(hostname, "A").catch(() => [] as string[]),
    Deno.resolveDns(hostname, "AAAA").catch(() => [] as string[]),
  ]);
  return [...lookups[0], ...lookups[1]];
}

serve(async (req, connInfo) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });

  const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const supabase = createClient(supabaseUrl, serviceKey);

  try {
    const url = new URL(req.url);
    const siteId = req.headers.get("x-deflectra-site-id") || url.searchParams.get("site_id");
    const targetPath = url.searchParams.get("path") || "/";

    if (!siteId) {
      return new Response(JSON.stringify({
        error: "Missing site_id. Set x-deflectra-site-id header or ?site_id= query param.",
      }), { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    // Look up the protected site
    const { data: site, error: siteError } = await supabase
      .from("protected_sites").select("*").eq("id", siteId).single();

    if (siteError || !site) {
      return new Response(JSON.stringify({ error: "Site not found or not protected by Deflectra." }), {
        status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const trustedHops = Number(Deno.env.get("TRUSTED_PROXY_HOPS") ?? "0");
    const clientIp = resolveClientIp({
      peerIp: peerIpFromConnInfo(connInfo),
      forwardedFor: req.headers.get("x-forwarded-for"),
      trustedProxyHops: Number.isFinite(trustedHops) ? trustedHops : 0,
    });
    const userAgent = req.headers.get("user-agent") || "unknown";
    const requestMethod = req.method;
    const requestBody = req.method !== "GET" && req.method !== "HEAD"
      ? await req.text().catch(() => "") : "";
    const authHeader = req.headers.get("authorization") || "";

    let geoData = { lat: null as number | null, lng: null as number | null, country: null as string | null };
    let geoSource: "ip-api" | "unavailable" = "unavailable";

    // ──────────────────────────────────────────────
    // GEO-IP LOOKUP: Real geolocation via ip-api.com
    // ──────────────────────────────────────────────
    {
      const geo = await lookupGeoIp(clientIp);
      geoData = { lat: geo.lat, lng: geo.lng, country: geo.country };
      geoSource = geo.source;
    }

    let blocked = false;
    let challenged = false;
    let blockReason = "";
    let blockSeverity = "high";
    let blockRule = "";
    let matchedEndpoint: any = null;
    let matchedRule: any = null;

    // ──────────────────────────────────────────────
    // 0. LOAD WAF SETTINGS
    // ──────────────────────────────────────────────
    const { data: wafSettings } = await supabase
      .from("waf_settings")
      .select("*")
      .eq("user_id", site.user_id)
      .maybeSingle();

    const aiDetectionEnabled = wafSettings?.ai_detection_enabled ?? true;
    const apiProtectionEnabled = wafSettings?.api_protection_enabled ?? true;
    const rateLimitingEnabled = wafSettings?.rate_limiting_enabled ?? true;

    // ──────────────────────────────────────────────
    // 1. API SHIELD: Check endpoint-specific protections
    // ──────────────────────────────────────────────
    if (apiProtectionEnabled) {
    const { data: apiEndpoints } = await supabase
      .from("api_endpoints")
      .select("*")
      .eq("user_id", site.user_id);

    // Find matching endpoint by path (fuzzy match — endpoint path is a prefix/suffix of targetPath)
    matchedEndpoint = (apiEndpoints || []).find((ep: any) => {
      return targetPath.includes(ep.path) || ep.path.includes(targetPath);
    });

    if (matchedEndpoint) {
      // ── JWT INSPECTION ──
      if (matchedEndpoint.jwt_inspection) {
        const jwtSecret = Deno.env.get("WAF_JWT_SECRET") || Deno.env.get("SUPABASE_JWT_SECRET") || "";
        const presented = /^Bearer\s+\S+/i.test(authHeader);
        const token = authHeader.replace(/^Bearer\s+/i, "");
        if (!presented) {
          blocked = true;
          blockReason = "Missing or invalid JWT token";
          blockSeverity = "high";
          blockRule = "JWT Inspection";
        } else {
          const verified = await verifyJwtHs256(token, jwtSecret);
          if (!verified.ok) {
            blocked = true;
            blockReason = verified.reason === "expired"
              ? "Expired JWT token"
              : verified.reason === "unverified"
                ? "JWT signature could not be verified"
                : "Invalid JWT signature";
            blockSeverity = verified.reason === "expired" ? "medium" : "high";
            blockRule = "JWT Inspection";
          }
        }
      }

      // ── SCHEMA VALIDATION ──
      if (!blocked && matchedEndpoint.schema_validation && matchedEndpoint.method === "POST") {
        if (requestMethod === "POST" || requestMethod === "PUT" || requestMethod === "PATCH") {
          if (requestBody) {
            try {
              const parsed = JSON.parse(requestBody);
              // Validate: must be a proper object, not a primitive or array of primitives
              if (typeof parsed !== "object" || parsed === null) {
                blocked = true;
                blockReason = "Invalid request body — expected JSON object";
                blockSeverity = "medium";
                blockRule = "Schema Validation";
              }
              // Check for suspiciously large payloads (> 1MB)
              if (requestBody.length > 1_000_000) {
                blocked = true;
                blockReason = "Request body exceeds maximum size (1MB)";
                blockSeverity = "medium";
                blockRule = "Schema Validation";
              }
            } catch {
              blocked = true;
              blockReason = "Malformed JSON in request body";
              blockSeverity = "medium";
              blockRule = "Schema Validation";
            }
          }
        }
      }

      // Update requests_today counter
      await supabase
        .from("api_endpoints")
        .update({ requests_today: (matchedEndpoint.requests_today || 0) + 1 })
        .eq("id", matchedEndpoint.id);

      if (blocked) {
        // Update blocked_today counter
        await supabase
          .from("api_endpoints")
          .update({ blocked_today: (matchedEndpoint.blocked_today || 0) + 1 })
          .eq("id", matchedEndpoint.id);
      }
    }

    } // end apiProtectionEnabled

    // ──────────────────────────────────────────────
    // 2. RATE LIMITING: Per-IP request counting
    // ──────────────────────────────────────────────
    if (!blocked && rateLimitingEnabled) {
      const { data: rateLimitRules } = await supabase
        .from("rate_limit_rules")
        .select("*")
        .eq("user_id", site.user_id)
        .eq("enabled", true);

      for (const rule of (rateLimitRules || [])) {
        // Check if this rule's path matches the target
        if (targetPath.includes(rule.path) || rule.path === "*" || rule.path === "/") {
          const windowStart = new Date(Date.now() - rule.window_seconds * 1000).toISOString();

          // Count recent hits from this IP for this path
          const { count } = await supabase
            .from("rate_limit_hits")
            .select("*", { count: "exact", head: true })
            .eq("user_id", site.user_id)
            .eq("client_ip", clientIp)
            .eq("path", rule.path)
            .gte("created_at", windowStart);

          if ((count || 0) >= rule.max_requests) {
            blocked = true;
            blockReason = `Rate limit exceeded: ${rule.max_requests} requests per ${rule.window_seconds}s`;
            blockSeverity = "medium";
            blockRule = `Rate Limit: ${rule.name}`;

            // Update triggered count
            await supabase
              .from("rate_limit_rules")
              .update({ triggered_count: rule.triggered_count + 1 })
              .eq("id", rule.id);
            break;
          }

          // Log this hit for rate counting
          await supabase.from("rate_limit_hits").insert({
            user_id: site.user_id,
            client_ip: clientIp,
            path: rule.path,
          });
        }
      }
    }

    // ──────────────────────────────────────────────
    // 3. WAF RULES: Regex pattern matching
    // ──────────────────────────────────────────────
    if (!blocked) {
      const { data: rules } = await supabase
        .from("waf_rules").select("*")
        .eq("user_id", site.user_id).eq("enabled", true)
        .order("priority", { ascending: true });

      const inspection = {
        path: targetPath,
        body: requestBody,
        userAgent,
        query: inspectableQuery(url.searchParams),
      };
      for (const rule of (rules || [])) {
        try {
          if (ruleMatches(rule.pattern, inspection)) {
            matchedRule = rule;
            if (rule.rule_type === "block") {
              blocked = true;
              blockReason = rule.name;
              blockSeverity = rule.severity;
              blockRule = rule.name;
            } else if (rule.rule_type === "challenge") {
              challenged = true;
              blockReason = rule.name;
              blockSeverity = rule.severity;
              blockRule = rule.name;
            }
            break;
          }
        } catch { /* invalid regex */ }
      }
    }

    // ──────────────────────────────────────────────
    // 4. AI ANALYSIS: For requests not caught by rules
    // ──────────────────────────────────────────────
    let aiAnalysis: any = null;
    const LOVABLE_API_KEY = Deno.env.get("LOVABLE_API_KEY");

    if (!blocked && !matchedRule && LOVABLE_API_KEY && aiDetectionEnabled) {
      try {
        const aiResponse = await fetch("https://ai.gateway.lovable.dev/v1/chat/completions", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${LOVABLE_API_KEY}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            model: "google/gemini-3-flash-preview",
            messages: [
              {
                role: "system",
                content: `You are DEFLECTRA WAF. Classify this HTTP request as safe or threat. Respond with tool call only.`
              },
              {
                role: "user",
                content: `Method: ${requestMethod}\nPath: ${targetPath}\nBody: ${requestBody.slice(0, 500)}\nUser-Agent: ${userAgent}\nIP: ${clientIp}`
              }
            ],
            tools: [{
              type: "function",
              function: {
                name: "classify",
                description: "Classify the HTTP request as safe or threat",
                parameters: {
                  type: "object",
                  properties: {
                    is_threat: { type: "boolean" },
                    threat_type: { type: "string" },
                    severity: { type: "string", enum: ["critical", "high", "medium", "low"] },
                    action: { type: "string", enum: ["blocked", "challenged", "logged", "allowed"] },
                    confidence: { type: "number" },
                    reason: { type: "string" },
                  },
                  required: ["is_threat", "threat_type", "severity", "action", "confidence", "reason"],
                  additionalProperties: false
                }
              }
            }],
            tool_choice: { type: "function", function: { name: "classify" } },
          }),
        });

        if (aiResponse.ok) {
          const aiResult = await aiResponse.json();
          const toolCall = aiResult.choices?.[0]?.message?.tool_calls?.[0];
          if (toolCall) {
            aiAnalysis = JSON.parse(toolCall.function.arguments);
            const aiDecision = applyWafSettings({
              paranoiaLevel: wafSettings?.paranoia_level,
              defaultAction: wafSettings?.default_action,
              webhookUrl: wafSettings?.webhook_url,
              ai: { isThreat: !!aiAnalysis.is_threat, severity: aiAnalysis.severity },
            });
            if (aiDecision.action === "block") {
              blocked = true;
              blockReason = aiAnalysis.reason;
              blockSeverity = aiAnalysis.severity;
              blockRule = "AI Detection";
            } else if (aiDecision.action === "challenge") {
              challenged = true;
              blockReason = aiAnalysis.reason;
              blockSeverity = aiAnalysis.severity;
              blockRule = "AI Detection";
            }
          }
        }
      } catch (e) {
        console.error("AI analysis error:", e);
      }
    }

    // ──────────────────────────────────────────────
    // 5. LOGGING: Record threats
    // ──────────────────────────────────────────────
    const isThreat = blocked || matchedRule || aiAnalysis?.is_threat;
    if (isThreat) {
      await supabase.from("threat_logs").insert({
        user_id: site.user_id,
        site_id: site.id,
        source_ip: clientIp,
        source_lat: geoData.lat,
        source_lng: geoData.lng,
        source_country: geoData.country,
        threat_type: blockRule || matchedRule?.category || aiAnalysis?.threat_type || "unknown",
        severity: (blocked || challenged)
          ? (blockSeverity || "medium")
          : (matchedRule?.severity || aiAnalysis?.severity || "medium"),
        action_taken: blocked ? "blocked" : challenged ? "challenged" : "logged",
        request_path: targetPath,
        request_method: requestMethod,
        user_agent: userAgent,
        rule_id: matchedRule?.id || null,
        details: {
          matched_rule: matchedRule?.name || null,
          ai_analysis: aiAnalysis || null,
          block_reason: blockReason || null,
          block_rule: blockRule || null,
          jwt_checked: matchedEndpoint?.jwt_inspection || false,
          schema_checked: matchedEndpoint?.schema_validation || false,
          rate_limited: blockRule?.startsWith("Rate Limit") || false,
          blocked,
          geo_source: geoSource,
        },
      });

      await supabase
        .from("protected_sites")
        .update({ threats_blocked: site.threats_blocked + 1 })
        .eq("id", site.id);

      // ──────────────────────────────────────────────
      // 5b. EMAIL ALERT: Send via Resend for high/critical threats
      // ──────────────────────────────────────────────
      const effectiveSeverity = (blocked || challenged)
        ? (blockSeverity || "medium")
        : (matchedRule?.severity || aiAnalysis?.severity || "medium");
      if (wafSettings?.resend_api_key && wafSettings?.alert_email && (effectiveSeverity === "critical" || effectiveSeverity === "high")) {
        try {
          const threatType = escapeHtml(String(blockRule || matchedRule?.category || aiAnalysis?.threat_type || "unknown"));
          const emailHtml = `
            <div style="font-family:system-ui,sans-serif;max-width:560px;margin:0 auto;padding:24px;">
              <div style="background:#0a0e1a;border-radius:12px;padding:24px;color:#e2e8f0;">
                <h2 style="margin:0 0 8px;color:#06b6d4;">Deflectra WAF — Threat Blocked</h2>
                <p style="margin:0 0 16px;color:#94a3b8;font-size:14px;">A <strong style="color:${effectiveSeverity === 'critical' ? '#f87171' : '#fb923c'}">${escapeHtml(effectiveSeverity.toUpperCase())}</strong> severity threat was detected and blocked.</p>
                <table style="width:100%;border-collapse:collapse;font-size:13px;">
                  <tr><td style="padding:6px 0;color:#64748b;width:120px;">Threat Type</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${threatType}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Source IP</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${escapeHtml(clientIp)}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Country</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${escapeHtml(geoData.country || "Unknown")}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Request</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${escapeHtml(requestMethod)} ${escapeHtml(targetPath)}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Action</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${blocked ? "BLOCKED" : challenged ? "CHALLENGED" : "LOGGED"}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Reason</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${escapeHtml(blockReason || "Pattern match")}</td></tr>
                  <tr><td style="padding:6px 0;color:#64748b;">Site</td><td style="padding:6px 0;color:#e2e8f0;font-family:monospace;">${escapeHtml(String(site.name))} (${escapeHtml(String(site.url))})</td></tr>
                </table>
              </div>
              <p style="margin:16px 0 0;font-size:11px;color:#6b7280;text-align:center;">Deflectra — Adaptive Web Shield</p>
            </div>`;

          await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${wafSettings.resend_api_key}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              from: "Deflectra WAF <onboarding@resend.dev>",
              to: [wafSettings.alert_email],
              subject: `[${effectiveSeverity.toUpperCase()}] threat blocked — ${clientIp}`,
              html: emailHtml,
            }),
          });
        } catch (emailErr) {
          console.error("Email alert failed:", emailErr);
        }
      }

      const webhookDecision = applyWafSettings({
        paranoiaLevel: wafSettings?.paranoia_level,
        defaultAction: wafSettings?.default_action,
        webhookUrl: wafSettings?.webhook_url,
        ai: null,
        threatSeverity: effectiveSeverity,
      });
      if (webhookDecision.webhookUrl) {
        try {
          const safeHook = await assertSafeFetchUrl(webhookDecision.webhookUrl, resolveHost);
          if (safeHook.ok) {
            await fetch(safeHook.url, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              redirect: "manual",
              signal: AbortSignal.timeout(3000),
              body: JSON.stringify({
                source: "deflectra",
                severity: effectiveSeverity,
                action: blocked ? "blocked" : challenged ? "challenged" : "logged",
                reason: blockReason || matchedRule?.name || aiAnalysis?.reason || null,
                ip: clientIp,
                path: targetPath,
                method: requestMethod,
                site: site.name,
              }),
            });
          }
        } catch (webhookErr) {
          console.error("Webhook alert failed:", webhookErr);
        }
      }
    }

    // ──────────────────────────────────────────────
    // 6. BLOCK or FORWARD
    // ──────────────────────────────────────────────
    if (blocked) {
      return returnBlocked(blockReason, blockSeverity, blockRule, clientIp, targetPath, requestMethod, "blocked");
    }
    if (challenged) {
      return returnBlocked(blockReason, blockSeverity, blockRule, clientIp, targetPath, requestMethod, "challenged");
    }

    const upstream = buildUpstreamUrl(site.url, targetPath, url.searchParams);
    if (!upstream.ok) {
      return returnBlocked(
        "Upstream host is fixed and cannot be overridden",
        "high",
        "Upstream Host Lock",
        clientIp,
        targetPath,
        requestMethod,
      );
    }

    try {
      const forwardHeaders = buildForwardHeaders(req.headers, clientIp);
      if (requestBody && !forwardHeaders.has("content-type")) {
        forwardHeaders.set("content-type", req.headers.get("content-type") || "application/json");
      }
      const originResponse = await fetch(upstream.url, {
        method: requestMethod,
        headers: forwardHeaders,
        ...(requestBody ? { body: requestBody } : {}),
      });

      const responseBody = await originResponse.text();
      return new Response(responseBody, {
        status: originResponse.status,
        headers: {
          ...corsHeaders,
          "Content-Type": originResponse.headers.get("content-type") || "text/plain",
          "X-Deflectra-Action": isThreat ? "logged" : "allowed",
          "X-Deflectra-Protected": "true",
        },
      });
    } catch (fetchError) {
      return new Response(JSON.stringify({
        error: "Failed to reach origin server",
        origin: upstream.url,
        message: fetchError instanceof Error ? fetchError.message : "Unknown error",
      }), { status: 502, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

  } catch (e) {
    console.error("waf-proxy error:", e);
    return new Response(JSON.stringify({ error: e instanceof Error ? e.message : "Unknown error" }), {
      status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
