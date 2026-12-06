import dns from "node:dns/promises";
import type { LookupAddress, LookupOptions } from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { ExtractedUrl } from "./forensics";

export interface LiveUrlCheckResult {
  originalUrl: string;
  normalizedUrl: string;
  host: string;
  registrableDomain: string;
  redirectChain: string[];
  finalUrl: string;
  redirectHops: number;
  redirectStatus:
    | "checked"
    | "blocked_private_ip"
    | "unverified"
    | "skipped"
    | "failed";
  redirectReason?: string;
  domainAgeDays: number | null;
  domainAgeLabel: string; // e.g. "14 days", "6.2 years", or "unknown"
  registeredAt: string | null;
}

const MAX_REDIRECT_HOPS = 3;
const LIVE_CHECK_TIMEOUT_MS = 1500;
const TOTAL_LIVE_CHECKS_CAP_MS = 2500;
const ALLOWED_PORTS = new Set(["", "80", "443"]);
const MAX_RDAP_BYTES = 256 * 1024;
const VALID_DOMAIN_RE = /^[a-z0-9.-]{1,253}$/;

export function isBlockedIpAddress(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();

  // Check IPv4-mapped IPv6 like ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (clean.startsWith("::ffff:")) {
    const v4Part = clean.slice(7);
    if (net.isIPv4(v4Part)) {
      return isBlockedIpv4(v4Part);
    }
    return true;
  }

  if (net.isIPv4(clean)) {
    return isBlockedIpv4(clean);
  }

  if (net.isIPv6(clean)) {
    return isBlockedIpv6(clean);
  }

  return true;
}

function isBlockedIpv4(ip: string): boolean {
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = octets;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local/metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a >= 224) return true; // multicast & reserved

  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::" || lower === "::1") return true;
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 ULA
  if (/^fe[89ab]/.test(lower)) return true; // fe80::/10 link-local
  if (lower.startsWith("ff")) return true; // ff00::/8 multicast
  return false;
}

type HostResolution =
  | { status: "safe"; records: LookupAddress[] }
  | { status: "blocked_private_ip" }
  | { status: "unverified" };

async function classifyHostForFetch(hostname: string): Promise<HostResolution> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!cleanHost) return { status: "unverified" };

  if (
    cleanHost === "localhost" ||
    cleanHost.endsWith(".localhost") ||
    cleanHost.endsWith(".local") ||
    cleanHost === "metadata.google.internal"
  ) {
    return { status: "blocked_private_ip" };
  }

  const ipVersion = net.isIP(cleanHost);
  if (ipVersion !== 0) {
    if (isBlockedIpAddress(cleanHost)) {
      return { status: "blocked_private_ip" };
    }
    return {
      status: "safe",
      records: [{ address: cleanHost, family: ipVersion }],
    };
  }

  try {
    const lookupPromise = dns.lookup(cleanHost, { all: true });
    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("DNS timeout")), LIVE_CHECK_TIMEOUT_MS)
    );
    const records = await Promise.race([lookupPromise, timeoutPromise]);
    if (!records || records.length === 0) return { status: "unverified" };

    // Only block when a resolved IP is actually private, loopback, or link-local
    if (records.some((rec) => isBlockedIpAddress(rec.address))) {
      return { status: "blocked_private_ip" };
    }
    return { status: "safe", records };
  } catch {
    return { status: "unverified" };
  }
}

function createPinnedLookup(records: LookupAddress[]) {
  return (
    _hostname: string,
    options: LookupOptions,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number
    ) => void
  ) => {
    const filtered = options.family
      ? records.filter((r) => r.family === options.family)
      : records;
    const chosen = filtered.length > 0 ? filtered : records;

    if (options.all) {
      callback(null, chosen);
      return;
    }
    callback(null, chosen[0].address, chosen[0].family);
  };
}

function pinnedHeadRequest(
  targetUrl: URL,
  verifiedRecords: LookupAddress[]
): Promise<{ statusCode: number; location: string | null }> {
  return new Promise((resolve, reject) => {
    const transport = targetUrl.protocol === "https:" ? https : http;
    const pinnedLookup = createPinnedLookup(verifiedRecords);
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy(new Error("HEAD wall-clock timeout"));
      reject(new Error("HEAD wall-clock timeout"));
    }, LIVE_CHECK_TIMEOUT_MS);

    const req = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname.replace(/^\[|\]$/g, ""),
        port: targetUrl.port ? Number(targetUrl.port) : undefined,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: "HEAD",
        timeout: LIVE_CHECK_TIMEOUT_MS,
        lookup: pinnedLookup as unknown as typeof import("node:dns").lookup,
        headers: {
          "User-Agent": "AIScamShield-LinkInspector/1.0",
        },
        ...(targetUrl.protocol === "https:"
          ? { servername: targetUrl.hostname.replace(/^\[|\]$/g, "") }
          : {}),
      },
      (res) => {
        if (settled) {
          res.resume();
          return;
        }
        settled = true;
        clearTimeout(timer);
        res.resume();
        const rawLoc = res.headers.location;
        const location = Array.isArray(rawLoc) ? rawLoc[0] ?? null : rawLoc ?? null;
        resolve({
          statusCode: res.statusCode ?? 0,
          location,
        });
      }
    );

    req.on("timeout", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.destroy(new Error("HEAD timeout"));
      reject(new Error("HEAD timeout"));
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    req.end();
  });
}

export async function followRedirectsSafely(
  startUrl: string
): Promise<{
  chain: string[];
  finalUrl: string;
  hops: number;
  status: "checked" | "blocked_private_ip" | "unverified" | "failed";
  reason?: string;
}> {
  const chain: string[] = [startUrl];
  let currentUrl = startUrl;

  for (let hop = 0; hop < MAX_REDIRECT_HOPS; hop++) {
    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      return { chain, finalUrl: currentUrl, hops: hop, status: "failed" };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { chain, finalUrl: currentUrl, hops: hop, status: "failed" };
    }

    if (parsed.username || parsed.password) {
      return { chain, finalUrl: currentUrl, hops: hop, status: "blocked_private_ip" };
    }

    if (!ALLOWED_PORTS.has(parsed.port)) {
      return { chain, finalUrl: currentUrl, hops: hop, status: "blocked_private_ip" };
    }

    const hostResolution = await classifyHostForFetch(parsed.hostname);
    if (hostResolution.status === "blocked_private_ip") {
      return {
        chain,
        finalUrl: currentUrl,
        hops: hop,
        status: "blocked_private_ip",
      };
    }
    if (hostResolution.status === "unverified") {
      return {
        chain,
        finalUrl: currentUrl,
        hops: hop,
        status: "unverified",
        reason: "Could not verify redirects",
      };
    }

    try {
      const { statusCode, location } = await pinnedHeadRequest(
        parsed,
        hostResolution.records
      );

      const isRedirect = statusCode >= 300 && statusCode < 400 && Boolean(location);
      if (!isRedirect || !location || location.length > 2048) {
        return {
          chain,
          finalUrl: currentUrl,
          hops: chain.length - 1,
          status: "checked",
        };
      }

      const nextUrl = new URL(location, currentUrl).toString();
      if (chain.includes(nextUrl)) {
        return {
          chain,
          finalUrl: currentUrl,
          hops: chain.length - 1,
          status: "checked",
        };
      }

      chain.push(nextUrl);
      currentUrl = nextUrl;
    } catch {
      return {
        chain,
        finalUrl: currentUrl,
        hops: chain.length - 1,
        status: "failed",
      };
    }
  }

  return {
    chain,
    finalUrl: currentUrl,
    hops: chain.length - 1,
    status: "checked",
  };
}

function formatDomainAge(days: number): string {
  if (days < 1) return "less than 1 day";
  if (days === 1) return "1 day";
  if (days < 60) return `${days} days`;
  const months = Math.round(days / 30);
  if (months < 24) return `${months} months`;
  const years = (days / 365.25).toFixed(1);
  return `${years} years`;
}

export async function lookupDomainAgeRdap(registrableDomain: string): Promise<{
  domainAgeDays: number | null;
  domainAgeLabel: string;
  registeredAt: string | null;
}> {
  if (
    !registrableDomain ||
    net.isIP(registrableDomain) ||
    !VALID_DOMAIN_RE.test(registrableDomain.toLowerCase())
  ) {
    return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
  }

  try {
    const res = await fetch(
      `https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`,
      {
        method: "GET",
        signal: AbortSignal.timeout(LIVE_CHECK_TIMEOUT_MS),
        headers: {
          Accept: "application/rdap+json, application/json",
        },
      }
    );

    if (!res.ok) {
      await res.body?.cancel();
      return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
    }

    const contentLength = Number(res.headers.get("content-length") ?? "0");
    if (contentLength > MAX_RDAP_BYTES) {
      await res.body?.cancel();
      return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
    }

    const rawText = await res.text();
    if (rawText.length > MAX_RDAP_BYTES) {
      return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
    }

    const data = JSON.parse(rawText) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
    };

    const regEvent = data.events?.find(
      (e) => e.eventAction === "registration" || e.eventAction === "created"
    );

    if (!regEvent?.eventDate) {
      return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
    }

    const regMs = Date.parse(regEvent.eventDate);
    if (Number.isNaN(regMs)) {
      return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
    }

    const ageDays = Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)));
    return {
      domainAgeDays: ageDays,
      domainAgeLabel: formatDomainAge(ageDays),
      registeredAt: regEvent.eventDate,
    };
  } catch {
    return { domainAgeDays: null, domainAgeLabel: "unknown", registeredAt: null };
  }
}

export async function runLiveUrlChecks(
  extractedUrls: ExtractedUrl[]
): Promise<LiveUrlCheckResult[]> {
  if (extractedUrls.length === 0) return [];

  const targets = extractedUrls.slice(0, 3);

  const fallbackResults: LiveUrlCheckResult[] = targets.map((u) => ({
    originalUrl: u.raw,
    normalizedUrl: u.normalizedUrl,
    host: u.host,
    registrableDomain: u.registrableDomain,
    redirectChain: [u.normalizedUrl],
    finalUrl: u.normalizedUrl,
    redirectHops: 0,
    redirectStatus: u.shouldLiveCheck || u.source === "url_input" ? "unverified" : "skipped",
    redirectReason:
      u.shouldLiveCheck || u.source === "url_input"
        ? "Could not verify redirects"
        : undefined,
    domainAgeDays: null,
    domainAgeLabel: "unknown",
    registeredAt: null,
  }));

  const checksPromise = Promise.all(
    targets.map(async (u, idx): Promise<LiveUrlCheckResult> => {
      const shouldTrace = u.shouldLiveCheck || u.source === "url_input";

      if (u.isIpLiteral) {
        const cleanIp = u.host.replace(/^\[|\]$/g, "");
        if (isBlockedIpAddress(cleanIp)) {
          return {
            originalUrl: u.raw,
            normalizedUrl: u.normalizedUrl,
            host: u.host,
            registrableDomain: u.registrableDomain,
            redirectChain: [u.normalizedUrl],
            finalUrl: u.normalizedUrl,
            redirectHops: 0,
            redirectStatus: "blocked_private_ip",
            domainAgeDays: null,
            domainAgeLabel: "unknown",
            registeredAt: null,
          };
        }
      }

      const [redirectOutcome, rdapOutcome] = await Promise.all([
        shouldTrace
          ? followRedirectsSafely(u.normalizedUrl)
          : Promise.resolve({
              chain: [u.normalizedUrl],
              finalUrl: u.normalizedUrl,
              hops: 0,
              status: "skipped" as const,
              reason: undefined,
            }),
        lookupDomainAgeRdap(u.registrableDomain),
      ]);

      const out: LiveUrlCheckResult = {
        originalUrl: u.raw,
        normalizedUrl: u.normalizedUrl,
        host: u.host,
        registrableDomain: u.registrableDomain,
        redirectChain: redirectOutcome.chain,
        finalUrl: redirectOutcome.finalUrl,
        redirectHops: redirectOutcome.hops,
        redirectStatus: redirectOutcome.status,
        redirectReason: redirectOutcome.reason,
        domainAgeDays: rdapOutcome.domainAgeDays,
        domainAgeLabel: rdapOutcome.domainAgeLabel,
        registeredAt: rdapOutcome.registeredAt,
      };
      fallbackResults[idx] = out;
      return out;
    })
  );

  let capTimer: ReturnType<typeof setTimeout> | undefined;
  const capPromise = new Promise<LiveUrlCheckResult[]>((resolve) => {
    capTimer = setTimeout(() => resolve(fallbackResults), TOTAL_LIVE_CHECKS_CAP_MS);
  });

  const results = await Promise.race([checksPromise, capPromise]);
  if (capTimer) clearTimeout(capTimer);
  return results;
}
