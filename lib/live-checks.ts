import dns from "node:dns/promises";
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
const LIVE_CHECK_TIMEOUT_MS = 2000;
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

  // 0.0.0.0/8 ("this" network)
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC1918 private)
  if (a === 10) return true;
  // 100.64.0.0/10 (CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC1918 private)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24, 192.0.2.0/24
  if (a === 192 && b === 0) return true;
  // 192.168.0.0/16 (RFC1918 private)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  if (a >= 224) return true;

  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::" || lower === "::1") return true;
  // Unique local fc00::/7 (fc.. or fd..)
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
  // Link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab]/.test(lower)) return true;
  // Multicast ff00::/8
  if (lower.startsWith("ff")) return true;
  return false;
}

type HostSafetyClassification = "safe" | "blocked_private_ip" | "unverified";

async function classifyHostForFetch(
  hostname: string
): Promise<HostSafetyClassification> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!cleanHost) return "unverified";

  if (
    cleanHost === "localhost" ||
    cleanHost.endsWith(".localhost") ||
    cleanHost.endsWith(".local")
  ) {
    return "blocked_private_ip";
  }

  if (net.isIP(cleanHost)) {
    return isBlockedIpAddress(cleanHost) ? "blocked_private_ip" : "safe";
  }

  try {
    const lookupPromise = dns.lookup(cleanHost, { all: true });
    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("DNS timeout")), LIVE_CHECK_TIMEOUT_MS)
    );
    const records = await Promise.race([lookupPromise, timeoutPromise]);
    if (!records || records.length === 0) return "unverified";

    // Only block when a resolved IP is actually private, loopback, or link-local
    if (records.some((rec) => isBlockedIpAddress(rec.address))) {
      return "blocked_private_ip";
    }
    return "safe";
  } catch {
    return "unverified";
  }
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

    const hostCheck = await classifyHostForFetch(parsed.hostname);
    if (hostCheck === "blocked_private_ip") {
      return {
        chain,
        finalUrl: currentUrl,
        hops: hop,
        status: "blocked_private_ip",
      };
    }
    if (hostCheck === "unverified") {
      return {
        chain,
        finalUrl: currentUrl,
        hops: hop,
        status: "unverified",
        reason: "Could not verify redirects",
      };
    }

    try {
      const response = await fetch(currentUrl, {
        method: "HEAD",
        redirect: "manual",
        signal: AbortSignal.timeout(LIVE_CHECK_TIMEOUT_MS),
        headers: {
          "User-Agent": "AIScamShield-LinkInspector/1.0",
        },
      });
      await response.body?.cancel();

      const isRedirect =
        response.status >= 300 &&
        response.status < 400 &&
        response.headers.has("location");

      if (!isRedirect) {
        return {
          chain,
          finalUrl: currentUrl,
          hops: chain.length - 1,
          status: "checked",
        };
      }

      const location = response.headers.get("location");
      if (!location || location.length > 2048) {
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

  // Limit live checks to at most 3 URLs to keep latency bounded
  const targets = extractedUrls.slice(0, 3);

  const results = await Promise.all(
    targets.map(async (u): Promise<LiveUrlCheckResult> => {
      const shouldTrace = u.shouldLiveCheck || u.source === "url_input";

      // Guard private/loopback/link-local IPs immediately before any check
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

      return {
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
    })
  );

  return results;
}
