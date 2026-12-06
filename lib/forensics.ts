export type FindingCategory =
  | "url_ip_host"
  | "url_shortener"
  | "url_suspicious_tld"
  | "url_punycode"
  | "url_brand_lookalike"
  | "url_hyphenated_brand"
  | "url_excessive_subdomains"
  | "urgency"
  | "authority"
  | "credentials_payment"
  | "greed";

export type RiskLabel = "Safe" | "Suspicious" | "High Risk";

export interface ForensicFinding {
  span: string;
  start: number;
  end: number;
  category: FindingCategory;
  reason: string;
  severity: 1 | 2 | 3;
  source: "text" | "url_input";
}

export interface ExtractedUrl {
  raw: string;
  normalizedUrl: string;
  host: string;
  registrableDomain: string;
  tld: string;
  start: number;
  end: number;
  source: "text" | "url_input";
  isShortener: boolean;
  isIpLiteral: boolean;
  isPunycode: boolean;
  isSuspiciousTld: boolean;
  subdomainCount: number;
  shouldLiveCheck: boolean;
}

export interface ForensicsResult {
  extractedUrls: ExtractedUrl[];
  findings: ForensicFinding[];
  heuristicScore: number;
  riskLabel: RiskLabel;
  maxSeverity: 0 | 1 | 2 | 3;
  hasProtectiveWarning: boolean;
}

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "cutt.ly",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "tk",
  "ml",
  "gq",
  "click",
  "zip",
  "mov",
]);

const KNOWN_BRANDS = [
  "paypal",
  "amazon",
  "sbi",
  "hdfc",
  "icici",
  "paytm",
  "phonepe",
  "google",
  "microsoft",
  "netflix",
] as const;

const OFFICIAL_DOMAINS: Record<string, Set<string>> = {
  paypal: new Set(["paypal.com", "paypal.me"]),
  amazon: new Set(["amazon.com", "amazon.in", "amzn.to", "amzn.in"]),
  sbi: new Set(["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "bank.sbi"]),
  hdfc: new Set(["hdfcbank.com", "hdfc.com"]),
  icici: new Set(["icicibank.com", "icici.com"]),
  paytm: new Set(["paytm.com", "paytmbank.com"]),
  phonepe: new Set(["phonepe.com"]),
  google: new Set(["google.com", "google.co.in", "accounts.google.com", "goo.gl"]),
  microsoft: new Set(["microsoft.com", "live.com", "outlook.com", "office.com"]),
  netflix: new Set(["netflix.com"]),
};

const BRAND_HYPHEN_TOKENS = [
  "-support",
  "-kyc",
  "-verify",
  "-secure",
  "-login",
  "-alert",
  "-update",
];

// Common real TLDs so bare-domain extraction avoids matching decimals/abbreviations like "Rs.500" or "e.g."
const COMMON_BARE_TLDS = new Set([
  "com",
  "in",
  "org",
  "net",
  "co",
  "io",
  "me",
  "ly",
  "gl",
  "gd",
  "info",
  "biz",
  "online",
  "site",
  "app",
  "dev",
  "us",
  "uk",
  "cc",
  "ru",
  "cn",
  "xyz",
  "top",
  "tk",
  "ml",
  "gq",
  "click",
  "zip",
  "mov",
  "sbi",
]);

interface KeywordRule {
  pattern: RegExp;
  category: Extract<
    FindingCategory,
    "urgency" | "authority" | "credentials_payment" | "greed"
  >;
  reason: string;
  severity: 1 | 2 | 3;
}

const KEYWORD_RULES: KeywordRule[] = [
  // Urgency
  {
    pattern: /\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)\b/gi,
    category: "urgency",
    reason: "Artificial time pressure designed to force rushed action without verification.",
    severity: 2,
  },
  {
    pattern: /\b(?:expir(?:e|es|ed|ing)|last\s+warning|final\s+(?:warning|notice)|act\s+now|urgent(?:ly)?|immediately)\b/gi,
    category: "urgency",
    reason: "Urgency language pressures the recipient to act before thinking.",
    severity: 2,
  },
  {
    pattern: /\b(?:account\s+(?:will\s+be\s+)?(?:blocked|suspended|deactivated|frozen|closed)|suspended\s+within)\b/gi,
    category: "urgency",
    reason: "Threatens sudden account suspension to trigger panic compliance.",
    severity: 2,
  },

  // Authority
  {
    pattern: /\b(?:RBI|Reserve\s+Bank(?:\s+of\s+India)?|income\s+tax(?:\s+department)?|cyber\s*(?:cell|police)|police|customs|TRAI|SEBI)\b/gi,
    category: "authority",
    reason: "Invokes government, tax, or law-enforcement authority to intimidate or command trust.",
    severity: 2,
  },
  {
    pattern: /\b(?:courier|fedex|dhl|bluedart|india\s*post)\b/gi,
    category: "authority",
    reason: "References a delivery/courier service commonly impersonated in package-fee scams.",
    severity: 1,
  },
  {
    pattern: /\bbank\b/gi,
    category: "authority",
    reason: "References a banking institution; verify sender identity via official channels.",
    severity: 1,
  },

  // Credentials / Payment
  {
    pattern: /\b(?:UPI\s*PIN|CVV|ATM\s*PIN|netbanking\s*password|password)\b/gi,
    category: "credentials_payment",
    reason: "Requests or references sensitive credentials that legitimate services never ask you to submit via links.",
    severity: 3,
  },
  {
    pattern: /\bOTP\b/gi,
    category: "credentials_payment",
    reason: "Mentions a one-time password (OTP); never share or enter OTPs from unsolicited links.",
    severity: 2,
  },
  {
    pattern: /\b(?:verify\s+your\s+account|update\s+(?:your\s+)?KYC|re-?KYC|KYC\s+(?:update|pending|expired|verification)|KYC)\b/gi,
    category: "credentials_payment",
    reason: "Uses KYC/account-verification pretexts commonly used to steal banking credentials.",
    severity: 2,
  },
  {
    pattern: /\b(?:collect\s+request|processing\s+fee|registration\s+fee|claim\s+refund|refund\s+(?:link|now)|pay\s+(?:Rs\.?|INR|₹)\s*\d+)\b/gi,
    category: "credentials_payment",
    reason: "Financial payment or 'collect request' trigger—approving a UPI collect request deducts money.",
    severity: 3,
  },
  {
    pattern: /\brefund\b/gi,
    category: "credentials_payment",
    reason: "Unsolicited refund claims often lure victims into fake payment portals.",
    severity: 2,
  },

  // Greed / Fake offers
  {
    pattern: /\b(?:lottery|jackpot|won\s+(?:a\s+)?prize|prize\s+(?:money|winner)|lucky\s+draw|congratulations[!,\s]+you\s+(?:have\s+)?won)\b/gi,
    category: "greed",
    reason: "Promises unsolicited lottery or prize winnings, a classic advance-fee scam lure.",
    severity: 3,
  },
  {
    pattern: /\b(?:prize|cashback|reward|bonus\s+points)\b/gi,
    category: "greed",
    reason: "Uses reward or cashback incentives to entice clicks.",
    severity: 2,
  },
  {
    pattern: /\b(?:work\s+from\s+home|earn\s+(?:Rs\.?|INR|₹|\$)?\s*\d[\d,]*\s*(?:per\s+day|daily|weekly)|part[-\s]?time\s+job\s+offer|job\s+offer)\b/gi,
    category: "greed",
    reason: "High-pay work-from-home or unsolicited job offers are a common task-scam funnel.",
    severity: 2,
  },
];

const PROTECTIVE_WARNING_REGEX =
  /\b(?:do\s+not|don't|never)\s+share\s+(?:your\s+|this\s+|the\s+)?(?:OTP|PIN|UPI\s*PIN|CVV|password)\b/i;

function normalizeLeetspeak(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/@/g, "a")
    .replace(/\$/g, "s");
}

function normalizeLeetspeakI(input: string): string {
  return normalizeLeetspeak(input).replace(/l/g, "i");
}

function isIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function isIpv6Literal(host: string): boolean {
  return host.startsWith("[") && host.endsWith("]") && host.includes(":");
}

function getRegistrableDomain(host: string): string {
  const clean = host.toLowerCase().replace(/\.$/, "");
  if (isIpv4(clean) || isIpv6Literal(clean)) return clean;
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  // Handle common two-part ccTLDs like .co.in, .co.uk, .com.au
  const lastTwo = parts.slice(-2).join(".");
  const twoPartSuffixes = new Set(["co.in", "co.uk", "org.in", "net.in", "com.au", "ac.in"]);
  if (twoPartSuffixes.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function isOfficialDomainForBrand(registrableDomain: string, brand: string): boolean {
  const set = OFFICIAL_DOMAINS[brand];
  if (!set) return false;
  return set.has(registrableDomain);
}

function detectBrandDigitSubstitution(host: string): { brand: string; matchedLabel: string } | null {
  const lowerHost = host.toLowerCase();
  const registrable = getRegistrableDomain(lowerHost);
  const labels = lowerHost.split(".");

  for (const label of labels) {
    if (!/\d/.test(label)) continue; // Must actually contain digit substitution
    const normL = normalizeLeetspeak(label);
    const normI = normalizeLeetspeakI(label);

    for (const brand of KNOWN_BRANDS) {
      if (isOfficialDomainForBrand(registrable, brand)) continue;
      // Avoid matching tiny 3-letter brand "sbi" inside random words unless it looks like sb1 or sbi + digit/separator
      if (brand.length <= 3) {
        const tokens = label.split("-");
        if (
          tokens.some(
            (t) =>
              /\d/.test(t) &&
              (normalizeLeetspeak(t) === brand || normalizeLeetspeakI(t) === brand)
          )
        ) {
          return { brand, matchedLabel: label };
        }
        continue;
      }

      if (normL.includes(brand) || normI.includes(brand)) {
        return { brand, matchedLabel: label };
      }
    }
  }
  return null;
}

function detectHyphenatedBrandPattern(normalizedUrl: string, host: string): { pattern: string; brand?: string } | null {
  const lowerHost = host.toLowerCase();
  const registrable = getRegistrableDomain(lowerHost);
  let pathAndQuery = "";
  try {
    const parsed = new URL(normalizedUrl);
    pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  } catch {
    pathAndQuery = "";
  }
  const fullTarget = `${lowerHost}${pathAndQuery}`;

  for (const token of BRAND_HYPHEN_TOKENS) {
    if (fullTarget.includes(token)) {
      const matchedBrand = KNOWN_BRANDS.find(
        (b) =>
          (fullTarget.includes(b) ||
            normalizeLeetspeak(fullTarget).includes(b) ||
            normalizeLeetspeakI(fullTarget).includes(b)) &&
          !isOfficialDomainForBrand(registrable, b)
      );
      return { pattern: token, brand: matchedBrand };
    }
  }
  return null;
}

function parseUrlParts(rawUrl: string): {
  normalizedUrl: string;
  host: string;
  registrableDomain: string;
  tld: string;
} | null {
  let candidate = rawUrl.trim();
  if (!candidate) return null;

  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase();
    if (!host) return null;
    const parts = host.split(".").filter(Boolean);
    const tld = isIpv4(host) || isIpv6Literal(host) ? "" : parts[parts.length - 1] ?? "";
    const registrableDomain = getRegistrableDomain(host);
    return {
      normalizedUrl: parsed.toString(),
      host,
      registrableDomain,
      tld,
    };
  } catch {
    return null;
  }
}

function trimTrailingPunctuation(raw: string): string {
  return raw.replace(/[.,;:!?)'"\]]+$/, "");
}

export function extractUrlsFromText(text: string): ExtractedUrl[] {
  const results: ExtractedUrl[] = [];
  const occupiedRanges: Array<[number, number]> = [];

  const overlaps = (s: number, e: number) =>
    occupiedRanges.some(([os, oe]) => s < oe && e > os);

  // 1. Explicit protocol URLs (http:// or https://)
  const explicitRegex = /https?:\/\/[^\s<>"']+/gi;
  for (const match of text.matchAll(explicitRegex)) {
    const start = match.index ?? 0;
    const raw = trimTrailingPunctuation(match[0]);
    const end = start + raw.length;
    const parts = parseUrlParts(raw);
    if (!parts) continue;
    occupiedRanges.push([start, end]);
    results.push(buildExtractedUrl(raw, parts, start, end, "text"));
  }

  // 2. IP-literal bare URLs (e.g. 192.168.1.1/login)
  const bareIpRegex = /(?:^|[\s(])((?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"']*)?)/g;
  for (const match of text.matchAll(bareIpRegex)) {
    const full = match[0];
    const captured = trimTrailingPunctuation(match[1]);
    const offsetInFull = full.indexOf(match[1]);
    const start = (match.index ?? 0) + offsetInFull;
    const end = start + captured.length;
    if (overlaps(start, end)) continue;
    const parts = parseUrlParts(captured);
    if (!parts || !isIpv4(parts.host)) continue;
    occupiedRanges.push([start, end]);
    results.push(buildExtractedUrl(captured, parts, start, end, "text"));
  }

  // 3. Bare domains (e.g. paypa1-support.com/login, bit.ly/abc, www.example.xyz)
  const bareDomainRegex =
    /(?:^|[\s(])((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,12}(?::\d{1,5})?(?:\/[^\s<>"']*)?)/g;
  for (const match of text.matchAll(bareDomainRegex)) {
    const full = match[0];
    const captured = trimTrailingPunctuation(match[1]);
    const offsetInFull = full.indexOf(match[1]);
    const start = (match.index ?? 0) + offsetInFull;
    const end = start + captured.length;

    if (overlaps(start, end)) continue;
    // Skip email addresses like support@hdfcbank.com unless standalone
    if (start > 0 && text[start - 1] === "@") continue;

    const parts = parseUrlParts(captured);
    if (!parts) continue;

    const isKnownShortener = URL_SHORTENERS.has(parts.host);
    const isSuspiciousTld = SUSPICIOUS_TLDS.has(parts.tld);
    const isKnownTld = COMMON_BARE_TLDS.has(parts.tld);
    const hasPath = captured.includes("/");
    const hasWww = parts.host.startsWith("www.");
    const isPunycode = parts.host.includes("xn--");

    if (!isKnownShortener && !isSuspiciousTld && !isKnownTld && !hasPath && !hasWww && !isPunycode) {
      continue;
    }

    occupiedRanges.push([start, end]);
    results.push(buildExtractedUrl(captured, parts, start, end, "text"));
  }

  return results;
}

function buildExtractedUrl(
  raw: string,
  parts: { normalizedUrl: string; host: string; registrableDomain: string; tld: string },
  start: number,
  end: number,
  source: "text" | "url_input"
): ExtractedUrl {
  const isIpLiteral = isIpv4(parts.host) || isIpv6Literal(parts.host);
  const isPunycode = parts.host.split(".").some((label) => label.startsWith("xn--"));
  const isShortener = URL_SHORTENERS.has(parts.host);
  const isSuspiciousTld = SUSPICIOUS_TLDS.has(parts.tld);

  const hostLabels = parts.host.split(".").filter(Boolean);
  const regLabels = parts.registrableDomain.split(".").filter(Boolean);
  const subdomainCount = isIpLiteral ? 0 : Math.max(0, hostLabels.length - regLabels.length);

  const hasBrandLookalike = Boolean(detectBrandDigitSubstitution(parts.host));
  const hasHyphenBrand = Boolean(detectHyphenatedBrandPattern(parts.normalizedUrl, parts.host));

  const shouldLiveCheck =
    isShortener ||
    isSuspiciousTld ||
    isPunycode ||
    hasBrandLookalike ||
    hasHyphenBrand ||
    subdomainCount >= 2;

  return {
    raw,
    normalizedUrl: parts.normalizedUrl,
    host: parts.host,
    registrableDomain: parts.registrableDomain,
    tld: parts.tld,
    start,
    end,
    source,
    isShortener,
    isIpLiteral,
    isPunycode,
    isSuspiciousTld,
    subdomainCount,
    shouldLiveCheck,
  };
}

function inspectUrlSignals(extracted: ExtractedUrl): ForensicFinding[] {
  const findings: ForensicFinding[] = [];
  const base = {
    span: extracted.raw,
    start: extracted.start,
    end: extracted.end,
    source: extracted.source,
  };

  if (extracted.isIpLiteral) {
    findings.push({
      ...base,
      category: "url_ip_host",
      reason: `Link points directly to a raw IP address (${extracted.host}) instead of a legitimate domain name.`,
      severity: 3,
    });
  }

  if (extracted.isPunycode) {
    findings.push({
      ...base,
      category: "url_punycode",
      reason: `Domain uses Punycode (xn--) encoding (${extracted.host}), often used for lookalike homoglyph attacks.`,
      severity: 3,
    });
  }

  const digitSub = detectBrandDigitSubstitution(extracted.host);
  if (digitSub) {
    findings.push({
      ...base,
      category: "url_brand_lookalike",
      reason: `Domain label "${digitSub.matchedLabel}" substitutes digits for letters to impersonate "${digitSub.brand}".`,
      severity: 3,
    });
  }

  const hyphenPattern = detectHyphenatedBrandPattern(extracted.normalizedUrl, extracted.host);
  if (hyphenPattern) {
    const brandMsg = hyphenPattern.brand
      ? ` impersonating "${hyphenPattern.brand}"`
      : "";
    findings.push({
      ...base,
      category: "url_hyphenated_brand",
      reason: `Uses deceptive hyphenated pattern "${hyphenPattern.pattern}"${brandMsg} on a non-official domain.`,
      severity: hyphenPattern.brand ? 3 : 2,
    });
  }

  if (extracted.isShortener) {
    findings.push({
      ...base,
      category: "url_shortener",
      reason: `URL shortener (${extracted.host}) hides the true destination website.`,
      severity: 2,
    });
  }

  if (extracted.isSuspiciousTld) {
    findings.push({
      ...base,
      category: "url_suspicious_tld",
      reason: `Uses high-abuse top-level domain (.${extracted.tld}) frequently seen in phishing campaigns.`,
      severity: 2,
    });
  }

  if (extracted.subdomainCount >= 2) {
    const brandInSubdomain = KNOWN_BRANDS.some(
      (b) =>
        extracted.host.includes(b) &&
        !isOfficialDomainForBrand(extracted.registrableDomain, b)
    );
    findings.push({
      ...base,
      category: "url_excessive_subdomains",
      reason: brandInSubdomain
        ? `Places a trusted brand name inside excessive subdomains (${extracted.subdomainCount} subdomains) to mask the real domain "${extracted.registrableDomain}".`
        : `Uses excessive subdomains (${extracted.subdomainCount}) to obscure the actual destination domain "${extracted.registrableDomain}".`,
      severity: brandInSubdomain ? 3 : 2,
    });
  }

  return findings;
}

function deduplicateTextFindings(findings: ForensicFinding[]): ForensicFinding[] {
  // Sort by start ascending, then higher severity, then longer span
  const sorted = [...findings].sort((a, b) => {
    if (a.source !== b.source) return a.source === "text" ? -1 : 1;
    if (a.start !== b.start) return a.start - b.start;
    if (a.severity !== b.severity) return b.severity - a.severity;
    return b.end - b.start - (a.end - a.start);
  });

  const kept: ForensicFinding[] = [];
  for (const f of sorted) {
    if (f.source === "url_input") {
      kept.push(f);
      continue;
    }

    // Check if an already-kept text finding overlaps this span
    const overlapping = kept.find(
      (k) => k.source === "text" && f.start < k.end && f.end > k.start
    );
    if (!overlapping) {
      kept.push(f);
    } else if (
      overlapping.start === f.start &&
      overlapping.end === f.end &&
      f.category.startsWith("url_") &&
      overlapping.category.startsWith("url_") &&
      f.category !== overlapping.category
    ) {
      // Preserve multiple distinct forensic flags on the exact same URL span
      kept.push(f);
    } else if (
      overlapping.start === f.start &&
      overlapping.end === f.end &&
      f.severity > overlapping.severity
    ) {
      const idx = kept.indexOf(overlapping);
      kept[idx] = f;
    }
  }
  return kept;
}

export function computeRiskLabel(score: number): RiskLabel {
  if (score >= 70) return "High Risk";
  if (score >= 30) return "Suspicious";
  return "Safe";
}

export function analyzeForensics(input: {
  text?: string;
  url?: string;
}): ForensicsResult {
  const text = input.text ?? "";
  const standaloneUrl = input.url?.trim() ?? "";

  const extractedUrls = extractUrlsFromText(text);

  // Also parse standalone URL input if provided and not already identical to one in text
  if (standaloneUrl) {
    const parts = parseUrlParts(standaloneUrl);
    if (parts) {
      const alreadyPresent = extractedUrls.some(
        (u) => u.normalizedUrl === parts.normalizedUrl || u.raw === standaloneUrl
      );
      if (!alreadyPresent) {
        extractedUrls.push(
          buildExtractedUrl(standaloneUrl, parts, -1, -1, "url_input")
        );
      }
    }
  }

  const allFindings: ForensicFinding[] = [];

  // URL findings
  for (const u of extractedUrls) {
    allFindings.push(...inspectUrlSignals(u));
  }

  // Flag hidden Unicode bidirectional override characters (Trojan-Source / filename spoofing)
  const bidiRegex = /[\u202A-\u202E\u2066-\u2069]+/g;
  for (const match of text.matchAll(bidiRegex)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    allFindings.push({
      span: match[0],
      start,
      end,
      category: "url_punycode",
      reason:
        "Contains hidden bidirectional text override characters often used to disguise phishing links or filenames.",
      severity: 3,
      source: "text",
    });
  }

  // Inspect UPI payment QR/deep-links (upi://pay?pa=...&am=...)
  const upiSources: Array<{ raw: string; start: number; end: number; source: "text" | "url_input" }> = [];
  const upiRegex = /upi:\/\/pay\?[^\s<>"']+/gi;
  for (const match of text.matchAll(upiRegex)) {
    const start = match.index ?? 0;
    const raw = trimTrailingPunctuation(match[0]);
    upiSources.push({ raw, start, end: start + raw.length, source: "text" });
  }
  if (/^upi:\/\/pay\?/i.test(standaloneUrl)) {
    const already = upiSources.some((u) => u.raw === standaloneUrl);
    if (!already) {
      upiSources.push({ raw: standaloneUrl, start: -1, end: -1, source: "url_input" });
    }
  }

  for (const upi of upiSources) {
    try {
      const parsedUpi = new URL(upi.raw);
      const amount = Number(parsedUpi.searchParams.get("am") ?? "0");
      const note = `${parsedUpi.searchParams.get("pn") ?? ""} ${parsedUpi.searchParams.get("tn") ?? ""}`;
      if (!Number.isNaN(amount) && amount > 0) {
        allFindings.push({
          span: upi.raw,
          start: upi.start,
          end: upi.end,
          category: "credentials_payment",
          reason: `UPI QR/link pre-fills an outgoing payment amount (${amount})—you never pay to receive a prize, refund, or cashback.`,
          severity: 3,
          source: upi.source,
        });
      } else {
        allFindings.push({
          span: upi.raw,
          start: upi.start,
          end: upi.end,
          category: "credentials_payment",
          reason:
            "UPI payment QR/link initiates an outgoing money transfer—scanning or approving it sends money rather than receiving funds.",
          severity: 2,
          source: upi.source,
        });
      }
      if (/\b(?:kyc|prize|lottery|cashback|reward|refund|fee|verify)\b/i.test(note)) {
        allFindings.push({
          span: upi.raw,
          start: upi.start,
          end: upi.end,
          category: "greed",
          reason:
            "UPI QR/link note uses prize, refund, cashback, or KYC lure wording to trick victims into paying.",
          severity: 2,
          source: upi.source,
        });
      }
    } catch {
      allFindings.push({
        span: upi.raw,
        start: upi.start,
        end: upi.end,
        category: "credentials_payment",
        reason:
          "UPI payment QR/link initiates an outgoing money transfer—scanning or approving it sends money rather than receiving funds.",
        severity: 2,
        source: upi.source,
      });
    }
  }

  // Protective security notice detection (e.g. "Do not share your OTP with anyone")
  const protectiveMatch = text.match(PROTECTIVE_WARNING_REGEX);
  const hasProtectiveWarning = Boolean(protectiveMatch);
  const protectiveStart = protectiveMatch?.index ?? -1;
  const protectiveEnd =
    protectiveStart >= 0 && protectiveMatch
      ? protectiveStart + protectiveMatch[0].length
      : -1;

  // Keyword findings in message text
  for (const rule of KEYWORD_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (const match of text.matchAll(regex)) {
      const span = match[0];
      const start = match.index ?? 0;
      const end = start + span.length;

      // Skip matches inside URLs (already analyzed as URL signals)
      const insideUrl = extractedUrls.some(
        (u) => u.source === "text" && start >= u.start && end <= u.end
      );
      if (insideUrl) continue;

      // Suppress OTP/PIN/CVV/password match directly inside a protective "do not share your OTP" warning
      if (
        hasProtectiveWarning &&
        rule.category === "credentials_payment" &&
        start >= protectiveStart &&
        end <= protectiveEnd
      ) {
        continue;
      }

      allFindings.push({
        span,
        start,
        end,
        category: rule.category,
        reason: rule.reason,
        severity: rule.severity,
        source: "text",
      });
    }
  }

  // If the message contains a protective "do not share your OTP" warning and NO attack signals
  // (no URLs, no urgency/greed, no active credential ask), suppress passive OTP/PIN mentions
  const hasAttackSignals =
    extractedUrls.length > 0 ||
    allFindings.some(
      (f) =>
        f.category === "urgency" ||
        f.category === "greed" ||
        f.category.startsWith("url_") ||
        (f.category === "credentials_payment" && f.severity === 3)
    ) ||
    /\b(?:verify\s+your\s+account|update\s+(?:your\s+)?KYC|(?<!do\s+not\s+)(?<!don't\s+)(?<!never\s)share\s+(?:your\s+|this\s+|the\s+)?OTP|send\s+(?:your\s+)?OTP|enter\s+(?:your\s+)?OTP|click\s+(?:here|below|link))\b/i.test(
      text
    );

  const filteredFindings =
    hasProtectiveWarning && !hasAttackSignals
      ? allFindings.filter(
          (f) =>
            !(
              f.category === "credentials_payment" &&
              /^(?:OTP|PIN|CVV|password)$/i.test(f.span)
            )
        )
      : allFindings;

  // Keep both full findings (for explanation/scoring) and non-overlapping text highlights
  // Note: for scoring, deduplicate identical spans only if same category
  const uniqueScoringFindings: ForensicFinding[] = [];
  const seenKey = new Set<string>();
  for (const f of filteredFindings) {
    const key = `${f.source}:${f.start}:${f.end}:${f.category}`;
    if (!seenKey.has(key)) {
      seenKey.add(key);
      uniqueScoringFindings.push(f);
    }
  }

  const maxSeverity = uniqueScoringFindings.reduce<0 | 1 | 2 | 3>(
    (acc, f) => (f.severity > acc ? f.severity : acc),
    0
  );

  // Score calculation with per-category caps so moderate scams do not saturate at 100
  const CATEGORY_CAPS: Record<string, number> = {
    url: 72,
    urgency: 22,
    authority: 20,
    credentials_payment: 38,
    greed: 28,
  };

  const groupScores = new Map<string, number>();
  const groupMaxSeverity = new Map<string, number>();

  for (const f of uniqueScoringFindings) {
    const group = f.category.startsWith("url_") ? "url" : f.category;
    const prev = groupScores.get(group) ?? 0;
    const isFirstInGroup = !groupScores.has(group);

    let delta = 0;
    if (isFirstInGroup) {
      if (f.severity === 3) {
        delta = group === "url" ? 34 : 32;
      } else if (f.severity === 2) {
        if (group === "greed") delta = 20;
        else if (group === "url") delta = 10;
        else delta = 16;
      } else {
        delta = 7;
      }
    } else {
      if (f.severity === 3) {
        delta = group === "url" ? 18 : 6;
      } else {
        delta = group === "url" ? 10 : 4;
      }
    }

    const cap = CATEGORY_CAPS[group] ?? 24;
    groupScores.set(group, Math.min(cap, prev + delta));
    groupMaxSeverity.set(
      group,
      Math.max(groupMaxSeverity.get(group) ?? 0, f.severity)
    );
  }

  let rawScore = 0;
  for (const val of groupScores.values()) {
    rawScore += val;
  }

  // Multi-vector synergy bonus across distinct high-signal categories (severity >= 2)
  const highSignalGroups = Array.from(groupMaxSeverity.values()).filter(
    (sev) => sev >= 2
  ).length;
  if (highSignalGroups >= 2) {
    rawScore += 14;
  }

  // Severity-3 floor: never allow a severity-3 signal to look Safe
  if (maxSeverity === 3) {
    rawScore = Math.max(rawScore, 60);
  }

  // Protective phrasing mitigation when no suspicious URL or high-severity attack exists
  const hasUrlFindings = uniqueScoringFindings.some((f) =>
    f.category.startsWith("url_")
  );
  if (hasProtectiveWarning && !hasUrlFindings && maxSeverity <= 1) {
    rawScore = Math.min(rawScore, 15);
  }

  const heuristicScore = Math.max(0, Math.min(100, Math.round(rawScore)));

  // For inline rendering & structured display, keep non-overlapping text highlights sorted by position
  const findings = deduplicateTextFindings(uniqueScoringFindings);

  return {
    extractedUrls,
    findings,
    heuristicScore,
    riskLabel: computeRiskLabel(heuristicScore),
    maxSeverity,
    hasProtectiveWarning,
  };
}
