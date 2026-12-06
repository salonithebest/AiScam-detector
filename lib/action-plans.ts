import type { ForensicFinding, RiskLabel } from "./forensics";
import type { ManipulationTactic, UserStatus } from "./schemas";

export function buildFallbackActionPlans(riskLabel: RiskLabel): Record<UserStatus, string[]> {
  if (riskLabel === "Safe") {
    return {
      not_clicked: [
        "No high-risk scam patterns were flagged, though automated indicators are not a 100% guarantee.",
        "If the message mentions a bank or service transaction you do not recognize, verify directly inside the official app.",
        "Never share OTPs, UPI PINs, or passwords with anyone—even if they claim to be customer support.",
      ],
      clicked: [
        "Confirm the page address matched the official company domain before entering any information.",
        "If anything on the page looked unusual, close the tab and verify your account inside the official mobile app.",
      ],
      shared_sensitive: [
        "Even if the message looked safe, never share OTPs, PINs, or CVVs with a third party.",
        "If you shared sensitive details unexpectedly, change your password and review recent bank activity immediately.",
      ],
    };
  }

  if (riskLabel === "Suspicious") {
    return {
      not_clicked: [
        "Do not tap any link, call back any phone number inside the message, or reply to the sender.",
        "Open the company's official app or type its known website manually to check if any alert actually exists.",
        "Block and report the sender as spam in your SMS, WhatsApp, or email app.",
      ],
      clicked: [
        "Close the webpage immediately and do not enter any passwords, OTPs, card details, or UPI PINs.",
        "If the site downloaded any file (especially an .apk), delete it without installing and run a device security scan.",
        "Clear browser cookies/cache for that site and monitor your account for unusual login alerts.",
      ],
      shared_sensitive: [
        "Call your bank's official helpline (number on the back of your card) right now to lock your card/UPI and report unauthorized exposure.",
        "Change your banking, email, and payment passwords immediately from a trusted device.",
        "Report the incident at cybercrime.gov.in or call 1930 (India National Cybercrime Helpline) if money was transferred.",
      ],
    };
  }

  // High Risk
  return {
    not_clicked: [
      "Do NOT click the link, scan any QR code, or approve any UPI collect request.",
      "Do not engage or reply—scammers use replies to confirm active numbers for follow-up attacks.",
      "Delete or block the sender and warn family members if this is a widely circulating scam.",
    ],
    clicked: [
      "Close the browser tab immediately without typing anything or granting browser/device permissions.",
      "If you entered any login credentials, change your password right away and enable 2-factor authentication.",
      "Check your downloads folder and uninstall/delete any unfamiliar app or APK downloaded from the link.",
    ],
    shared_sensitive: [
      "ACT IMMEDIATELY: Call 1930 (National Cybercrime Helpline) or file an urgent report at https://cybercrime.gov.in to freeze fraudulent fund flows.",
      "Contact your bank and UPI provider via their official app or helpline to temporarily block your card, UPI ID, and netbanking.",
      "Save screenshots of the message, sender number/email, URL, and transaction UTR/reference ID for your cybercrime report.",
    ],
  };
}

export function deriveFallbackTactics(
  findings: ForensicFinding[]
): Array<{ tactic: ManipulationTactic; explanation: string }> {
  const seen = new Set<ManipulationTactic>();
  const out: Array<{ tactic: ManipulationTactic; explanation: string }> = [];

  for (const f of findings) {
    if (f.category === "urgency" && !seen.has("urgency")) {
      seen.add("urgency");
      out.push({
        tactic: "urgency",
        explanation: "Uses deadlines or urgent language to push you into acting before verifying.",
      });
    } else if (f.category === "authority" && !seen.has("authority_impersonation")) {
      seen.add("authority_impersonation");
      out.push({
        tactic: "authority_impersonation",
        explanation: "References banks, regulators, police, or couriers to borrow credibility or intimidate.",
      });
    } else if (f.category === "credentials_payment" && !seen.has("credential_payment_trap")) {
      seen.add("credential_payment_trap");
      out.push({
        tactic: "credential_payment_trap",
        explanation: "Targets OTPs, UPI PINs, KYC details, or upfront fees/collect requests.",
      });
    } else if (f.category === "greed" && !seen.has("greed")) {
      seen.add("greed");
      out.push({
        tactic: "greed",
        explanation: "Promises prizes, cashback, or high daily earnings to lower skepticism.",
      });
    } else if (f.category.startsWith("url_") && !seen.has("fear")) {
      // Only add deception note if URL signals exist
      if (f.severity >= 2 && /blocked|suspend|deactivat|warning/i.test(f.reason)) {
        seen.add("fear");
        out.push({
          tactic: "fear",
          explanation: "Combines threatening claims with a deceptive or obfuscated link.",
        });
      }
    }
  }

  return out;
}

const CATEGORY_SUMMARY_NAMES: Record<ForensicFinding["category"], string> = {
  url_ip_host: "Raw IP link",
  url_shortener: "Shortened URL",
  url_suspicious_tld: "High-risk domain TLD",
  url_punycode: "Punycode lookalike domain",
  url_brand_lookalike: "Brand lookalike domain",
  url_hyphenated_brand: "Deceptive domain pattern",
  url_excessive_subdomains: "Excessive subdomains",
  urgency: "Urgency wording",
  authority: "Authority reference",
  credentials_payment: "Credential / payment wording",
  greed: "Job-lure / reward wording",
};

export function deduplicateStrings(items: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

export function buildSummarizedReasons(findings: ForensicFinding[]): string[] {
  if (findings.length === 0) {
    return [
      "No suspicious URLs, urgency traps, or credential-harvesting patterns were matched by the deterministic engine.",
    ];
  }

  const byCategory = new Map<ForensicFinding["category"], ForensicFinding[]>();
  for (const f of findings) {
    const list = byCategory.get(f.category) ?? [];
    list.push(f);
    byCategory.set(f.category, list);
  }

  const lines: string[] = [];
  const seenReason = new Set<string>();

  for (const [cat, items] of byCategory.entries()) {
    const uniqueReasons = deduplicateStrings(items.map((i) => i.reason));
    const uniqueSpans = deduplicateStrings(items.map((i) => i.span));
    const label = CATEGORY_SUMMARY_NAMES[cat] ?? cat;

    if (items.length > 1) {
      const count = uniqueSpans.length || items.length;
      const primaryReason = uniqueReasons[0] ?? "";
      const countLabel =
        count > 1 ? ` (${count} phrases)` : "";
      const summaryLine = `${label}${countLabel}${
        primaryReason ? `: ${primaryReason}` : ""
      }`;
      const norm = summaryLine.toLowerCase();
      if (!seenReason.has(norm)) {
        seenReason.add(norm);
        lines.push(summaryLine);
      }
      for (const extra of uniqueReasons.slice(1)) {
        const extraNorm = extra.toLowerCase();
        if (!seenReason.has(extraNorm)) {
          seenReason.add(extraNorm);
          lines.push(extra);
        }
      }
    } else {
      for (const r of uniqueReasons) {
        const norm = r.toLowerCase();
        if (!seenReason.has(norm)) {
          seenReason.add(norm);
          lines.push(r);
        }
      }
    }
  }

  return lines.slice(0, 5);
}

export function buildFallbackSummary(
  riskLabel: RiskLabel,
  findings: ForensicFinding[],
  hasProtectiveWarning: boolean
): string {
  if (riskLabel === "High Risk") {
    return `High-risk scam indicators detected across ${findings.length} signal${findings.length === 1 ? "" : "s"}. Treat this as a likely phishing or social-engineering attempt.`;
  }
  if (riskLabel === "Suspicious") {
    return `Suspicious patterns found (${findings.length} indicator${findings.length === 1 ? "" : "s"}). Verify through official channels before interacting.`;
  }
  if (hasProtectiveWarning) {
    return "Looks like a standard informational notice with a security reminder; still verify unexpected transactions in your official app.";
  }
  return "No major deterministic scam indicators detected, though caution is always recommended for unsolicited messages.";
}
