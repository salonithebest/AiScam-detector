"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AnalyzeResponse, ManipulationTactic } from "@/lib/schemas";
import type { ForensicFinding } from "@/lib/forensics";
import { Globe, Layers, ShieldAlert } from "lucide-react";

const TACTIC_LABELS: Record<ManipulationTactic, string> = {
  urgency: "Urgency",
  authority_impersonation: "Authority Impersonation",
  fear: "Fear / Threat",
  greed: "Greed / Fake Reward",
  credential_payment_trap: "Credential / Payment Trap",
};

const CATEGORY_GROUP_LABELS: Record<string, string> = {
  url_ip_host: "URL Forensics · Raw IP Host",
  url_shortener: "URL Forensics · Shortener",
  url_suspicious_tld: "URL Forensics · High-Risk TLD",
  url_punycode: "URL Forensics · Punycode",
  url_brand_lookalike: "URL Forensics · Brand Lookalike",
  url_hyphenated_brand: "URL Forensics · Deceptive Pattern",
  url_excessive_subdomains: "URL Forensics · Excessive Subdomains",
  urgency: "Language · Urgency",
  authority: "Language · Authority",
  credentials_payment: "Language · Credentials / Payment",
  greed: "Language · Reward / Job Lure",
};

const CATEGORY_PHRASE_SUMMARY: Record<string, string> = {
  url_ip_host: "Raw IP links",
  url_shortener: "Shortened URLs",
  url_suspicious_tld: "High-risk TLD links",
  url_punycode: "Punycode domains",
  url_brand_lookalike: "Brand lookalikes",
  url_hyphenated_brand: "Deceptive domain patterns",
  url_excessive_subdomains: "Excessive-subdomain links",
  urgency: "Urgency wording",
  authority: "Authority references",
  credentials_payment: "Credential / payment triggers",
  greed: "Job-lure wording",
};

function deduplicateCategoryReasons(items: ForensicFinding[]): {
  uniqueSpans: Array<{ span: string; severity: 1 | 2 | 3 }>;
  uniqueReasons: string[];
} {
  const spanMap = new Map<string, 1 | 2 | 3>();
  for (const item of items) {
    const key = item.span.trim();
    const prev = spanMap.get(key);
    if (!prev || item.severity > prev) {
      spanMap.set(key, item.severity);
    }
  }

  const seenReason = new Set<string>();
  const uniqueReasons: string[] = [];
  for (const item of items) {
    const clean = item.reason.trim();
    const norm = clean.toLowerCase();
    if (!clean || seenReason.has(norm)) continue;
    seenReason.add(norm);
    uniqueReasons.push(clean);
  }

  return {
    uniqueSpans: Array.from(spanMap.entries()).map(([span, severity]) => ({
      span,
      severity,
    })),
    uniqueReasons,
  };
}

const TACTIC_BADGE_STYLES: Record<ManipulationTactic, string> = {
  urgency:
    "bg-orange-500/15 text-orange-800 dark:text-orange-300 border-orange-500/30",
  authority_impersonation:
    "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30",
  fear: "bg-rose-500/15 text-rose-800 dark:text-rose-300 border-rose-500/30",
  greed:
    "bg-yellow-500/20 text-amber-900 dark:text-yellow-300 border-yellow-500/40",
  credential_payment_trap:
    "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/30",
};

export function ForensicDetails({ result }: { result: AnalyzeResponse }) {
  const groupedFindings = result.findings.reduce<Record<string, ForensicFinding[]>>(
    (acc, item) => {
      const key = item.category;
      if (!acc[key]) acc[key] = [];
      acc[key].push(item);
      return acc;
    },
    {}
  );

  const categories = Object.keys(groupedFindings);

  return (
    <div className="grid gap-4 md:grid-cols-2">
      {/* Link & Domain Forensics */}
      <Card className="border-amber-200/80 dark:border-amber-500/20 shadow-sm">
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-orange-500 to-rose-500 text-white">
              <Globe className="h-4 w-4" />
            </span>
            URL & Domain Inspection
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {result.liveChecks.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              No URLs were found in the message or URL field.
            </p>
          ) : (
            result.liveChecks.map((lc, idx) => (
              <div
                key={`${lc.normalizedUrl}-${idx}`}
                className="rounded-xl border border-amber-200/70 dark:border-amber-500/20 bg-amber-50/50 dark:bg-amber-950/15 p-3 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold break-all text-orange-800 dark:text-amber-300">
                    {lc.host}
                  </span>
                  <Badge variant="outline" className="text-xs border-amber-400/50 bg-background/70">
                    Age: {lc.domainAgeLabel}
                  </Badge>
                </div>

                <div className="text-xs text-muted-foreground space-y-1">
                  <div>
                    <span className="font-medium text-foreground/80">Registrable domain:</span>{" "}
                    <span className="font-mono">{lc.registrableDomain}</span>
                  </div>
                  <div>
                    <span className="font-medium text-foreground/80">Redirect check:</span>{" "}
                    {lc.redirectStatus === "blocked_private_ip" ? (
                      <span className="text-rose-600 dark:text-rose-400 font-medium">
                        Blocked private/loopback IP (SSRF protected)
                      </span>
                    ) : lc.redirectStatus === "unverified" ? (
                      <span>{lc.redirectReason ?? "Could not verify redirects"}</span>
                    ) : lc.redirectStatus === "skipped" ? (
                      <span>Skipped (no redirect flags)</span>
                    ) : lc.redirectStatus === "failed" ? (
                      <span>Could not verify redirects</span>
                    ) : lc.redirectHops > 0 ? (
                      <span>
                        {lc.redirectHops} hop{lc.redirectHops === 1 ? "" : "s"} →{" "}
                        <span className="font-mono break-all text-foreground">
                          {lc.finalUrl}
                        </span>
                      </span>
                    ) : (
                      <span>Direct destination (0 redirects)</span>
                    )}
                  </div>
                </div>
              </div>
            ))
          )}

          {/* Psychological Tactics */}
          {result.tactics.length > 0 && (
            <div className="pt-2 space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5" />
                Social-Engineering Tactics
              </h4>
              <div className="space-y-2">
                {result.tactics.map((t, idx) => (
                  <div key={`${t.tactic}-${idx}`} className="rounded-xl border border-amber-200/70 dark:border-amber-500/20 bg-card p-2.5 text-xs space-y-1.5">
                    <Badge variant="outline" className={TACTIC_BADGE_STYLES[t.tactic]}>
                      {TACTIC_LABELS[t.tactic]}
                    </Badge>
                    <p className="text-muted-foreground leading-relaxed">{t.explanation}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Findings by Category */}
      <Card className="border-amber-200/80 dark:border-amber-500/20 shadow-sm">
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-amber-500 to-orange-500 text-white">
              <Layers className="h-4 w-4" />
            </span>
            Forensic Findings ({result.findings.length})
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {categories.length === 0 ? (
            <p className="text-muted-foreground">
              No deterministic red-flag triggers matched.
            </p>
          ) : (
            categories.map((cat) => {
              const items = groupedFindings[cat];
              const { uniqueSpans, uniqueReasons } = deduplicateCategoryReasons(items);
              const phraseSummary = CATEGORY_PHRASE_SUMMARY[cat] ?? "Matched triggers";
              return (
                <div
                  key={cat}
                  className="rounded-xl border border-amber-200/70 dark:border-amber-500/20 bg-amber-50/40 dark:bg-amber-950/10 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold">
                      {CATEGORY_GROUP_LABELS[cat] ?? cat}
                    </span>
                    <Badge variant="outline" className="text-xs">
                      {items.length}
                    </Badge>
                  </div>

                  {items.length > 1 && (
                    <div className="text-xs font-medium text-foreground/85">
                      {phraseSummary} ({items.length} phrases)
                    </div>
                  )}

                  <div className="flex items-center gap-1.5 flex-wrap">
                    {uniqueSpans.map((sp, idx) => (
                      <span
                        key={`${cat}-span-${idx}`}
                        className="inline-flex items-center gap-1"
                      >
                        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] break-all">
                          {sp.span}
                        </code>
                        <Badge
                          variant={sp.severity === 3 ? "destructive" : "secondary"}
                          className="text-[10px] h-4 px-1.5"
                        >
                          S{sp.severity}
                        </Badge>
                      </span>
                    ))}
                  </div>

                  <ul className="space-y-1 text-xs text-muted-foreground">
                    {uniqueReasons.map((reason, idx) => (
                      <li key={`${cat}-reason-${idx}`}>{reason}</li>
                    ))}
                  </ul>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>
    </div>
  );
}
