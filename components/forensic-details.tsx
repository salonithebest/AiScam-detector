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
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Globe className="h-4 w-4 text-primary" />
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
                className="rounded-lg border bg-muted/20 p-3 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold break-all">
                    {lc.host}
                  </span>
                  <Badge variant="outline" className="text-xs">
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
                    ) : lc.redirectStatus === "skipped" ? (
                      <span>Skipped (no redirect flags)</span>
                    ) : lc.redirectStatus === "failed" ? (
                      <span>Timed out or unreachable (failed open)</span>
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
                  <div key={`${t.tactic}-${idx}`} className="rounded-md border p-2.5 text-xs space-y-1">
                    <Badge variant="secondary">{TACTIC_LABELS[t.tactic]}</Badge>
                    <p className="text-muted-foreground leading-relaxed">{t.explanation}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Findings by Category */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Layers className="h-4 w-4 text-primary" />
            Forensic Findings ({result.findings.length})
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {categories.length === 0 ? (
            <p className="text-muted-foreground">
              No deterministic red-flag triggers matched.
            </p>
          ) : (
            categories.map((cat) => (
              <div key={cat} className="rounded-lg border p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">
                    {CATEGORY_GROUP_LABELS[cat] ?? cat}
                  </span>
                  <Badge variant="outline" className="text-xs">
                    {groupedFindings[cat].length}
                  </Badge>
                </div>
                <ul className="space-y-1.5 text-xs">
                  {groupedFindings[cat].map((item, idx) => (
                    <li key={`${cat}-${idx}`} className="space-y-0.5">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] break-all">
                          {item.span}
                        </code>
                        <Badge
                          variant={item.severity === 3 ? "destructive" : "secondary"}
                          className="text-[10px] h-4 px-1.5"
                        >
                          Severity {item.severity}
                        </Badge>
                      </div>
                      <p className="text-muted-foreground">{item.reason}</p>
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
