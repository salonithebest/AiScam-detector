"use client";

import { useMemo, useState } from "react";
import type { ForensicFinding } from "@/lib/forensics";
import { Badge } from "@/components/ui/badge";
import { Info } from "lucide-react";

interface SpanGroup {
  key: string;
  start: number;
  end: number;
  span: string;
  maxSeverity: 1 | 2 | 3;
  items: ForensicFinding[];
}

const CATEGORY_LABELS: Record<ForensicFinding["category"], string> = {
  url_ip_host: "Raw IP Link",
  url_shortener: "Shortened URL",
  url_suspicious_tld: "High-Risk TLD",
  url_punycode: "Punycode Lookalike",
  url_brand_lookalike: "Brand Lookalike",
  url_hyphenated_brand: "Deceptive Domain Pattern",
  url_excessive_subdomains: "Excessive Subdomains",
  urgency: "Urgency Trigger",
  authority: "Authority Cue",
  credentials_payment: "Credential / Payment Risk",
  greed: "Reward / Job Lure",
};

function severityStyle(sev: 1 | 2 | 3, selected: boolean): string {
  const ring = selected ? "ring-2 ring-offset-1 ring-foreground/40 " : "";
  if (sev === 3) {
    return `${ring}bg-rose-500/15 border-b-2 border-rose-500 text-rose-700 dark:text-rose-300 hover:bg-rose-500/25`;
  }
  if (sev === 2) {
    return `${ring}bg-amber-500/15 border-b-2 border-amber-500 text-amber-800 dark:text-amber-300 hover:bg-amber-500/25`;
  }
  return `${ring}bg-sky-500/10 border-b border-sky-500/70 text-sky-800 dark:text-sky-300 hover:bg-sky-500/20`;
}

export function InlineHighlighter({
  text,
  findings,
}: {
  text: string;
  findings: ForensicFinding[];
}) {
  const groups = useMemo<SpanGroup[]>(() => {
    const textFindings = findings.filter(
      (f) => f.source === "text" && f.start >= 0 && f.end > f.start && f.end <= text.length
    );

    const byRange = new Map<string, SpanGroup>();
    for (const f of textFindings) {
      const key = `${f.start}:${f.end}`;
      const existing = byRange.get(key);
      if (existing) {
        if (!existing.items.some((i) => i.reason === f.reason)) {
          existing.items.push(f);
        }
        if (f.severity > existing.maxSeverity) {
          existing.maxSeverity = f.severity;
        }
      } else {
        byRange.set(key, {
          key,
          start: f.start,
          end: f.end,
          span: text.slice(f.start, f.end),
          maxSeverity: f.severity,
          items: [f],
        });
      }
    }

    const sorted = Array.from(byRange.values()).sort((a, b) => a.start - b.start);
    // Ensure strictly non-overlapping segments for safe string slicing
    const safe: SpanGroup[] = [];
    let cursor = 0;
    for (const g of sorted) {
      if (g.start < cursor) continue;
      safe.push(g);
      cursor = g.end;
    }
    return safe;
  }, [text, findings]);

  const [activeKey, setActiveKey] = useState<string | null>(
    groups[0]?.key ?? null
  );

  const activeGroup =
    groups.find((g) => g.key === activeKey) ?? groups[0] ?? null;

  if (!text.trim()) {
    return (
      <p className="text-sm text-muted-foreground">
        Analysis was run on the submitted URL only. Check the forensic link breakdown below.
      </p>
    );
  }

  const segments: Array<
    { type: "plain"; value: string; key: string } | { type: "highlight"; group: SpanGroup }
  > = [];

  let cursor = 0;
  for (const g of groups) {
    if (g.start > cursor) {
      segments.push({
        type: "plain",
        value: text.slice(cursor, g.start),
        key: `plain-${cursor}`,
      });
    }
    segments.push({ type: "highlight", group: g });
    cursor = g.end;
  }
  if (cursor < text.length) {
    segments.push({
      type: "plain",
      value: text.slice(cursor),
      key: `plain-${cursor}`,
    });
  }

  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-amber-200/80 dark:border-amber-500/20 bg-amber-50/40 dark:bg-amber-950/15 p-4 text-sm leading-7 whitespace-pre-wrap break-words font-sans">
        {segments.map((seg) => {
          if (seg.type === "plain") {
            return <span key={seg.key}>{seg.value}</span>;
          }
          const g = seg.group;
          const isSelected = activeGroup?.key === g.key;
          return (
            <button
              key={g.key}
              type="button"
              onClick={() => setActiveKey(g.key)}
              onMouseEnter={() => setActiveKey(g.key)}
              title={g.items.map((i) => i.reason).join(" • ")}
              className={`inline rounded px-1 py-0.5 text-left font-medium transition-colors cursor-pointer ${severityStyle(
                g.maxSeverity,
                isSelected
              )}`}
            >
              {g.span}
            </button>
          );
        })}
      </div>

      {groups.length > 0 && activeGroup ? (
        <div className="rounded-xl border border-amber-200/80 dark:border-amber-500/25 bg-card p-3.5 text-sm space-y-2 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Info className="h-4 w-4 text-muted-foreground shrink-0" />
              <span className="font-mono text-xs bg-muted px-2 py-0.5 rounded break-all">
                {activeGroup.span}
              </span>
            </div>
            <span className="text-xs text-muted-foreground">
              Tap or hover highlighted phrases to inspect
            </span>
          </div>
          <ul className="space-y-1.5">
            {activeGroup.items.map((item, idx) => (
              <li key={`${item.category}-${idx}`} className="flex items-start gap-2">
                <Badge
                  variant={item.severity === 3 ? "destructive" : "secondary"}
                  className="mt-0.5 shrink-0"
                >
                  {CATEGORY_LABELS[item.category]} · S{item.severity}
                </Badge>
                <span className="text-foreground/90">{item.reason}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">
          No specific red-flag phrases or risky links were highlighted inside the message text.
        </p>
      )}
    </div>
  );
}
