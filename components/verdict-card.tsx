"use client";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AnalyzeResponse } from "@/lib/schemas";
import {
  AlertTriangle,
  Info,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

function getVerdictTheme(label: AnalyzeResponse["riskLabel"]) {
  if (label === "High Risk") {
    return {
      border: "border-rose-400/60 dark:border-rose-500/40",
      bg: "bg-gradient-to-br from-rose-50/90 via-orange-50/70 to-amber-50/50 dark:from-rose-950/40 dark:via-orange-950/20 dark:to-card",
      stroke: "stroke-rose-500",
      text: "text-rose-600 dark:text-rose-400",
      badgeClass:
        "bg-gradient-to-r from-rose-500 to-orange-500 text-white border-0 shadow-sm",
      Icon: ShieldAlert,
    };
  }
  if (label === "Suspicious") {
    return {
      border: "border-amber-400/70 dark:border-amber-500/40",
      bg: "bg-gradient-to-br from-amber-50/90 via-orange-50/70 to-yellow-50/50 dark:from-amber-950/40 dark:via-orange-950/20 dark:to-card",
      stroke: "stroke-amber-500",
      text: "text-amber-600 dark:text-amber-400",
      badgeClass:
        "bg-gradient-to-r from-amber-500 to-orange-500 text-white border-0 shadow-sm",
      Icon: AlertTriangle,
    };
  }
  return {
    border: "border-emerald-400/60 dark:border-emerald-500/40",
    bg: "bg-gradient-to-br from-emerald-50/90 via-teal-50/60 to-amber-50/40 dark:from-emerald-950/35 dark:via-teal-950/20 dark:to-card",
    stroke: "stroke-emerald-500",
    text: "text-emerald-600 dark:text-emerald-400",
    badgeClass:
      "bg-gradient-to-r from-emerald-500 to-teal-500 text-white border-0 shadow-sm",
    Icon: ShieldCheck,
  };
}

export function VerdictCard({ result }: { result: AnalyzeResponse }) {
  const theme = getVerdictTheme(result.riskLabel);
  const Icon = theme.Icon;
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (result.score / 100) * circumference;

  return (
    <Card className={`${theme.border} ${theme.bg}`}>
      <CardHeader className="pb-3">
        <div className="flex flex-col sm:flex-row sm:items-center gap-4">
          {/* Score Gauge */}
          <div className="relative h-24 w-24 shrink-0 flex items-center justify-center">
            <svg className="h-24 w-24 -rotate-90" viewBox="0 0 88 88">
              <circle
                cx="44"
                cy="44"
                r={radius}
                fill="none"
                strokeWidth="8"
                className="stroke-muted"
              />
              <circle
                cx="44"
                cy="44"
                r={radius}
                fill="none"
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={offset}
                className={`${theme.stroke} transition-all duration-500`}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`text-2xl font-bold leading-none ${theme.text}`}>
                {result.score}
              </span>
              <span className="text-[10px] uppercase tracking-wider text-muted-foreground mt-1">
                / 100
              </span>
            </div>
          </div>

          <div className="flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={`gap-1.5 px-2.5 py-1 text-sm ${theme.badgeClass}`}>
                <Icon className="h-4 w-4" />
                {result.riskLabel}
              </Badge>
              <Badge variant="secondary" className="text-xs font-mono">
                Forensic: {result.heuristicScore}
                {result.geminiScore !== null ? ` · AI: ${result.geminiScore}` : ""}
              </Badge>
              {!result.ai_unavailable ? (
                <Badge
                  variant="outline"
                  className="text-xs gap-1 border-emerald-500/40 text-emerald-700 dark:text-emerald-300"
                >
                  <Sparkles className="h-3 w-3" />
                  AI: connected
                </Badge>
              ) : (
                <Badge
                  variant="outline"
                  className="text-xs gap-1 border-amber-500/40 text-amber-700 dark:text-amber-300"
                >
                  AI unavailable ({result.ai_error_type ?? "model_error"})
                </Badge>
              )}
            </div>
            <CardTitle className="text-base sm:text-lg font-semibold leading-snug">
              {result.summary}
            </CardTitle>
            <p className="text-xs text-muted-foreground">
              Risk indicator only — automated analysis is not 100% accurate. Always verify sensitive requests through official apps or phone numbers.
            </p>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-3 pt-0">
        {result.ai_unavailable && result.ai_notice && (
          <Alert>
            <Info className="h-4 w-4" />
            <AlertTitle>Heuristic Mode Active</AlertTitle>
            <AlertDescription>{result.ai_notice}</AlertDescription>
          </Alert>
        )}

        {result.explanationPoints.length > 0 && (
          <div className="rounded-lg border bg-card/80 p-3.5 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Why this score?
            </h3>
            <ul className="space-y-1.5 text-sm">
              {result.explanationPoints.map((point, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className={`mt-1.5 h-1.5 w-1.5 rounded-full shrink-0 ${theme.text} bg-current`} />
                  <span>{point}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
