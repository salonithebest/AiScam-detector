"use client";

import { motion } from "framer-motion";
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
      border: "border-rose-500/40",
      bg: "bg-gradient-to-br from-rose-500/10 via-orange-500/5 to-card/90 backdrop-blur-md",
      stroke: "stroke-rose-500",
      text: "text-rose-500 dark:text-rose-400",
      badgeClass:
        "bg-gradient-to-r from-rose-600 to-orange-500 text-white border-0 shadow-md shadow-rose-500/20",
      statusHint: "Dangerous Threat Indicators",
      Icon: ShieldAlert,
    };
  }
  if (label === "Suspicious") {
    return {
      border: "border-orange-500/40",
      bg: "bg-gradient-to-br from-orange-500/10 via-amber-500/5 to-card/90 backdrop-blur-md",
      stroke: "stroke-orange-500",
      text: "text-orange-500 dark:text-orange-400",
      badgeClass:
        "bg-gradient-to-r from-orange-500 to-amber-500 text-white border-0 shadow-md shadow-orange-500/20",
      statusHint: "Proceed with Caution",
      Icon: AlertTriangle,
    };
  }
  return {
    border: "border-emerald-500/40",
    bg: "bg-gradient-to-br from-emerald-500/10 via-teal-500/5 to-card/90 backdrop-blur-md",
    stroke: "stroke-emerald-500",
    text: "text-emerald-500 dark:text-emerald-400",
    badgeClass:
      "bg-gradient-to-r from-emerald-500 to-teal-500 text-white border-0 shadow-md shadow-emerald-500/20",
    statusHint: "Low Risk Indicators",
    Icon: ShieldCheck,
  };
}

export function VerdictCard({ result }: { result: AnalyzeResponse }) {
  const theme = getVerdictTheme(result.riskLabel);
  const Icon = theme.Icon;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (result.score / 100) * circumference;

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, ease: "easeOut" }}
    >
      <Card className={`${theme.border} ${theme.bg} shadow-xl`}>
        <CardHeader className="pb-3">
          <div className="flex flex-col sm:flex-row sm:items-center gap-5">
            {/* Animated Risk Meter */}
            <div className="relative h-24 w-24 shrink-0 flex items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 92 92">
                <circle
                  cx="46"
                  cy="46"
                  r={radius}
                  fill="none"
                  strokeWidth="8"
                  className="stroke-muted/70"
                />
                <motion.circle
                  cx="46"
                  cy="46"
                  r={radius}
                  fill="none"
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  initial={{ strokeDashoffset: circumference }}
                  animate={{ strokeDashoffset: offset }}
                  transition={{ duration: 0.85, ease: "easeOut" }}
                  className={theme.stroke}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className={`text-2xl font-extrabold leading-none ${theme.text}`}>
                  {result.score}
                </span>
                <span className="text-[10px] font-mono uppercase tracking-wider text-muted-foreground mt-1">
                  / 100
                </span>
              </div>
            </div>

            <div className="flex-1 space-y-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className={`gap-1.5 px-3 py-1 text-sm ${theme.badgeClass}`}>
                  <Icon className="h-4 w-4" />
                  {result.riskLabel}
                </Badge>
                <Badge variant="outline" className="text-xs border-border/80 bg-background/50">
                  {theme.statusHint}
                </Badge>
                <Badge variant="secondary" className="text-xs font-mono">
                  Forensic: {result.heuristicScore}
                  {result.geminiScore !== null ? ` · AI: ${result.geminiScore}` : ""}
                </Badge>
                {!result.ai_unavailable ? (
                  <Badge
                    variant="outline"
                    className="text-xs gap-1 border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
                  >
                    <Sparkles className="h-3 w-3" />
                    AI: connected
                  </Badge>
                ) : (
                  <Badge
                    variant="outline"
                    className="text-xs gap-1 border-orange-500/40 bg-orange-500/10 text-orange-600 dark:text-orange-300"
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
            <Alert className="border-orange-500/30 bg-orange-500/5">
              <Info className="h-4 w-4" />
              <AlertTitle>Heuristic Mode Active</AlertTitle>
              <AlertDescription>{result.ai_notice}</AlertDescription>
            </Alert>
          )}

          {result.explanationPoints.length > 0 && (
            <div className="rounded-xl border border-border/70 bg-background/55 p-4 space-y-2 backdrop-blur-sm">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Why this score?
              </h3>
              <ul className="space-y-1.5 text-sm">
                {result.explanationPoints.map((point, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span className={`mt-2 h-1.5 w-1.5 rounded-full shrink-0 ${theme.text} bg-current`} />
                    <span className="leading-relaxed">{point}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>
    </motion.div>
  );
}
