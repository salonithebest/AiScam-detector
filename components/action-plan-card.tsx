"use client";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AnalyzeResponse, UserStatus } from "@/lib/schemas";
import { CheckCircle2, ExternalLink, PhoneCall, ShieldAlert } from "lucide-react";

const STATUS_OPTIONS: Array<{ value: UserStatus; label: string; hint: string }> = [
  {
    value: "not_clicked",
    label: "Not clicked yet",
    hint: "I only received or saw it",
  },
  {
    value: "clicked",
    label: "Clicked the link",
    hint: "I opened the page",
  },
  {
    value: "shared_sensitive",
    label: "Shared OTP / UPI PIN / paid",
    hint: "Immediate recovery steps",
  },
];

export function ActionPlanCard({
  result,
  status,
  onStatusChange,
}: {
  result: AnalyzeResponse;
  status: UserStatus;
  onStatusChange: (next: UserStatus) => void;
}) {
  const steps = result.actionPlansByStatus[status] ?? result.actionPlan;
  const showHelpline =
    result.riskLabel === "High Risk" || status === "shared_sensitive";

  return (
    <Card className="border-border/70 bg-card/85 backdrop-blur-md shadow-lg">
      <CardHeader className="pb-3 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <CardTitle className="text-base flex items-center gap-2.5">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-emerald-500 to-teal-500 text-white shadow-sm">
              <CheckCircle2 className="h-4 w-4" />
            </span>
            What To Do Now
          </CardTitle>
          <span className="text-xs text-muted-foreground">
            Tailors automatically to what you have done so far
          </span>
        </div>

        {/* Status Toggle */}
        <div
          role="radiogroup"
          aria-label="What have you done so far?"
          className="grid grid-cols-1 sm:grid-cols-3 gap-2"
        >
          {STATUS_OPTIONS.map((opt) => {
            const active = status === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="radio"
                aria-checked={active}
                onClick={() => onStatusChange(opt.value)}
                className={`rounded-xl border p-2.5 text-left transition-all cursor-pointer ${
                  active
                    ? "border-violet-500 bg-gradient-to-br from-violet-500/15 via-orange-500/10 to-transparent ring-1 ring-violet-500/60 shadow-xs"
                    : "border-border/70 bg-background/50 hover:bg-muted/60"
                }`}
              >
                <div className="text-sm font-medium">{opt.label}</div>
                <div className="text-xs text-muted-foreground">{opt.hint}</div>
              </button>
            );
          })}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <ol className="space-y-2.5">
          {steps.map((step, idx) => (
            <li
              key={`${status}-${idx}`}
              className="flex items-start gap-3 rounded-xl border border-border/70 bg-background/55 p-3.5 text-sm"
            >
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-orange-500 to-violet-600 text-white text-xs font-bold shadow-xs">
                {idx + 1}
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>

        {showHelpline && (
          <Alert variant="destructive" className="border-rose-500/50 bg-gradient-to-r from-rose-500/15 via-orange-500/10 to-violet-500/10">
            <ShieldAlert className="h-4 w-4" />
            <AlertTitle className="font-semibold">
              Indian Cybercrime Emergency Support
            </AlertTitle>
            <AlertDescription className="space-y-2 pt-1 text-foreground/90">
              <p>
                If money was debited, an OTP/UPI PIN was shared, or fraud occurred, report within the golden hour to help freeze funds:
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <a
                  href="tel:1930"
                  className="inline-flex items-center gap-1.5 rounded-md bg-gradient-to-r from-rose-600 to-orange-500 px-3 py-1.5 text-xs font-semibold text-white hover:brightness-110 transition-all shadow-sm no-underline"
                >
                  <PhoneCall className="h-3.5 w-3.5" />
                  Call Helpline 1930
                </a>
                <a
                  href="https://cybercrime.gov.in"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-background/80 px-3 py-1.5 text-xs font-semibold text-foreground hover:bg-muted transition-colors no-underline"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Report on cybercrime.gov.in
                </a>
              </div>
            </AlertDescription>
          </Alert>
        )}
      </CardContent>
    </Card>
  );
}
