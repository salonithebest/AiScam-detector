"use client";

import { useEffect, useRef, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import { DEMO_SCENARIOS } from "@/lib/demo-scenarios";
import { decodeQrFromImageFile } from "@/lib/qr-decoder";
import type { AnalyzeResponse, UserStatus } from "@/lib/schemas";
import { ActionPlanCard } from "./action-plan-card";
import { ForensicDetails } from "./forensic-details";
import { InlineHighlighter } from "./inline-highlighter";
import { VerdictCard } from "./verdict-card";
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  Moon,
  QrCode,
  RotateCcw,
  SearchCheck,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";

const STATUS_BUTTONS: Array<{ value: UserStatus; label: string }> = [
  { value: "not_clicked", label: "Not clicked yet" },
  { value: "clicked", label: "Clicked the link" },
  { value: "shared_sensitive", label: "Shared OTP / UPI PIN / paid" },
];

const LOADING_MESSAGES = [
  "Scanning URLs, homoglyphs, and urgency patterns...",
  "Checking redirects and RDAP domain age (2s timeout)...",
  "Running Gemini psychological-tactic explanation...",
];

interface ToastState {
  id: number;
  type: "error" | "info" | "success";
  title: string;
  message: string;
}

export function ScamShieldApp() {
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [status, setStatus] = useState<UserStatus>("not_clicked");
  const [selectedDemo, setSelectedDemo] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [loadingStep, setLoadingStep] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastState | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [analyzedText, setAnalyzedText] = useState("");
  const [isDark, setIsDark] = useState(false);
  const [qrLoading, setQrLoading] = useState(false);
  const inFlightRef = useRef(false);
  const qrInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!loading) return;
    const interval = setInterval(() => {
      setLoadingStep((prev) => (prev + 1) % LOADING_MESSAGES.length);
    }, 1100);
    return () => clearInterval(interval);
  }, [loading]);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(timer);
  }, [toast]);

  function showToast(type: ToastState["type"], title: string, message: string) {
    setToast({ id: Date.now(), type, title, message });
  }

  function toggleTheme() {
    const root = document.documentElement;
    const nextDark = !isDark;
    root.classList.toggle("dark", nextDark);
    setIsDark(nextDark);
  }

  function handleSelectDemo(scenarioId: string | null) {
    if (!scenarioId) return;
    const found = DEMO_SCENARIOS.find((s) => s.id === scenarioId);
    if (!found) return;
    setSelectedDemo(found.id);
    setText(found.text);
    setUrl(found.url);
    setErrorMsg(null);
    setResult(null);
    showToast(
      "info",
      "Demo Scenario Loaded",
      `Loaded "${found.label}". Click Analyze to inspect the risk indicators.`
    );
  }

  async function runAnalysis(targetText: string, targetUrl: string) {
    if (inFlightRef.current || loading) return;
    setErrorMsg(null);

    if (!targetText.trim() && !targetUrl.trim()) {
      const msg = "Paste a message or enter a URL before running an analysis.";
      setErrorMsg(msg);
      showToast("error", "Input Required", msg);
      return;
    }

    inFlightRef.current = true;
    setLoadingStep(0);
    setLoading(true);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: targetText, url: targetUrl, status }),
      });

      const data = await res.json();
      if (!res.ok) {
        const err = data?.error ?? "Unable to analyze the content right now.";
        setErrorMsg(err);
        showToast("error", "Analysis Error", err);
        return;
      }

      const parsed = data as AnalyzeResponse;
      setAnalyzedText(targetText);
      setResult(parsed);

      if (parsed.ai_unavailable) {
        showToast(
          "info",
          `AI unavailable (${parsed.ai_error_type ?? "model_error"})`,
          parsed.ai_notice ??
            "Deterministic risk indicators were computed."
        );
      } else {
        showToast(
          "success",
          `Verdict: ${parsed.riskLabel} (${parsed.score}/100)`,
          "Forensic and AI tactic inspection complete."
        );
      }
    } catch {
      const err = "Network error while contacting the analyzer. Please try again.";
      setErrorMsg(err);
      showToast("error", "Network Error", err);
    } finally {
      inFlightRef.current = false;
      setLoading(false);
    }
  }

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    await runAnalysis(text, url);
  }

  async function handleQrFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    setErrorMsg(null);
    setQrLoading(true);
    try {
      const decoded = await decodeQrFromImageFile(file);
      const isLinkLike = /^(?:https?:\/\/|upi:\/\/|www\.)/i.test(decoded) || (!decoded.includes(" ") && decoded.includes("."));
      const nextText = isLinkLike ? "" : decoded;
      const nextUrl = isLinkLike ? decoded : "";

      setText(nextText);
      setUrl(nextUrl);
      setSelectedDemo("");

      showToast("info", "QR Code Decoded", `Extracted: ${decoded.slice(0, 80)}`);
      await runAnalysis(nextText, nextUrl);
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Could not decode QR code from the selected image.";
      setErrorMsg(msg);
      showToast("error", "QR Scan Failed", msg);
    } finally {
      setQrLoading(false);
    }
  }

  function handleReset() {
    setText("");
    setUrl("");
    setSelectedDemo("");
    setStatus("not_clicked");
    setErrorMsg(null);
    setResult(null);
    setAnalyzedText("");
  }

  const activeDemoLabel =
    DEMO_SCENARIOS.find((s) => s.id === selectedDemo)?.label ??
    "Load demo scenario";

  return (
    <div className="min-h-screen bg-background text-foreground bg-[radial-gradient(ellipse_at_top_right,_rgba(251,146,60,0.18),_transparent_48%),radial-gradient(ellipse_at_top_left,_rgba(244,63,94,0.13),_transparent_48%),radial-gradient(ellipse_at_bottom,_rgba(245,158,11,0.10),_transparent_55%)] dark:bg-[radial-gradient(ellipse_at_top_right,_rgba(251,146,60,0.14),_transparent_48%),radial-gradient(ellipse_at_top_left,_rgba(244,63,94,0.12),_transparent_48%)]">
      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 right-4 z-50 max-w-sm w-[calc(100%-2rem)]"
        >
          <div
            className={`rounded-xl border p-3.5 shadow-xl backdrop-blur-md flex items-start gap-2.5 ${
              toast.type === "error"
                ? "bg-rose-50/95 border-rose-300 text-rose-900 dark:bg-rose-950/90 dark:border-rose-700 dark:text-rose-100"
                : toast.type === "success"
                ? "bg-emerald-50/95 border-emerald-300 text-emerald-900 dark:bg-emerald-950/90 dark:border-emerald-700 dark:text-emerald-100"
                : "bg-amber-50/95 border-amber-300 text-amber-950 dark:bg-amber-950/90 dark:border-amber-700 dark:text-amber-100"
            }`}
          >
            {toast.type === "error" ? (
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0" />
            ) : (
              <CheckCircle2 className="h-4 w-4 mt-0.5 shrink-0" />
            )}
            <div className="flex-1 text-xs space-y-0.5">
              <div className="font-semibold">{toast.title}</div>
              <div className="opacity-90">{toast.message}</div>
            </div>
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss notification"
              className="opacity-70 hover:opacity-100 cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Header */}
      <header className="border-b border-amber-200/70 dark:border-amber-500/20 bg-card/80 backdrop-blur-md sticky top-0 z-20">
        <div className="h-1 w-full bg-gradient-to-r from-amber-500 via-orange-500 to-rose-500" />
        <div className="mx-auto max-w-4xl px-4 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-amber-500 via-orange-500 to-rose-500 text-white shadow-md shadow-orange-500/25">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base sm:text-lg font-bold tracking-tight leading-none bg-gradient-to-r from-orange-600 via-amber-600 to-rose-600 dark:from-amber-400 dark:via-orange-400 dark:to-rose-400 bg-clip-text text-transparent">
                  AI Scam Shield
                </h1>
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                <span className="font-medium text-amber-700 dark:text-amber-300">Detect</span>
                {" · "}
                <span className="font-medium text-orange-700 dark:text-orange-300">Explain</span>
                {" · "}
                <span className="font-medium text-rose-700 dark:text-rose-300">Prevent</span>
                {" Digital Scams"}
              </p>
            </div>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={toggleTheme}
            aria-label="Toggle dark mode"
            className="gap-1.5 border-amber-300/70 dark:border-amber-500/30 hover:bg-amber-500/10"
          >
            {isDark ? (
              <Sun className="h-4 w-4 text-amber-400" />
            ) : (
              <Moon className="h-4 w-4 text-orange-600" />
            )}
            <span className="hidden sm:inline">{isDark ? "Light" : "Dark"}</span>
          </Button>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-6 sm:py-8 space-y-6">
        {/* Input Form */}
        <Card className="overflow-hidden border-amber-200/80 dark:border-amber-500/25 shadow-lg shadow-orange-500/5">
          <div className="h-1.5 w-full bg-gradient-to-r from-amber-400 via-orange-500 to-rose-500" />
          <CardHeader className="pb-4">
            <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
              <div className="space-y-1">
                <CardTitle className="text-lg sm:text-xl">
                  Check a Suspicious Message or Link
                </CardTitle>
                <CardDescription>
                  Paste an SMS, WhatsApp forward, email, or link. Deterministic URL forensics run alongside Gemini AI tactic analysis.
                </CardDescription>
              </div>

              <div className="shrink-0">
                <Select value={selectedDemo || null} onValueChange={handleSelectDemo}>
                  <SelectTrigger
                    aria-label="Load demo scenario"
                    className="w-full sm:w-[230px] border-amber-300/80 dark:border-amber-500/30 bg-amber-50/60 dark:bg-amber-950/30"
                  >
                    <SelectValue>{() => activeDemoLabel}</SelectValue>
                  </SelectTrigger>
                  <SelectContent align="end">
                    {DEMO_SCENARIOS.map((sc) => (
                      <SelectItem key={sc.id} value={sc.id}>
                        <span className="flex items-center justify-between gap-2 w-full">
                          <span>{sc.label}</span>
                        </span>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </CardHeader>

          <CardContent>
            <form onSubmit={handleAnalyze} className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor="scam-message" className="text-sm font-medium">
                  Message content (SMS, WhatsApp, or email)
                </label>
                <Textarea
                  id="scam-message"
                  rows={5}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  className="resize-y font-sans text-sm border-amber-200/80 dark:border-amber-500/25 focus-visible:ring-orange-500/40 bg-background/80"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="scam-url" className="text-sm font-medium">
                  Optional link / URL to inspect
                </label>
                <Input
                  id="scam-url"
                  type="text"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  className="font-mono text-sm border-amber-200/80 dark:border-amber-500/25 focus-visible:ring-orange-500/40 bg-background/80"
                />
              </div>

              <div className="space-y-1.5">
                <span className="text-sm font-medium block">
                  What have you done so far?
                </span>
                <div className="flex flex-wrap gap-2">
                  {STATUS_BUTTONS.map((opt) => {
                    const isSelected = status === opt.value;
                    return (
                      <Button
                        key={opt.value}
                        type="button"
                        variant={isSelected ? "default" : "outline"}
                        size="sm"
                        onClick={() => setStatus(opt.value)}
                        className={
                          isSelected
                            ? "bg-gradient-to-r from-rose-500 to-orange-500 text-white border-0 shadow-sm shadow-rose-500/20"
                            : "border-amber-300/70 dark:border-amber-500/30 hover:bg-amber-500/10"
                        }
                      >
                        {opt.label}
                      </Button>
                    );
                  })}
                </div>
              </div>

              {errorMsg && (
                <Alert variant="destructive">
                  <AlertCircle className="h-4 w-4" />
                  <AlertTitle>Check Input</AlertTitle>
                  <AlertDescription>{errorMsg}</AlertDescription>
                </Alert>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Button
                  type="submit"
                  disabled={loading || qrLoading}
                  className="gap-2 bg-gradient-to-r from-teal-600 via-emerald-600 to-teal-500 text-white border-0 shadow-md shadow-teal-600/25 hover:brightness-110 transition-all cursor-pointer"
                >
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <SearchCheck className="h-4 w-4" />
                      Analyze
                    </>
                  )}
                </Button>

                <input
                  ref={qrInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={handleQrFileChange}
                  aria-label="Upload QR code image"
                  className="hidden"
                />
                <Button
                  type="button"
                  variant="outline"
                  disabled={loading || qrLoading}
                  onClick={() => qrInputRef.current?.click()}
                  className="gap-1.5 border-amber-300/80 dark:border-amber-500/30 hover:bg-amber-500/10 cursor-pointer"
                >
                  {qrLoading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Scanning QR...
                    </>
                  ) : (
                    <>
                      <QrCode className="h-4 w-4 text-orange-600 dark:text-amber-400" />
                      Scan QR Image
                    </>
                  )}
                </Button>

                {loading && (
                  <span className="text-xs font-medium text-orange-700 dark:text-amber-300 animate-pulse">
                    {LOADING_MESSAGES[loadingStep]}
                  </span>
                )}

                {(text || url || result) && !loading && (
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={handleReset}
                    className="gap-1.5 hover:bg-amber-500/10"
                  >
                    <RotateCcw className="h-4 w-4" />
                    Clear
                  </Button>
                )}
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Results */}
        {result && (
          <section className="space-y-5" aria-live="polite">
            <VerdictCard result={result} />

            <Card className="border-amber-200/70 dark:border-amber-500/20 shadow-sm">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  Inline Phrase & Link Highlighter
                </CardTitle>
                <CardDescription>
                  Suspicious phrases and links are marked directly inside the message. Hover or tap any highlight to inspect why it was flagged.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <InlineHighlighter text={analyzedText} findings={result.findings} />
              </CardContent>
            </Card>

            <ActionPlanCard
              result={result}
              status={status}
              onStatusChange={setStatus}
            />

            <ForensicDetails result={result} />
          </section>
        )}

        <Separator className="bg-amber-200/70 dark:bg-amber-500/20" />

        <footer className="text-center text-xs text-muted-foreground pb-4">
          AI Scam Shield provides automated risk indicators and educational guidance — never a 100% guarantee. In an active financial fraud emergency in India, call{" "}
          <strong className="text-rose-600 dark:text-rose-400">1930</strong> or visit{" "}
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="underline text-orange-700 dark:text-amber-300 hover:text-foreground"
          >
            cybercrime.gov.in
          </a>
          .
        </footer>
      </main>
    </div>
  );
}
