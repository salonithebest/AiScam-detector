"use client";

import { useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";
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
import { Textarea } from "@/components/ui/textarea";
import { DEMO_SCENARIOS, type DemoScenario } from "@/lib/demo-scenarios";
import { decodeQrFromImageFile } from "@/lib/qr-decoder";
import type { AnalyzeResponse, UserStatus } from "@/lib/schemas";
import { ActionPlanCard } from "./action-plan-card";
import { CyberSections } from "./cyber-sections";
import { ForensicDetails } from "./forensic-details";
import { HeroSection } from "./hero-section";
import { InlineHighlighter } from "./inline-highlighter";
import { Navbar } from "./navbar";
import { VerdictCard } from "./verdict-card";
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  QrCode,
  RotateCcw,
  SearchCheck,
  Terminal,
  X,
} from "lucide-react";

const STATUS_BUTTONS: Array<{ value: UserStatus; label: string }> = [
  { value: "not_clicked", label: "Not clicked yet" },
  { value: "clicked", label: "Clicked the link" },
  { value: "shared_sensitive", label: "Shared OTP / UPI PIN / paid" },
];

const LOADING_MESSAGES = [
  "Scanning URLs, homoglyphs, and urgency patterns...",
  "Checking redirects and RDAP domain age (1.5s timeout)...",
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
  const [isDark, setIsDark] = useState(true);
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

  function applyScenario(found: DemoScenario, scrollToConsole = false) {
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
    if (scrollToConsole) {
      document.getElementById("analyzer")?.scrollIntoView({ behavior: "smooth" });
    }
  }

  function handleSelectDemo(scenarioId: string | null) {
    if (!scenarioId) return;
    const found = DEMO_SCENARIOS.find((s) => s.id === scenarioId);
    if (!found) return;
    applyScenario(found, false);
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
      const isLinkLike =
        /^(?:https?:\/\/|upi:\/\/|www\.)/i.test(decoded) ||
        (!decoded.includes(" ") && decoded.includes("."));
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
    <div className="min-h-screen bg-background text-foreground relative">
      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 right-4 z-50 max-w-sm w-[calc(100%-2rem)]"
        >
          <div
            className={`rounded-xl border p-3.5 shadow-2xl backdrop-blur-xl flex items-start gap-2.5 ${
              toast.type === "error"
                ? "bg-rose-500/15 border-rose-500/40 text-rose-200 bg-card/95"
                : toast.type === "success"
                ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-700 dark:text-emerald-200 bg-card/95"
                : "bg-violet-500/15 border-violet-500/40 text-foreground bg-card/95"
            }`}
          >
            {toast.type === "error" ? (
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0 text-rose-400" />
            ) : (
              <CheckCircle2 className="h-4 w-4 mt-0.5 shrink-0 text-emerald-400" />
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

      <Navbar isDark={isDark} onToggleTheme={toggleTheme} />

      <HeroSection />

      {/* Central Threat Intelligence Console */}
      <main id="analyzer" className="mx-auto max-w-5xl px-4 sm:px-6 pb-10 space-y-6 scroll-mt-24">
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, delay: 0.15 }}
        >
          <Card className="overflow-hidden border-border/80 bg-card/85 backdrop-blur-xl shadow-2xl shadow-violet-950/20">
            {/* Console Status Header */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 bg-muted/40 px-4 sm:px-6 py-2.5 text-xs">
              <div className="flex items-center gap-2 font-mono text-muted-foreground">
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
                </span>
                <Terminal className="h-3.5 w-3.5 ml-1 text-orange-400" />
                <span>THREAT INTELLIGENCE CONSOLE</span>
              </div>
              <span className="font-mono text-[11px] text-emerald-500 dark:text-emerald-400">
                Forensic Engine + Gemini 3.5 Ready
              </span>
            </div>

            <CardHeader className="pb-4 pt-5 px-4 sm:px-6">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="text-lg sm:text-xl">
                    Inspect a Suspicious Message, URL, or QR Code
                  </CardTitle>
                  <CardDescription>
                    Paste text, drop a link, or scan a payment QR image to uncover hidden phishing signals and recovery steps.
                  </CardDescription>
                </div>

                <div className="shrink-0">
                  <Select
                    value={selectedDemo || null}
                    onValueChange={handleSelectDemo}
                  >
                    <SelectTrigger
                      aria-label="Load demo scenario"
                      className="w-full sm:w-[240px] border-border/80 bg-background/60"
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

            <CardContent className="px-4 sm:px-6 pb-6">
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
                    placeholder="Paste an SMS, WhatsApp forward, or email body (e.g., URGENT: Your KYC expires within 24 hours...)"
                    className="resize-y font-sans text-sm border-border/80 bg-background/65 focus-visible:ring-violet-500/40"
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
                    placeholder="https://example-verify.com/login or upi://pay?pa=..."
                    className="font-mono text-sm border-border/80 bg-background/65 focus-visible:ring-violet-500/40"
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
                              ? "bg-gradient-to-r from-orange-500 to-rose-500 text-white border-0 shadow-sm shadow-orange-500/20 cursor-pointer"
                              : "border-border/80 bg-background/40 hover:bg-muted/70 cursor-pointer"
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
                    className="gap-2 bg-gradient-to-r from-emerald-500 via-teal-500 to-emerald-600 text-white border-0 shadow-lg shadow-emerald-500/25 hover:brightness-110 transition-all cursor-pointer px-5"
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
                    className="gap-1.5 border-violet-500/40 bg-violet-500/10 hover:bg-violet-500/20 text-foreground cursor-pointer"
                  >
                    {qrLoading ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        Scanning QR...
                      </>
                    ) : (
                      <>
                        <QrCode className="h-4 w-4 text-violet-400" />
                        Scan QR Image
                      </>
                    )}
                  </Button>

                  {(text || url || result) && !loading && (
                    <Button
                      type="button"
                      variant="ghost"
                      onClick={handleReset}
                      className="gap-1.5 hover:bg-muted/70 cursor-pointer"
                    >
                      <RotateCcw className="h-4 w-4" />
                      Clear
                    </Button>
                  )}
                </div>

                {loading && (
                  <div className="space-y-2 pt-1">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                      <motion.div
                        initial={{ x: "-100%" }}
                        animate={{ x: "100%" }}
                        transition={{ duration: 1.4, repeat: Infinity, ease: "easeInOut" }}
                        className="h-full w-1/2 rounded-full bg-gradient-to-r from-orange-500 via-violet-500 to-emerald-500"
                      />
                    </div>
                    <span className="block text-xs font-mono text-emerald-500 dark:text-emerald-400">
                      {LOADING_MESSAGES[loadingStep]}
                    </span>
                  </div>
                )}
              </form>
            </CardContent>
          </Card>
        </motion.div>

        {/* Results Dashboard */}
        {result && (
          <section className="space-y-5" aria-live="polite">
            <VerdictCard result={result} />

            <Card className="border-border/70 bg-card/85 backdrop-blur-md shadow-lg">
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
      </main>

      <CyberSections
        onLoadExample={(scenario) => applyScenario(scenario, true)}
      />
    </div>
  );
}
