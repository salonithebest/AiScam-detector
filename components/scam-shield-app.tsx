"use client";

import { useState } from "react";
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
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import type { AnalyzeResponse, UserStatus } from "@/lib/schemas";
import { ActionPlanCard } from "./action-plan-card";
import { ForensicDetails } from "./forensic-details";
import { InlineHighlighter } from "./inline-highlighter";
import { VerdictCard } from "./verdict-card";
import {
  AlertCircle,
  Loader2,
  Moon,
  RotateCcw,
  SearchCheck,
  ShieldCheck,
  Sun,
} from "lucide-react";

const STATUS_BUTTONS: Array<{ value: UserStatus; label: string }> = [
  { value: "not_clicked", label: "Not clicked yet" },
  { value: "clicked", label: "Clicked the link" },
  { value: "shared_sensitive", label: "Shared OTP / UPI PIN / paid" },
];

export function ScamShieldApp() {
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [status, setStatus] = useState<UserStatus>("not_clicked");
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [analyzedText, setAnalyzedText] = useState("");
  const [isDark, setIsDark] = useState(false);

  function toggleTheme() {
    const root = document.documentElement;
    const nextDark = !isDark;
    root.classList.toggle("dark", nextDark);
    setIsDark(nextDark);
  }

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (!text.trim() && !url.trim()) {
      setErrorMsg("Paste a message or enter a URL before running an analysis.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, url, status }),
      });

      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data?.error ?? "Unable to analyze the content right now.");
        return;
      }

      setAnalyzedText(text);
      setResult(data as AnalyzeResponse);
    } catch {
      setErrorMsg("Network error while contacting the analyzer. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  function handleReset() {
    setText("");
    setUrl("");
    setStatus("not_clicked");
    setErrorMsg(null);
    setResult(null);
    setAnalyzedText("");
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Header */}
      <header className="border-b bg-card/60 backdrop-blur sticky top-0 z-20">
        <div className="mx-auto max-w-4xl px-4 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-primary text-primary-foreground">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base sm:text-lg font-bold tracking-tight leading-none">
                AI Scam Shield
              </h1>
              <p className="text-xs text-muted-foreground mt-0.5">
                Detect · Explain · Prevent Digital Scams
              </p>
            </div>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={toggleTheme}
            aria-label="Toggle dark mode"
            className="gap-1.5"
          >
            {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            <span className="hidden sm:inline">{isDark ? "Light" : "Dark"}</span>
          </Button>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-6 sm:py-8 space-y-6">
        {/* Input Form */}
        <Card>
          <CardHeader className="pb-4">
            <CardTitle className="text-lg sm:text-xl">
              Check a Suspicious Message or Link
            </CardTitle>
            <CardDescription>
              Paste an SMS, WhatsApp forward, email, or link. Deterministic URL forensics run alongside Gemini AI tactic analysis.
            </CardDescription>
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
                  className="resize-y font-sans text-sm"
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
                  className="font-mono text-sm"
                />
              </div>

              <div className="space-y-1.5">
                <span className="text-sm font-medium block">
                  What have you done so far?
                </span>
                <div className="flex flex-wrap gap-2">
                  {STATUS_BUTTONS.map((opt) => (
                    <Button
                      key={opt.value}
                      type="button"
                      variant={status === opt.value ? "default" : "outline"}
                      size="sm"
                      onClick={() => setStatus(opt.value)}
                    >
                      {opt.label}
                    </Button>
                  ))}
                </div>
              </div>

              {errorMsg && (
                <Alert variant="destructive">
                  <AlertCircle className="h-4 w-4" />
                  <AlertTitle>Check Input</AlertTitle>
                  <AlertDescription>{errorMsg}</AlertDescription>
                </Alert>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button type="submit" disabled={loading} className="gap-2">
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Inspecting signals...
                    </>
                  ) : (
                    <>
                      <SearchCheck className="h-4 w-4" />
                      Analyze
                    </>
                  )}
                </Button>

                {(text || url || result) && (
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={handleReset}
                    disabled={loading}
                    className="gap-1.5"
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

            <Card>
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

        <Separator />

        <footer className="text-center text-xs text-muted-foreground pb-4">
          AI Scam Shield provides automated risk indicators and educational guidance — never a 100% guarantee. In an active financial fraud emergency in India, call <strong>1930</strong> or visit{" "}
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="underline hover:text-foreground"
          >
            cybercrime.gov.in
          </a>
          .
        </footer>
      </main>
    </div>
  );
}
