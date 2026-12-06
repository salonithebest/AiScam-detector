"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import {
  AlertTriangle,
  ArrowUpRight,
  ChevronDown,
  Cpu,
  ExternalLink,
  Eye,
  FileWarning,
  Globe,
  Lock,
  PhoneCall,
  QrCode,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DEMO_SCENARIOS, type DemoScenario } from "@/lib/demo-scenarios";
import { BrandLogo } from "./brand-logo";

const HOW_IT_WORKS = [
  {
    step: "01",
    title: "Deterministic Forensics",
    description:
      "Extracts URLs, bare domains, and upi://pay strings to detect IP hosts, Punycode, brand digit-lookalikes, urgency, and credential traps in milliseconds.",
    icon: Cpu,
    accent: "from-orange-500 to-amber-500",
  },
  {
    step: "02",
    title: "DNS-Pinned Live & QR Checks",
    description:
      "Decodes QR screenshots in-browser via canvas and runs strict 1.5s timeout-capped HEAD redirect & RDAP domain-age lookups with SSRF IP pinning.",
    icon: Globe,
    accent: "from-violet-600 to-indigo-500",
  },
  {
    step: "03",
    title: "Grounded AI & Triage Plan",
    description:
      "Gemini 3.5 explains psychological tactics based strictly on verified forensic facts and generates status-aware recovery steps including 1930 guidance.",
    icon: Sparkles,
    accent: "from-emerald-500 to-teal-500",
  },
];

const COMMON_SCAMS: Array<{
  badge: string;
  title: string;
  example: string;
  tactic: string;
  scenarioId: string;
}> = [
  {
    badge: "Banking / KYC",
    title: "Fake KYC Suspension SMS",
    example:
      "URGENT: Your SBI Bank KYC expires within 24 hours! Verify at bit.ly/sbi-kyc-update or account will be blocked.",
    tactic: "Artificial Urgency + Shortened Link + Authority",
    scenarioId: "upi-kyc",
  },
  {
    badge: "Job Fraud",
    title: "Prepaid Task & Work-From-Home Offer",
    example:
      "Earn Rs. 5,000/day liking videos! Pay a small registration fee via UPI collect request on hr-rewards-onboarding.xyz.",
    tactic: "Greed Lure + High-Risk TLD + Collect Trap",
    scenarioId: "fake-job",
  },
  {
    badge: "Logistics Spoof",
    title: "Customs / Courier Fee Phishing",
    example:
      "Courier Notice: Your FedEx parcel is held at Customs. Pay processing fee immediately at paypa1-support.com/login.",
    tactic: "Brand Digit-Substitution + Fear",
    scenarioId: "delivery-phish",
  },
  {
    badge: "Prize / Lottery",
    title: "Unsolicited Cashback & Lottery Claim",
    example:
      "LAST WARNING: You won Rs 25,00,000 in Mega Lottery! Claim reward within 2 hours at tinyurl.com/claim-prize-99.",
    tactic: "Jackpot Bait + Countdown Pressure",
    scenarioId: "lottery-prize",
  },
];

const SAFETY_TIPS = [
  {
    icon: QrCode,
    title: "Never scan a QR code to receive money",
    detail:
      "QR codes and UPI collect requests only authorize outgoing payments. Receiving funds never requires entering your UPI PIN.",
  },
  {
    icon: Eye,
    title: "Inspect the root domain character-by-character",
    detail:
      "Attackers swap 'l' for '1' or 'o' for '0' (like paypa1-support.com) and hide real hosts inside long subdomains.",
  },
  {
    icon: Lock,
    title: "Ignore artificial 24-hour countdown threats",
    detail:
      "Legitimate banks and tax agencies do not force immediate KYC verification through shortened SMS links.",
  },
  {
    icon: ShieldCheck,
    title: "Verify inside official apps directly",
    detail:
      "Close the message, open your bank's official mobile app, or dial the customer care number printed on the back of your card.",
  },
  {
    icon: AlertTriangle,
    title: "Guard OTPs, CVVs, and screen-sharing",
    detail:
      "Never share OTPs or install remote-support apps requested by unsolicited callers posing as courier or bank support.",
  },
  {
    icon: PhoneCall,
    title: "Report within the golden hour",
    detail:
      "If money was debited or credentials exposed in India, call 1930 immediately and log a complaint on cybercrime.gov.in.",
  },
];

const FAQS = [
  {
    q: "How accurate is AI Scam Shield?",
    a: "AI Scam Shield provides automated risk indicators, not a 100% guarantee. It combines deterministic URL/keyword forensics with Gemini 3.5 semantic explanation—and enforces severity floors so high-risk links cannot be marked Safe by AI.",
  },
  {
    q: "Are my pasted messages, URLs, or QR screenshots stored?",
    a: "No. Analyses execute statelessly in memory, user message text is never logged to server logs, and QR images are decoded 100% locally inside your browser before only the extracted text or link is inspected.",
  },
  {
    q: "What happens if Gemini AI is unavailable or rate-limited?",
    a: "The system fails open cleanly: deterministic forensics, inline phrase highlighting, live URL checks, and situation-aware action plans continue working and display an explicit 'AI unavailable' status badge.",
  },
  {
    q: "Why does the score split Forensic vs AI?",
    a: "Transparency builds trust. Showing both the rule-based Forensic score and the Gemini AI score lets you inspect the deterministic domain/keyword evidence alongside the psychological-tactic explanation.",
  },
];

export function CyberSections({
  onLoadExample,
}: {
  onLoadExample: (scenario: DemoScenario) => void;
}) {
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  return (
    <div className="space-y-20 pt-8">
      {/* HOW IT WORKS */}
      <section id="how-it-works" className="mx-auto max-w-6xl px-4 sm:px-6 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <Badge variant="outline" className="border-violet-500/30 bg-violet-500/10 text-violet-500 dark:text-violet-300">
            Architecture
          </Badge>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
            How AI Scam Shield Works
          </h2>
          <p className="text-sm sm:text-base text-muted-foreground">
            Three defensive layers verify domain facts first, then explain psychological manipulation in plain English.
          </p>
        </div>

        <div className="grid gap-5 md:grid-cols-3">
          {HOW_IT_WORKS.map((item, idx) => {
            const Icon = item.icon;
            return (
              <motion.div
                key={item.step}
                initial={{ opacity: 0, y: 14 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.2 }}
                transition={{ duration: 0.35, delay: idx * 0.08 }}
                whileHover={{ y: -4 }}
              >
                <Card className="h-full border-border/70 bg-card/75 backdrop-blur-md shadow-lg hover:border-violet-500/40 transition-colors">
                  <CardHeader className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span
                        className={`flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br ${item.accent} text-white shadow-md`}
                      >
                        <Icon className="h-5 w-5" />
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">
                        STEP {item.step}
                      </span>
                    </div>
                    <CardTitle className="text-lg">{item.title}</CardTitle>
                  </CardHeader>
                  <CardContent className="text-sm text-muted-foreground leading-relaxed">
                    {item.description}
                  </CardContent>
                </Card>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* COMMON DIGITAL SCAMS & EXAMPLES */}
      <section id="scams" className="mx-auto max-w-6xl px-4 sm:px-6 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <Badge variant="outline" className="border-orange-500/30 bg-orange-500/10 text-orange-500 dark:text-orange-300">
            Threat Intelligence
          </Badge>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
            Common Digital Scams & Real-World Examples
          </h2>
          <p className="text-sm sm:text-base text-muted-foreground">
            Click any real-world attack pattern below to load it directly into the live scanner console.
          </p>
        </div>

        <div className="grid gap-5 md:grid-cols-2">
          {COMMON_SCAMS.map((scam) => {
            const matchedScenario = DEMO_SCENARIOS.find(
              (s) => s.id === scam.scenarioId
            );
            return (
              <Card
                key={scam.title}
                className="border-border/70 bg-card/75 backdrop-blur-md hover:border-orange-500/40 transition-all shadow-md"
              >
                <CardHeader className="pb-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <Badge
                      variant="outline"
                      className="border-rose-500/30 bg-rose-500/10 text-rose-500 dark:text-rose-300"
                    >
                      {scam.badge}
                    </Badge>
                    <span className="text-[11px] font-mono text-muted-foreground">
                      {scam.tactic}
                    </span>
                  </div>
                  <CardTitle className="text-base sm:text-lg flex items-center gap-2">
                    <FileWarning className="h-4 w-4 text-orange-400 shrink-0" />
                    {scam.title}
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="rounded-lg border border-border/60 bg-background/60 p-3 font-mono text-xs text-muted-foreground leading-relaxed">
                    &ldquo;{scam.example}&rdquo;
                  </div>
                  {matchedScenario && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => onLoadExample(matchedScenario)}
                      className="gap-1.5 border-orange-500/30 hover:bg-orange-500/10 cursor-pointer"
                    >
                      Test This Example
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      </section>

      {/* ONLINE SAFETY TIPS */}
      <section id="tips" className="mx-auto max-w-6xl px-4 sm:px-6 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 text-emerald-500 dark:text-emerald-300">
            Prevention Playbook
          </Badge>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
            Online Safety Tips
          </h2>
          <p className="text-sm sm:text-base text-muted-foreground">
            Practical habits that neutralize over 90% of consumer phishing and payment traps before a click happens.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {SAFETY_TIPS.map((tip) => {
            const Icon = tip.icon;
            return (
              <Card
                key={tip.title}
                className="border-border/70 bg-card/70 backdrop-blur-md hover:border-emerald-500/40 transition-colors"
              >
                <CardHeader className="pb-2">
                  <div className="flex items-center gap-2.5">
                    <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-500">
                      <Icon className="h-4 w-4" />
                    </span>
                    <CardTitle className="text-sm font-semibold leading-snug">
                      {tip.title}
                    </CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="text-xs sm:text-sm text-muted-foreground leading-relaxed">
                  {tip.detail}
                </CardContent>
              </Card>
            );
          })}
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="mx-auto max-w-4xl px-4 sm:px-6 space-y-6">
        <div className="text-center space-y-2">
          <Badge variant="outline" className="border-violet-500/30 bg-violet-500/10 text-violet-500 dark:text-violet-300">
            FAQ
          </Badge>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
            Frequently Asked Questions
          </h2>
        </div>

        <div className="space-y-3">
          {FAQS.map((item, idx) => {
            const isOpen = openFaq === idx;
            return (
              <div
                key={item.q}
                className="rounded-xl border border-border/70 bg-card/75 backdrop-blur-md overflow-hidden"
              >
                <button
                  type="button"
                  onClick={() => setOpenFaq(isOpen ? null : idx)}
                  aria-expanded={isOpen}
                  className="w-full px-5 py-4 flex items-center justify-between gap-4 text-left font-medium text-sm sm:text-base hover:bg-muted/40 transition-colors cursor-pointer"
                >
                  <span>{item.q}</span>
                  <ChevronDown
                    className={`h-4 w-4 shrink-0 text-muted-foreground transition-transform ${
                      isOpen ? "rotate-180" : ""
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-5 pb-4 text-sm text-muted-foreground leading-relaxed border-t border-border/50 pt-3">
                    {item.a}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* ABOUT & PROFESSIONAL FOOTER */}
      <footer id="about" className="border-t border-border/60 bg-card/40 backdrop-blur-md">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-10 grid gap-8 md:grid-cols-3">
          <div className="space-y-3">
            <BrandLogo symbolClassName="h-9 w-9" />
            <p className="text-xs text-muted-foreground leading-relaxed max-w-xs">
              An explainable digital scam defense platform built to detect phishing, inspect suspicious domains & QR codes, and empower safe decisions.
            </p>
          </div>

          <div className="space-y-2.5 text-sm">
            <div className="font-semibold text-foreground">Platform</div>
            <ul className="space-y-1.5 text-xs text-muted-foreground">
              <li>
                <a href="#analyzer" className="hover:text-foreground transition-colors">
                  Threat Console
                </a>
              </li>
              <li>
                <a href="#how-it-works" className="hover:text-foreground transition-colors">
                  How It Works
                </a>
              </li>
              <li>
                <a href="#scams" className="hover:text-foreground transition-colors">
                  Common Scams
                </a>
              </li>
              <li>
                <a href="#tips" className="hover:text-foreground transition-colors">
                  Protection Tips
                </a>
              </li>
            </ul>
          </div>

          <div className="space-y-2.5 text-sm">
            <div className="font-semibold text-foreground">Emergency & Source</div>
            <ul className="space-y-1.5 text-xs text-muted-foreground">
              <li>
                India Cybercrime Helpline:{" "}
                <a href="tel:1930" className="font-semibold text-rose-400 hover:underline">
                  1930
                </a>
              </li>
              <li>
                <a
                  href="https://cybercrime.gov.in"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 hover:text-foreground underline"
                >
                  cybercrime.gov.in
                  <ExternalLink className="h-3 w-3" />
                </a>
              </li>
              <li>
                <a
                  href="https://github.com/salonithebest/AiScam-detector"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 hover:text-foreground underline"
                >
                  GitHub Repository
                  <ExternalLink className="h-3 w-3" />
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="border-t border-border/50 py-4 px-4 text-center text-xs text-muted-foreground">
          AI Scam Shield provides automated risk indicators and educational guidance — never a 100% guarantee.
        </div>
      </footer>
    </div>
  );
}
