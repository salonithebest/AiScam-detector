"use client";

import { motion } from "framer-motion";
import { ArrowDownRight, Lock, QrCode, ShieldCheck, Sparkles } from "lucide-react";
import { BrandSymbol } from "./brand-logo";

export function HeroSection() {
  return (
    <section id="home" className="relative overflow-hidden pt-10 pb-12 sm:pt-16 sm:pb-16">
      {/* Subtle Cybersecurity Grid & Glows */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -z-10 bg-[linear-gradient(to_right,rgba(148,163,184,0.06)_1px,transparent_1px),linear-gradient(to_bottom,rgba(148,163,184,0.06)_1px,transparent_1px)] bg-[size:42px_42px] [mask-image:radial-gradient(ellipse_at_center,black_45%,transparent_80%)]"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-24 left-1/4 h-72 w-72 rounded-full bg-orange-500/15 blur-3xl -z-10"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-10 right-1/5 h-80 w-80 rounded-full bg-violet-600/15 blur-3xl -z-10"
      />

      <div className="mx-auto max-w-6xl px-4 sm:px-6 grid gap-10 lg:grid-cols-[1.2fr_0.8fr] items-center">
        {/* Left Copy */}
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: "easeOut" }}
          className="space-y-6"
        >
          <div className="inline-flex items-center gap-2 rounded-full border border-violet-500/30 bg-violet-500/10 px-3.5 py-1.5 text-xs font-medium text-violet-600 dark:text-violet-300">
            <Sparkles className="h-3.5 w-3.5 text-orange-400" />
            <span>Hybrid URL Forensics + Gemini 3.5 AI Defense</span>
          </div>

          <h1 className="text-3xl sm:text-5xl lg:text-[3.35rem] font-extrabold tracking-tight leading-[1.08] text-foreground">
            Your Digital Safety{" "}
            <span className="bg-gradient-to-r from-orange-400 via-rose-400 to-violet-400 bg-clip-text text-transparent">
              Starts Here.
            </span>
          </h1>

          <p className="max-w-xl text-base sm:text-lg text-muted-foreground leading-relaxed">
            Detect scams before they cost you. Analyze suspicious messages, links, emails, and QR codes using intelligent AI-powered security.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <a
              href="#analyzer"
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-orange-500 via-rose-500 to-violet-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-orange-500/20 hover:brightness-110 transition-all"
            >
              Scan for Scams
              <ArrowDownRight className="h-4 w-4" />
            </a>

            <a
              href="#how-it-works"
              className="inline-flex items-center justify-center gap-2 rounded-xl border border-border/80 bg-card/70 px-5 py-3 text-sm font-semibold text-foreground hover:bg-muted/80 backdrop-blur transition-colors"
            >
              Explore Protection
            </a>
          </div>

          {/* Trust Microcopy Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 text-xs text-muted-foreground">
            <div className="flex items-center gap-2 rounded-lg border border-border/60 bg-card/50 px-3 py-2 backdrop-blur-sm">
              <Lock className="h-4 w-4 text-emerald-500 shrink-0" />
              <span>Zero message storage or logging</span>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-border/60 bg-card/50 px-3 py-2 backdrop-blur-sm">
              <QrCode className="h-4 w-4 text-orange-400 shrink-0" />
              <span>In-browser UPI & QR decoding</span>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-border/60 bg-card/50 px-3 py-2 backdrop-blur-sm">
              <ShieldCheck className="h-4 w-4 text-violet-400 shrink-0" />
              <span>DNS-pinned SSRF protection</span>
            </div>
          </div>
        </motion.div>

        {/* Right Glowing Shield Radar */}
        <motion.div
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5, delay: 0.1 }}
          className="relative flex items-center justify-center py-4"
        >
          <div className="relative h-64 w-64 sm:h-72 sm:w-72 flex items-center justify-center">
            {/* Ambient radial glow */}
            <div className="absolute inset-4 rounded-full bg-gradient-to-tr from-orange-500/25 via-rose-500/15 to-violet-600/25 blur-2xl" />

            {/* Concentric radar rings */}
            <motion.div
              animate={{ scale: [1, 1.08, 1], opacity: [0.35, 0.65, 0.35] }}
              transition={{ duration: 4, repeat: Infinity, ease: "easeInOut" }}
              className="absolute inset-0 rounded-full border border-violet-500/25"
            />
            <motion.div
              animate={{ scale: [1, 1.05, 1], opacity: [0.5, 0.85, 0.5] }}
              transition={{ duration: 3, repeat: Infinity, ease: "easeInOut", delay: 0.5 }}
              className="absolute inset-6 rounded-full border border-orange-500/30"
            />
            <div className="absolute inset-12 rounded-full border border-emerald-500/25 bg-card/40 backdrop-blur-md shadow-2xl" />

            {/* Central custom geometric shield */}
            <div className="relative z-10 flex items-center justify-center">
              <BrandSymbol className="h-24 w-24 sm:h-28 sm:w-28 drop-shadow-[0_0_24px_rgba(249,115,22,0.35)]" />
              {/* Animated scanning laser line */}
              <motion.div
                animate={{ y: [-38, 38, -38] }}
                transition={{ duration: 3.2, repeat: Infinity, ease: "easeInOut" }}
                className="absolute inset-x-0 h-[2px] bg-gradient-to-r from-transparent via-emerald-400 to-transparent shadow-[0_0_12px_rgba(16,185,129,0.9)]"
              />
            </div>

            {/* Floating telemetry chips */}
            <motion.div
              animate={{ y: [-3, 3, -3] }}
              transition={{ duration: 3.8, repeat: Infinity, ease: "easeInOut" }}
              className="absolute top-3 -left-2 sm:left-0 rounded-lg border border-orange-500/30 bg-card/90 px-2.5 py-1.5 text-[11px] font-mono shadow-lg backdrop-blur"
            >
              <span className="text-orange-400">●</span> Homoglyph Guard
            </motion.div>
            <motion.div
              animate={{ y: [3, -3, 3] }}
              transition={{ duration: 4.2, repeat: Infinity, ease: "easeInOut" }}
              className="absolute bottom-6 -right-2 sm:right-0 rounded-lg border border-emerald-500/30 bg-card/90 px-2.5 py-1.5 text-[11px] font-mono shadow-lg backdrop-blur"
            >
              <span className="text-emerald-400">✓</span> Grounded AI Ready
            </motion.div>
            <motion.div
              animate={{ y: [-2, 4, -2] }}
              transition={{ duration: 4.6, repeat: Infinity, ease: "easeInOut" }}
              className="hidden sm:block absolute bottom-8 -left-4 rounded-lg border border-violet-500/30 bg-card/90 px-2.5 py-1.5 text-[11px] font-mono shadow-lg backdrop-blur"
            >
              <span className="text-violet-400">◈</span> UPI QR Inspector
            </motion.div>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
