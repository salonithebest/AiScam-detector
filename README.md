# AI Scam Shield

**Detect · Explain · Prevent Digital Scams**

AI Scam Shield is a full-stack web application that inspects suspicious SMS, WhatsApp forwards, emails, and URLs to surface **risk indicators** (`0–100` score: `Safe`, `Suspicious`, or `High Risk`), highlights risky phrases and links inline with clear explanations, and provides a situation-aware action plan tailored to what the user has already done.

> **Disclaimer:** AI Scam Shield provides automated risk indicators and educational guidance. It is **not** 100% accurate and cannot guarantee whether a message or link is safe or malicious. Always verify financial or account requests through official apps or trusted phone numbers.

---

## Architecture

```mermaid
flowchart LR
    U["User Input (Message, Optional URL, Status)"] --> API["POST /api/analyze (Zod Validation)"]
    API --> F["Deterministic Forensics (/lib/forensics.ts)"]
    F -->|"URL Extraction & Lexical Signals"| LC["Live URL Checks (/lib/live-checks.ts)"]
    LC -->|"SSRF-Safe HEAD Redirects (<= 3 hops, 2s timeout)"| RDAP["RDAP Domain Age (2s timeout, Fail-Open)"]
    F -->|"Verified Forensic Facts"| G["Gemini 2.5 Flash (@google/genai Structured JSON)"]
    RDAP -->|"Live Signals"| G
    G -->|"Tactics + Summary + Action Plans"| BLEND["Score Blender (Severity-3 Floor)"]
    F -->|"Fallback if AI Unavailable"| BLEND
    BLEND --> UI["Interactive UI (Verdict, Inline Highlighter, Triage Plan)"]
```

---

## Tech Stack

- **Framework:** Next.js 16 (App Router) + TypeScript
- **Styling & UI:** Tailwind CSS v4 + shadcn/ui (`@base-ui/react`) + `lucide-react`
- **AI Reasoning:** Google Gemini (`@google/genai`, model `gemini-3.5-flash-lite`) with JSON response schema
- **Validation:** Zod (`zod`)
- **Testing:** Vitest (`vitest`) + Playwright E2E (`@playwright/test`)
- **QR Scanning:** Client-side QR image decoding via `jsqr` (plus `upi://pay` QR forensics)
- **Deploy Target:** Vercel

---

## How Scoring Works

1. **Deterministic Forensics (`/lib/forensics.ts`)**
   - Extracts explicit URLs, IP-literal URLs, and bare domains (e.g., `paypa1-support.com/login`).
   - Flags IP-literal hosts, URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `is.gd`, `cutt.ly`), suspicious TLDs (`.xyz`, `.top`, `.tk`, `.ml`, `.gq`, `.click`, `.zip`, `.mov`), Punycode (`xn--`), digit substitution in known brand names (`paypal`, `amazon`, `sbi`, `hdfc`, `icici`, `paytm`, `phonepe`, `google`, `microsoft`, `netflix`), hyphenated brand-support patterns (`-support`, `-kyc`, `-verify`, `-secure`), and excessive subdomains.
   - Scores keyword triggers across **urgency**, **authority**, **credentials/payment**, and **greed**.
   - Includes a **protective-notice safeguard** so legitimate bank OTP alerts containing `"Do not share your OTP"` (without suspicious URLs or attack triggers) stay in the `Safe` range.
2. **Timeout-Safe Live Checks (`/lib/live-checks.ts`)**
   - Follows up to 3 `HEAD` redirects on shortened/suspicious URLs (`1.5s` timeout per hop, `2.5s` total live-check cap) with DNS-pinned SSRF protection blocking private, loopback, and link-local IP ranges before requesting.
   - Queries `https://rdap.org/domain/<domain>` with a `1.5s` timeout for domain age; returns `"unknown"` on error or timeout without penalizing the score.
3. **Hybrid Score Blending (`/app/api/analyze/route.ts`)**
   - Passes verified forensic findings and live-check facts to `gemini-3.5-flash-lite` to classify psychological manipulation tactics and generate plain-English explanations and action plans.
   - Blends `45%` deterministic heuristic score + `55%` Gemini risk score.
   - **Severity-3 Floor:** If any deterministic finding has severity `3`, the final score cannot drop below the heuristic floor—preventing the LLM from marking a high-severity phishing signal as `Safe`.
   - **Fail-Open Resilience:** If `GEMINI_API_KEY` is missing or the Gemini request fails, `/api/analyze` returns deterministic results with `ai_unavailable: true`.
   - **Risk Labels:** `0–29` = `Safe`, `30–69` = `Suspicious`, `70–100` = `High Risk`.

---

## Local Setup

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env.local` and set your Gemini API key:
   ```bash
   cp .env.example .env.local
   ```
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   ```
   *(The app still runs without `GEMINI_API_KEY` in deterministic heuristic-only mode with a clear notice.)*
3. **Run unit tests:**
   ```bash
   npm test
   ```
4. **Run production build & browser E2E tests:**
   ```bash
   npm run build
   npm run test:e2e
   ```
5. **Start the app locally:**
   ```bash
   npm run dev
   ```

---

## Known Limitations

- **English-first pattern rules:** Deterministic keyword rules primarily target English/Indian-banking scam phrasing; non-English regional scripts rely on Gemini's semantic layer when `GEMINI_API_KEY` is configured.
- **RDAP availability:** Some ccTLDs (including `.in` or `.tk`) do not expose creation dates through `rdap.org`, so domain age safely falls back to `"unknown"`.
- **Headless / JS redirects:** Live checks use `HEAD` requests (`1.5s` per-check timeout, `2.5s` total live-check cap) for speed and safety; client-side JavaScript or meta-refresh redirects are not executed.
- **No persistence or user accounts:** Analyses run statelessly per request; message content is never logged to the server console.
- **In-memory rate limiting:** Per-IP rate limiting (`60 req / 60s`) and burst protection are stored in-memory per serverless instance and reset on cold Vercel containers (no external Redis store).
- **CSP inline allowances:** The Content-Security-Policy allows `'unsafe-inline'` in `script-src` and `style-src` to support Next.js static hydration and Tailwind CSS styles.

---

## Assumptions

- **Target audience & emergency helpline:** Built with a primary focus on Indian digital scam patterns (UPI collect requests, KYC expiry, RBI/Cyber Cell threats) alongside global brand impersonation, displaying the Indian National Cybercrime Helpline (`1930`) and `https://cybercrime.gov.in` on high-risk or sensitive-exposure states.
- **Fail-open network policy:** Live redirect and RDAP lookups must never block or crash the verdict pipeline, so all external checks enforce a `2s` timeout and degrade gracefully.
- **Stateless privacy:** No database is required for the MVP; user-submitted messages and URLs are processed in memory and never logged.

---

## Cut for Time

- **Screenshot OCR / Image upload:** Excluded to prioritize rock-solid text/URL detection and fast Vercel deployment within the 8-hour deadline.
- **Raw `.eml` email header parsing (SPF/DKIM/DMARC):** Scoped out in favor of direct message + URL inspection.
- **Multilingual UI & voice summary toggle:** Deferred post-MVP so core explainability, tests, and deployment stability could be completed first.
