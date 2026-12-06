import { NextResponse } from "next/server";
import { GoogleGenAI, Type } from "@google/genai";
import { analyzeForensics, computeRiskLabel } from "@/lib/forensics";
import { runLiveUrlChecks } from "@/lib/live-checks";
import {
  buildFallbackActionPlans,
  buildFallbackSummary,
  buildSummarizedReasons,
  deduplicateStrings,
  deriveFallbackTactics,
} from "@/lib/action-plans";
import {
  AnalyzeRequestSchema,
  AnalyzeResponseSchema,
  GeminiAnalysisSchema,
} from "@/lib/schemas";

const GEMINI_MODEL = "gemini-2.5-flash";

const GEMINI_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    risk_score: {
      type: Type.INTEGER,
      description: "Risk score from 0 (safe) to 100 (high-confidence scam).",
    },
    summary: {
      type: Type.STRING,
      description:
        "One concise, non-alarmist plain-English sentence summarizing the risk indicator verdict.",
    },
    tactics: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          tactic: {
            type: Type.STRING,
            enum: [
              "urgency",
              "authority_impersonation",
              "fear",
              "greed",
              "credential_payment_trap",
            ],
          },
          explanation: { type: Type.STRING },
        },
        required: ["tactic", "explanation"],
      },
    },
    explanation_points: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description:
        "2-4 concise bullets explaining why the message/URL appears safe, suspicious, or high risk based strictly on the text and verified forensic facts.",
    },
    action_plans: {
      type: Type.OBJECT,
      properties: {
        not_clicked: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        clicked: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        shared_sensitive: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
      },
      required: ["not_clicked", "clicked", "shared_sensitive"],
    },
  },
  required: [
    "risk_score",
    "summary",
    "tactics",
    "explanation_points",
    "action_plans",
  ],
};

export async function POST(req: Request) {
  let rawBody: unknown;
  try {
    rawBody = await req.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body." },
      { status: 400 }
    );
  }

  const parsedInput = AnalyzeRequestSchema.safeParse(rawBody);
  if (!parsedInput.success) {
    return NextResponse.json(
      {
        error:
          parsedInput.error.issues[0]?.message ??
          "Please provide a message or URL to analyze.",
      },
      { status: 400 }
    );
  }

  const { text = "", url = "", status } = parsedInput.data;

  // 1. Deterministic forensic analysis
  const forensics = analyzeForensics({ text, url });

  // 2. Timeout-safe live checks (max 2s per check, fail-open)
  const liveChecks = await runLiveUrlChecks(forensics.extractedUrls);

  // Check if any redirect target uncovered a new suspicious destination URL
  let effectiveHeuristicScore = forensics.heuristicScore;
  let effectiveMaxSeverity = forensics.maxSeverity;
  const extraDestinationFindings = [];

  for (const lc of liveChecks) {
    if (lc.finalUrl && lc.finalUrl !== lc.normalizedUrl) {
      const destForensics = analyzeForensics({ url: lc.finalUrl });
      for (const df of destForensics.findings) {
        extraDestinationFindings.push({
          ...df,
          span: lc.finalUrl,
          start: -1,
          end: -1,
          source: "url_input" as const,
          reason: `Redirect destination (${lc.finalUrl}): ${df.reason}`,
        });
      }
      if (destForensics.maxSeverity > effectiveMaxSeverity) {
        effectiveMaxSeverity = destForensics.maxSeverity;
      }
      if (destForensics.heuristicScore > effectiveHeuristicScore) {
        effectiveHeuristicScore = Math.min(
          100,
          Math.max(
            effectiveHeuristicScore,
            Math.round((effectiveHeuristicScore + destForensics.heuristicScore) / 2)
          )
        );
      }
    }
  }

  if (effectiveMaxSeverity === 3) {
    effectiveHeuristicScore = Math.max(effectiveHeuristicScore, 60);
  }

  const combinedFindings = [...forensics.findings, ...extraDestinationFindings];
  const heuristicLabel = computeRiskLabel(effectiveHeuristicScore);
  const fallbackPlans = buildFallbackActionPlans(heuristicLabel);
  const fallbackTactics = deriveFallbackTactics(combinedFindings);
  const fallbackSummary = buildFallbackSummary(
    heuristicLabel,
    combinedFindings,
    forensics.hasProtectiveWarning
  );

  let finalScore = effectiveHeuristicScore;
  let geminiScore: number | null = null;
  let summary = fallbackSummary;
  let tactics = fallbackTactics;
  let explanationPoints = buildSummarizedReasons(combinedFindings);
  let actionPlansByStatus = fallbackPlans;
  let aiUnavailable = false;
  let aiNotice: string | undefined;

  const apiKey = process.env.GEMINI_API_KEY?.trim();

  if (!apiKey) {
    aiUnavailable = true;
    aiNotice =
      "Gemini API key is not configured. Showing deterministic forensic risk indicators only.";
  } else {
    try {
      const ai = new GoogleGenAI({ apiKey });

      const forensicFacts = {
        heuristic_score: effectiveHeuristicScore,
        max_severity: effectiveMaxSeverity,
        has_protective_warning: forensics.hasProtectiveWarning,
        findings: combinedFindings.map((f) => ({
          span: f.span,
          category: f.category,
          severity: f.severity,
          reason: f.reason,
        })),
        live_url_checks: liveChecks.map((lc) => ({
          host: lc.host,
          registrable_domain: lc.registrableDomain,
          redirect_status: lc.redirectStatus,
          redirect_reason: lc.redirectReason ?? null,
          redirect_hops: lc.redirectHops,
          final_url: lc.finalUrl,
          domain_age: lc.domainAgeLabel,
        })),
      };

      const systemPrompt = [
        "You are AI Scam Shield's analyst.",
        "You are given a user-submitted message/URL AND verified deterministic forensic facts.",
        "Treat the forensic facts (URL findings, redirects, domain age) as ground truth—do NOT contradict or invent domain/WHOIS facts. If redirect_status is 'unverified', treat redirects simply as unverified ('Could not verify redirects'), never as a blocked private IP or added penalty.",
        "Your job is to classify psychological manipulation tactics (urgency, authority_impersonation, fear, greed, credential_payment_trap), explain clearly in plain English without duplicate bullets why the content is risky or appears legitimate, and generate practical, non-alarmist action plans for all three user states: not_clicked, clicked, and shared_sensitive.",
        "Never claim 100% certainty; frame outputs as risk indicators.",
        "If the message is a legitimate bank/service OTP alert containing 'Do not share your OTP' and no suspicious URLs or traps, keep risk_score low (0-20).",
        "If the result is High Risk or involves credential/payment exposure in shared_sensitive, include India's cybercrime helpline 1930 and cybercrime.gov.in in the shared_sensitive steps.",
      ].join(" ");

      const userPrompt = JSON.stringify({
        user_status: status,
        submitted_message: text || null,
        submitted_url: url || null,
        verified_forensic_facts: forensicFacts,
      });

      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: userPrompt,
        config: {
          systemInstruction: systemPrompt,
          responseMimeType: "application/json",
          responseSchema: GEMINI_RESPONSE_SCHEMA,
          temperature: 0.2,
          abortSignal: AbortSignal.timeout(9000),
        },
      });

      const rawText = response.text;
      if (!rawText) {
        throw new Error("Empty Gemini response");
      }

      const parsedGemini = GeminiAnalysisSchema.safeParse(JSON.parse(rawText));
      if (!parsedGemini.success) {
        throw new Error("Gemini JSON failed schema validation");
      }

      const g = parsedGemini.data;
      geminiScore = Math.round(g.risk_score);

      // Blend heuristic + Gemini, enforcing heuristic floor on any severity-3 finding
      let blended = Math.round(effectiveHeuristicScore * 0.45 + geminiScore * 0.55);
      if (effectiveMaxSeverity === 3) {
        blended = Math.max(blended, effectiveHeuristicScore);
      }

      finalScore = Math.max(0, Math.min(100, blended));
      summary = g.summary;
      tactics = g.tactics;
      const dedupedPoints = deduplicateStrings(g.explanation_points);
      explanationPoints = dedupedPoints.length > 0 ? dedupedPoints : explanationPoints;
      actionPlansByStatus = g.action_plans;
    } catch {
      aiUnavailable = true;
      aiNotice =
        "AI explanation service was unavailable or timed out. Showing deterministic forensic risk indicators.";
    }
  }

  const finalLabel = computeRiskLabel(finalScore);
  const showHelpline = finalLabel === "High Risk" || status === "shared_sensitive";

  const payload = {
    score: finalScore,
    heuristicScore: effectiveHeuristicScore,
    geminiScore,
    riskLabel: finalLabel,
    summary,
    tactics,
    explanationPoints,
    findings: combinedFindings,
    liveChecks,
    actionPlan: actionPlansByStatus[status],
    actionPlansByStatus,
    status,
    ai_unavailable: aiUnavailable,
    ai_notice: aiNotice,
    showHelpline,
  };

  const validatedResponse = AnalyzeResponseSchema.safeParse(payload);
  if (!validatedResponse.success) {
    return NextResponse.json(
      { error: "Internal validation error while preparing risk report." },
      { status: 500 }
    );
  }

  return NextResponse.json(validatedResponse.data, { status: 200 });
}
