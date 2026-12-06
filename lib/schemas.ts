import { z } from "zod";

export const UserStatusSchema = z.enum([
  "not_clicked",
  "clicked",
  "shared_sensitive",
]);
export type UserStatus = z.infer<typeof UserStatusSchema>;

export const AnalyzeRequestSchema = z
  .object({
    text: z.string().max(8000, "Message text is too long (max 8,000 characters).").optional(),
    url: z.string().max(2000, "URL is too long (max 2,000 characters).").optional(),
    status: UserStatusSchema.default("not_clicked"),
  })
  .refine(
    (data) => Boolean(data.text?.trim() || data.url?.trim()),
    "Please paste a suspicious message or enter a URL to analyze."
  );

export const ManipulationTacticSchema = z.enum([
  "urgency",
  "authority_impersonation",
  "fear",
  "greed",
  "credential_payment_trap",
]);
export type ManipulationTactic = z.infer<typeof ManipulationTacticSchema>;

export const GeminiAnalysisSchema = z.object({
  risk_score: z.number().min(0).max(100),
  summary: z.string().min(1),
  tactics: z.array(
    z.object({
      tactic: ManipulationTacticSchema,
      explanation: z.string().min(1),
    })
  ),
  explanation_points: z.array(z.string().min(1)),
  action_plans: z.object({
    not_clicked: z.array(z.string().min(1)).min(1),
    clicked: z.array(z.string().min(1)).min(1),
    shared_sensitive: z.array(z.string().min(1)).min(1),
  }),
});

export const ForensicFindingSchema = z.object({
  span: z.string(),
  start: z.number(),
  end: z.number(),
  category: z.enum([
    "url_ip_host",
    "url_shortener",
    "url_suspicious_tld",
    "url_punycode",
    "url_brand_lookalike",
    "url_hyphenated_brand",
    "url_excessive_subdomains",
    "urgency",
    "authority",
    "credentials_payment",
    "greed",
  ]),
  reason: z.string(),
  severity: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  source: z.enum(["text", "url_input"]),
});

export const LiveUrlCheckSchema = z.object({
  originalUrl: z.string(),
  normalizedUrl: z.string(),
  host: z.string(),
  registrableDomain: z.string(),
  redirectChain: z.array(z.string()),
  finalUrl: z.string(),
  redirectHops: z.number(),
  redirectStatus: z.enum([
    "checked",
    "blocked_private_ip",
    "unverified",
    "skipped",
    "failed",
  ]),
  redirectReason: z.string().optional(),
  domainAgeDays: z.number().nullable(),
  domainAgeLabel: z.string(),
  registeredAt: z.string().nullable(),
});

export const AiErrorTypeSchema = z.enum([
  "missing_key",
  "invalid_key",
  "rate_limited",
  "timeout",
  "model_error",
  "bad_response",
]);
export type AiErrorType = z.infer<typeof AiErrorTypeSchema>;

export const AnalyzeResponseSchema = z.object({
  score: z.number().min(0).max(100),
  heuristicScore: z.number().min(0).max(100),
  geminiScore: z.number().min(0).max(100).nullable(),
  riskLabel: z.enum(["Safe", "Suspicious", "High Risk"]),
  summary: z.string(),
  tactics: z.array(
    z.object({
      tactic: ManipulationTacticSchema,
      explanation: z.string(),
    })
  ),
  explanationPoints: z.array(z.string()),
  findings: z.array(ForensicFindingSchema),
  liveChecks: z.array(LiveUrlCheckSchema),
  actionPlan: z.array(z.string()),
  actionPlansByStatus: z.object({
    not_clicked: z.array(z.string()),
    clicked: z.array(z.string()),
    shared_sensitive: z.array(z.string()),
  }),
  status: UserStatusSchema,
  ai_unavailable: z.boolean(),
  ai_error_type: AiErrorTypeSchema.nullable().optional(),
  ai_notice: z.string().optional(),
  showHelpline: z.boolean(),
});

export type AnalyzeResponse = z.infer<typeof AnalyzeResponseSchema>;
