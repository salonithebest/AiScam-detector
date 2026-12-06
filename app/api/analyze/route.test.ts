import { describe, expect, it, vi, afterEach } from "vitest";
import { POST } from "./route";

describe("POST /api/analyze", () => {
  const originalKey = process.env.GEMINI_API_KEY;

  afterEach(() => {
    process.env.GEMINI_API_KEY = originalKey;
    vi.restoreAllMocks();
  });

  it("returns 400 when both text and url are empty", async () => {
    const req = new Request("https://example.test/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "   ", url: "", status: "not_clicked" }),
    });

    const res = await POST(req);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toBeTruthy();
  });

  it("falls back cleanly with ai_unavailable: true when GEMINI_API_KEY is missing", async () => {
    delete process.env.GEMINI_API_KEY;

    const req = new Request("https://example.test/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "URGENT: Your SBI Bank KYC expires within 24 hours. Verify at bit.ly/sbi-kyc-update",
        status: "shared_sensitive",
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.ai_unavailable).toBe(true);
    expect(json.score).toBeGreaterThanOrEqual(70);
    expect(json.riskLabel).toBe("High Risk");
    expect(json.showHelpline).toBe(true);
    expect(json.actionPlan.some((step: string) => step.includes("1930"))).toBe(true);
  });
});
