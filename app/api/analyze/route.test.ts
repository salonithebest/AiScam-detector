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

  it("deduplicates reasons with phrase counts and scores legitimate bank OTP Safe", async () => {
    delete process.env.GEMINI_API_KEY;

    const jobReq = new Request("https://example.test/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Congratulations! Part-time job offer: work from home and earn Rs. 5,000 per day. Pay a small registration fee via UPI collect request.",
        status: "not_clicked",
      }),
    });
    const jobRes = await POST(jobReq);
    expect(jobRes.status).toBe(200);
    const jobJson = await jobRes.json();
    expect(jobJson.score).toBeGreaterThanOrEqual(80);
    expect(jobJson.score).toBeLessThanOrEqual(90);
    expect(
      jobJson.explanationPoints.some((p: string) => /\(\d+ phrases\)/.test(p))
    ).toBe(true);
    expect(new Set(jobJson.explanationPoints).size).toBe(
      jobJson.explanationPoints.length
    );

    const bankReq = new Request("https://example.test/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Dear Customer, 482910 is your OTP for HDFC Bank txn of INR 1,499.00 at Amazon on 06-12-2026. Do not share your OTP with anyone. - HDFC Bank",
        status: "not_clicked",
      }),
    });
    const bankRes = await POST(bankReq);
    expect(bankRes.status).toBe(200);
    const bankJson = await bankRes.json();
    expect(bankJson.riskLabel).toBe("Safe");
    expect(bankJson.score).toBeLessThan(30);
  });
});
