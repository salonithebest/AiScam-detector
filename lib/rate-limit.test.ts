import { describe, expect, it, beforeEach } from "vitest";
import { checkRateLimit, extractClientIp, resetRateLimiterForTests } from "./rate-limit";

describe("rate-limit", () => {
  beforeEach(() => {
    resetRateLimiterForTests();
  });

  it("allows up to maxRequests in window and blocks excess requests", () => {
    const t0 = 1_000_000;
    for (let i = 0; i < 3; i++) {
      const res = checkRateLimit("1.2.3.4", { windowMs: 60_000, maxRequests: 3, now: t0 });
      expect(res.allowed).toBe(true);
    }
    const blocked = checkRateLimit("1.2.3.4", { windowMs: 60_000, maxRequests: 3, now: t0 + 5000 });
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

    // Resets after window passes
    const afterWindow = checkRateLimit("1.2.3.4", {
      windowMs: 60_000,
      maxRequests: 3,
      now: t0 + 61_000,
    });
    expect(afterWindow.allowed).toBe(true);
  });

  it("extracts first x-forwarded-for hop safely", () => {
    const req = new Request("https://example.test/api/analyze", {
      headers: { "x-forwarded-for": "203.0.113.10, 10.0.0.1" },
    });
    expect(extractClientIp(req)).toBe("203.0.113.10");
  });
});
