import { describe, expect, it, beforeEach } from "vitest";
import {
  checkGlobalBurstLimit,
  checkRateLimit,
  extractClientIp,
  resetRateLimiterForTests,
} from "./rate-limit";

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

    const afterWindow = checkRateLimit("1.2.3.4", {
      windowMs: 60_000,
      maxRequests: 3,
      now: t0 + 61_000,
    });
    expect(afterWindow.allowed).toBe(true);
  });

  it("prioritizes platform-verified proxy IP headers over spoofable x-forwarded-for", () => {
    const req = new Request("https://example.test/api/analyze", {
      headers: {
        "x-forwarded-for": "9.9.9.9",
        "x-vercel-forwarded-for": "203.0.113.77",
      },
    });
    expect(extractClientIp(req)).toBe("203.0.113.77");
  });

  it("enforces global burst limit", () => {
    const t0 = 2_000_000;
    expect(checkGlobalBurstLimit(t0, 2).allowed).toBe(true);
    expect(checkGlobalBurstLimit(t0, 2).allowed).toBe(true);
    expect(checkGlobalBurstLimit(t0, 2).allowed).toBe(false);
  });
});
