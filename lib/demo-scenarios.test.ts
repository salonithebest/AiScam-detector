import { describe, expect, it } from "vitest";
import { DEMO_SCENARIOS } from "./demo-scenarios";
import { analyzeForensics } from "./forensics";

describe("demo scenarios baseline expectations", () => {
  it("scores the 4 scam demo scenarios as High Risk and the legitimate bank OTP as Safe", () => {
    for (const scenario of DEMO_SCENARIOS) {
      const res = analyzeForensics({ text: scenario.text, url: scenario.url });
      if (scenario.id === "legit-bank-otp") {
        expect(res.riskLabel).toBe("Safe");
        expect(res.heuristicScore).toBeLessThan(30);
      } else if (scenario.id === "fake-job") {
        expect(res.heuristicScore).toBeGreaterThanOrEqual(80);
        expect(res.heuristicScore).toBeLessThanOrEqual(90);
        expect(res.riskLabel).toBe("High Risk");
      } else {
        expect(res.heuristicScore).toBeGreaterThanOrEqual(70);
        expect(res.riskLabel).toBe("High Risk");
      }
    }
  });
});
