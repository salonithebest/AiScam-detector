import { describe, expect, it } from "vitest";
import { analyzeForensics, extractUrlsFromText } from "./forensics";

describe("forensics deterministic detection engine", () => {
  it("extracts protocol URLs, bare domains, and IP-literal URLs accurately", () => {
    const text =
      "Check paypa1-support.com/login or http://192.168.1.5/auth and bit.ly/test-link, Rs.500 credited.";
    const urls = extractUrlsFromText(text);

    expect(urls.map((u) => u.raw)).toEqual([
      "http://192.168.1.5/auth",
      "paypa1-support.com/login",
      "bit.ly/test-link",
    ]);
    expect(urls.some((u) => u.raw.includes("500"))).toBe(false);
  });

  it("Case 1: flags UPI KYC urgent phishing scam with shortener and credentials as High Risk", () => {
    const res = analyzeForensics({
      text: "URGENT: Your SBI Bank KYC expires within 24 hours! Verify your account immediately at bit.ly/sbi-kyc-update or your account will be blocked. Share OTP to complete.",
    });

    expect(res.heuristicScore).toBeGreaterThanOrEqual(70);
    expect(res.riskLabel).toBe("High Risk");
    expect(res.maxSeverity).toBe(3);
    expect(res.findings.some((f) => f.category === "url_shortener")).toBe(true);
    expect(res.findings.some((f) => f.category === "url_hyphenated_brand")).toBe(true);
    expect(res.findings.some((f) => f.category === "urgency")).toBe(true);
    expect(res.findings.some((f) => f.category === "credentials_payment")).toBe(true);
  });

  it("Case 2: detects digit substitution in brand names and hyphenated brand-support bare domain", () => {
    const res = analyzeForensics({
      text: "Security alert: please sign in at paypa1-support.com/login to confirm your password.",
    });

    expect(res.maxSeverity).toBe(3);
    expect(res.heuristicScore).toBeGreaterThanOrEqual(70);
    expect(res.findings.some((f) => f.category === "url_brand_lookalike")).toBe(true);
    expect(res.findings.some((f) => f.category === "url_hyphenated_brand")).toBe(true);
  });

  it("Case 3: detects punycode, suspicious TLD, IP host, and excessive subdomains", () => {
    const punyRes = analyzeForensics({
      url: "https://xn--pple-43d.xyz/verify",
    });
    expect(punyRes.findings.some((f) => f.category === "url_punycode")).toBe(true);
    expect(punyRes.findings.some((f) => f.category === "url_suspicious_tld")).toBe(true);
    expect(punyRes.maxSeverity).toBe(3);
    expect(punyRes.heuristicScore).toBeGreaterThanOrEqual(60);

    const subIpRes = analyzeForensics({
      text: "Login at http://hdfc.secure.login.account-verify.top/form or http://45.33.32.156/pay",
    });
    expect(subIpRes.findings.some((f) => f.category === "url_ip_host")).toBe(true);
    expect(subIpRes.findings.some((f) => f.category === "url_excessive_subdomains")).toBe(true);
    expect(subIpRes.heuristicScore).toBeGreaterThanOrEqual(70);
  });

  it("Case 4: flags fake work-from-home job offer & greed + processing fee scam in 80-90 range", () => {
    const res = analyzeForensics({
      text: "Congratulations! Part-time job offer: work from home and earn Rs. 5,000 per day! Pay a small registration fee via UPI collect request to start.",
    });

    expect(res.heuristicScore).toBeGreaterThanOrEqual(80);
    expect(res.heuristicScore).toBeLessThanOrEqual(90);
    expect(res.riskLabel).toBe("High Risk");
    expect(res.findings.some((f) => f.category === "greed")).toBe(true);
    expect(res.findings.some((f) => f.category === "credentials_payment")).toBe(true);
  });

  it("Case 5: flags lottery / customs authority scam with suspicious URL", () => {
    const res = analyzeForensics({
      text: "Last warning from Customs & RBI: Your lottery prize of Rs 25,00,000 is held. Pay processing fee immediately at tinyurl.com/claim-prize-99",
    });

    expect(res.heuristicScore).toBeGreaterThanOrEqual(70);
    expect(res.findings.some((f) => f.category === "authority")).toBe(true);
    expect(res.findings.some((f) => f.category === "greed")).toBe(true);
    expect(res.findings.some((f) => f.category === "urgency")).toBe(true);
    expect(res.findings.some((f) => f.category === "url_shortener")).toBe(true);
  });

  it("Case 6: scores a legitimate bank OTP SMS low (Safe)", () => {
    const res = analyzeForensics({
      text: "Dear Customer, 482910 is your OTP for HDFC Bank txn of INR 1,499.00 at Amazon on 06-12-2026. Do not share your OTP with anyone. - HDFC Bank",
    });

    expect(res.hasProtectiveWarning).toBe(true);
    expect(res.heuristicScore).toBeLessThan(30);
    expect(res.riskLabel).toBe("Safe");
  });

  it("Case 7: flags upi://pay QR link with prefilled amount and reward note", () => {
    const res = analyzeForensics({
      url: "upi://pay?pa=scammer@ybl&pn=Mega%20Cashback&am=2500&tn=Claim%20Reward",
    });

    expect(res.maxSeverity).toBe(3);
    expect(res.heuristicScore).toBeGreaterThanOrEqual(60);
    expect(res.findings.some((f) => f.category === "credentials_payment")).toBe(true);
    expect(res.findings.some((f) => f.category === "greed")).toBe(true);
  });

  it("ensures every text finding has valid non-negative bounds matching the span", () => {
    const text = "URGENT: Customs parcel held. Pay fee at bit.ly/pkg-fee immediately.";
    const res = analyzeForensics({ text });

    for (const f of res.findings) {
      if (f.source === "text") {
        expect(f.start).toBeGreaterThanOrEqual(0);
        expect(f.end).toBeGreaterThan(f.start);
        expect(text.slice(f.start, f.end)).toBe(f.span);
      }
    }
  });
});
