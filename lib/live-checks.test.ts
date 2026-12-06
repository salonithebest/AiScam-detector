import dns from "node:dns/promises";
import { describe, expect, it, vi, afterEach } from "vitest";
import {
  followRedirectsSafely,
  isBlockedIpAddress,
  lookupDomainAgeRdap,
} from "./live-checks";

describe("live-checks SSRF and fail-open guarantees", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("blocks private, loopback, and link-local IPs", () => {
    expect(isBlockedIpAddress("127.0.0.1")).toBe(true);
    expect(isBlockedIpAddress("10.0.0.5")).toBe(true);
    expect(isBlockedIpAddress("172.16.5.10")).toBe(true);
    expect(isBlockedIpAddress("192.168.1.1")).toBe(true);
    expect(isBlockedIpAddress("169.254.169.254")).toBe(true);
    expect(isBlockedIpAddress("::1")).toBe(true);
    expect(isBlockedIpAddress("fe80::1")).toBe(true);
    expect(isBlockedIpAddress("8.8.8.8")).toBe(false);
    expect(isBlockedIpAddress("93.184.216.34")).toBe(false);
  });

  it("blocks redirect checks to localhost or private IP literals before fetching", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const res1 = await followRedirectsSafely("http://127.0.0.1:8080/admin");
    const res2 = await followRedirectsSafely("http://169.254.169.254/latest/meta-data");
    const res3 = await followRedirectsSafely("http://localhost:3000/test");

    expect(res1.status).toBe("blocked_private_ip");
    expect(res2.status).toBe("blocked_private_ip");
    expect(res3.status).toBe("blocked_private_ip");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("blocks URLs with embedded credentials or non-80/443 ports", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const credRes = await followRedirectsSafely("https://admin:secret@example.com/login");
    const portRes = await followRedirectsSafely("https://example.com:8443/internal");

    expect(credRes.status).toBe("blocked_private_ip");
    expect(portRes.status).toBe("blocked_private_ip");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("marks a public domain with DNS failure as unverified, not blocked_private_ip", async () => {
    vi.spyOn(dns, "lookup").mockRejectedValue(new Error("ENOTFOUND"));
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const res = await followRedirectsSafely("https://hr-rewards-onboarding.xyz/apply");

    expect(res.status).toBe("unverified");
    expect(res.status).not.toBe("blocked_private_ip");
    expect(res.reason).toBe("Could not verify redirects");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("blocks a domain only when DNS resolves to a private/loopback IP", async () => {
    vi.spyOn(dns, "lookup").mockResolvedValue([
      { address: "127.0.0.1", family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.lookup>>);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const res = await followRedirectsSafely("https://rebind-test.example/login");

    expect(res.status).toBe("blocked_private_ip");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("fails open and returns 'unknown' when RDAP errors or times out", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("TimeoutError"));
    const rdap = await lookupDomainAgeRdap("example.com");
    expect(rdap.domainAgeLabel).toBe("unknown");
    expect(rdap.domainAgeDays).toBeNull();
  });
});
