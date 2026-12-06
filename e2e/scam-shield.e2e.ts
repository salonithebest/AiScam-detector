import { expect, test } from "@playwright/test";
import QRCode from "qrcode";

test.describe("AI Scam Shield E2E", () => {
  test("analyzes legitimate bank OTP message as Safe without helpline", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.goto("/");
    await expect(
      page.getByRole("heading", { name: /Your Digital Safety Starts Here/i })
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "How AI Scam Shield Works" })
    ).toBeVisible();

    await page
      .getByLabel("Message content (SMS, WhatsApp, or email)")
      .fill(
        "Dear Customer, 482910 is your OTP for HDFC Bank txn of INR 1,499.00 at Amazon on 06-12-2026. Do not share your OTP with anyone. - HDFC Bank"
      );

    await page.getByRole("button", { name: "Analyze" }).click();

    await expect(page.getByText("Safe", { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Indian Cybercrime Emergency Support")).toHaveCount(0);
    expect(pageErrors).toEqual([]);
  });

  test("analyzes job scam with .xyz URL as High Risk, toggles action plan, and displays 1930 helpline", async ({
    page,
  }) => {
    await page.goto("/");

    await page.getByLabel("Load demo scenario").click();
    await page.getByRole("option", { name: /Fake Work-From-Home Job Offer/i }).click();

    await page.getByRole("button", { name: "Analyze" }).click();

    await expect(page.getByText("High Risk", { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Indian Cybercrime Emergency Support")).toBeVisible();
    await expect(page.getByRole("link", { name: /Call Helpline 1930/i })).toBeVisible();

    // Switch "What have you done so far?" inside What To Do Now card
    const actionSection = page.locator("div", { hasText: "What To Do Now" });
    await actionSection.getByRole("radio", { name: /Shared OTP \/ UPI PIN \/ paid/i }).click();
    await expect(page.locator("ol").getByText(/1930/)).toBeVisible();
  });

  test("decodes uploaded UPI scam QR PNG in-browser and flags High Risk", async ({ page }) => {
    const qrBuffer = await QRCode.toBuffer(
      "upi://pay?pa=reward-desk@ybl&pn=Cashback%20Claim&am=2500&tn=Claim%20Prize",
      { width: 320, margin: 4 }
    );

    await page.goto("/");

    await page.getByLabel("Upload QR code image").setInputFiles({
      name: "upi-scam-qr.png",
      mimeType: "image/png",
      buffer: qrBuffer,
    });

    await expect(page.getByText("High Risk", { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Indian Cybercrime Emergency Support")).toBeVisible();
  });
});
