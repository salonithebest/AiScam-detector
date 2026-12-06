export interface DemoScenario {
  id: string;
  label: string;
  category: string;
  text: string;
  url: string;
}

export const DEMO_SCENARIOS: DemoScenario[] = [
  {
    id: "upi-kyc",
    label: "UPI / Bank KYC Scam",
    category: "High Risk",
    text: "URGENT: Your SBI Bank KYC expires within 24 hours! Verify your account immediately at bit.ly/sbi-kyc-update or your account will be blocked. Share OTP to complete.",
    url: "",
  },
  {
    id: "fake-job",
    label: "Fake Work-From-Home Job Offer",
    category: "High Risk",
    text: "Congratulations! Part-time job offer: work from home and earn Rs. 5,000 per day liking videos. Approve the small registration fee UPI collect request to activate your account.",
    url: "https://hr-rewards-onboarding.xyz/apply",
  },
  {
    id: "delivery-phish",
    label: "Delivery / Customs Phishing Link",
    category: "High Risk",
    text: "Courier Notice: Your FedEx parcel is held at Customs due to an unpaid processing fee. Pay immediately at paypa1-support.com/login to avoid return.",
    url: "",
  },
  {
    id: "lottery-prize",
    label: "Lottery Prize Scam",
    category: "High Risk",
    text: "LAST WARNING: You won a prize of Rs 25,00,000 in our Mega Lottery! Claim cashback & reward within 2 hours by paying the processing fee at tinyurl.com/claim-prize-99.",
    url: "",
  },
  {
    id: "legit-bank-otp",
    label: "Legitimate Bank OTP Alert",
    category: "Safe / Low Risk",
    text: "Dear Customer, 482910 is your OTP for HDFC Bank txn of INR 1,499.00 at Amazon on 06-12-2026. Do not share your OTP with anyone. - HDFC Bank",
    url: "",
  },
];
