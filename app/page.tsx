import { ShieldCheck } from "lucide-react";

export default function Home() {
  return (
    <main className="min-h-screen flex flex-col items-center justify-center p-6 bg-background text-foreground">
      <div className="max-w-xl w-full text-center space-y-4">
        <div className="inline-flex items-center justify-center rounded-2xl bg-primary/10 p-3 text-primary">
          <ShieldCheck className="h-8 w-8" />
        </div>
        <h1 className="text-3xl font-bold tracking-tight">AI Scam Shield</h1>
        <p className="text-muted-foreground">
          Detect, explain, and prevent phishing messages, suspicious links, and social-engineering scams.
        </p>
      </div>
    </main>
  );
}
