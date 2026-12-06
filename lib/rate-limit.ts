interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const DEFAULT_WINDOW_MS = 60_000;
const DEFAULT_MAX_REQUESTS = 20;
const DEFAULT_GLOBAL_MAX_REQUESTS = 120;
const MAX_TRACKED_KEYS = 2000;

const buckets = new Map<string, RateLimitBucket>();

export function extractClientIp(req: Request): string {
  // Prefer platform-verified proxy headers that cannot be spoofed by clients on Vercel/Cloudflare
  const vercelIp = req.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
  if (vercelIp) return vercelIp.slice(0, 64);

  const cfIp = req.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp.slice(0, 64);

  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 64);

  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const firstHop = forwarded.split(",")[0]?.trim();
    if (firstHop) return firstHop.slice(0, 64);
  }
  return "anonymous";
}

export function checkRateLimit(
  key: string,
  options?: { windowMs?: number; maxRequests?: number; now?: number }
): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
  const windowMs = options?.windowMs ?? DEFAULT_WINDOW_MS;
  const maxRequests = options?.maxRequests ?? DEFAULT_MAX_REQUESTS;
  const now = options?.now ?? Date.now();

  // Prune expired buckets opportunistically to keep memory bounded
  if (buckets.size > MAX_TRACKED_KEYS) {
    for (const [k, b] of buckets.entries()) {
      if (b.resetAt <= now) {
        buckets.delete(k);
      }
    }
  }

  const existing = buckets.get(key);
  if (!existing || existing.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - 1),
      retryAfterSeconds: Math.ceil(windowMs / 1000),
    };
  }

  if (existing.count >= maxRequests) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
    };
  }

  existing.count += 1;
  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - existing.count),
    retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
  };
}

export function checkGlobalBurstLimit(
  now: number = Date.now(),
  maxRequests: number = DEFAULT_GLOBAL_MAX_REQUESTS
): { allowed: boolean; retryAfterSeconds: number } {
  const res = checkRateLimit("__global__", {
    windowMs: DEFAULT_WINDOW_MS,
    maxRequests,
    now,
  });
  return { allowed: res.allowed, retryAfterSeconds: res.retryAfterSeconds };
}

export function resetRateLimiterForTests(): void {
  buckets.clear();
}
