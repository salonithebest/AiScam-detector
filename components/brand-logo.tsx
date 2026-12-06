import { useId } from "react";

export function BrandSymbol({
  className = "h-9 w-9",
}: {
  className?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const gradMain = `shield-grad-${uid}`;
  const gradAccent = `shield-accent-${uid}`;

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradMain} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FF6B2C" />
          <stop offset="50%" stopColor="#FB4E6C" />
          <stop offset="100%" stopColor="#7C3AED" />
        </linearGradient>
        <linearGradient id={gradAccent} x1="18" y1="18" x2="46" y2="46" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FF8A3D" />
          <stop offset="100%" stopColor="#A855F7" />
        </linearGradient>
      </defs>

      {/* Outer faceted geometric shield */}
      <path
        d="M32 4L54 12.5V29.5C54 43.2 44.6 54.6 32 59.5C19.4 54.6 10 43.2 10 29.5V12.5L32 4Z"
        fill={`url(#${gradMain})`}
        fillOpacity="0.14"
        stroke={`url(#${gradMain})`}
        strokeWidth="2.8"
        strokeLinejoin="round"
      />

      {/* Inner precision facet */}
      <path
        d="M32 10.5L47.5 16.5V29C47.5 39.4 40.8 48.2 32 52.3C23.2 48.2 16.5 39.4 16.5 29V16.5L32 10.5Z"
        stroke={`url(#${gradAccent})`}
        strokeOpacity="0.45"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />

      {/* AI circuit nodes & neural scan traces */}
      <path
        d="M21 22H26.5M43 22H37.5M20 31H23.5M44 31H40.5"
        stroke={`url(#${gradMain})`}
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <circle cx="20.5" cy="22" r="2" fill="#FF6B2C" />
      <circle cx="43.5" cy="22" r="2" fill="#8B5CF6" />
      <circle cx="19.5" cy="31" r="1.7" fill="#FB4E6C" />
      <circle cx="44.5" cy="31" r="1.7" fill="#A855F7" />

      {/* Central detection checkmark */}
      <path
        d="M24.5 32.2L29.8 37.5L40.2 25.8"
        stroke={`url(#${gradMain})`}
        strokeWidth="3.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function BrandLogo({
  showTagline = true,
  symbolClassName = "h-10 w-10",
}: {
  showTagline?: boolean;
  symbolClassName?: string;
}) {
  return (
    <div className="inline-flex items-center gap-3 select-none">
      <BrandSymbol className={symbolClassName} />
      <div className="flex flex-col">
        <span className="text-sm sm:text-base font-bold tracking-[0.08em] leading-none text-foreground">
          AI SCAM{" "}
          <span className="bg-gradient-to-r from-orange-400 via-rose-400 to-violet-400 bg-clip-text text-transparent">
            SHIELD
          </span>
        </span>
        {showTagline && (
          <span className="text-[11px] font-medium tracking-wide text-muted-foreground mt-1">
            Detect · Explain · Prevent
          </span>
        )}
      </div>
    </div>
  );
}
