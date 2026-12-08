export function Logo({ size = 40 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden className="drop-shadow-[0_0_12px_rgba(34,211,238,0.6)]">
      <defs>
        <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#a78bfa" />
        </linearGradient>
      </defs>
      <path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="rgba(34,211,238,0.08)" stroke="url(#lg)" strokeWidth="3.5" />
      <path d="M32 14 17 20v10c0 9 6 16 15 19 9-3 15-10 15-19V20z" fill="none" stroke="url(#lg)" strokeWidth="1.5" opacity="0.6" />
      <path d="m22 32 7 7 14-15" fill="none" stroke="#22d3ee" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
