export default function GuidePet({
  size = 22,
  live = false,
}: {
  size?: number;
  live?: boolean;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      className={live ? "pet-bob" : undefined}
      aria-hidden
    >
      <circle cx="16" cy="18" r="11" fill="#FFE8A3" />
      <circle cx="16" cy="18" r="11" fill="none" stroke="#E2C36A" />
      <path d="M8.5 10.5 12 14M23.5 10.5 20 14" stroke="#C9A227" strokeWidth="1.8" strokeLinecap="round" />
      <ellipse cx="11.6" cy="17" rx="5.2" ry="5.6" fill="#fff" />
      <ellipse cx="20.4" cy="17" rx="5.2" ry="5.6" fill="#fff" />
      <g className={live ? "pet-blink" : undefined}>
        <circle cx="12.2" cy="17.4" r="2.15" fill="#1a73e8" />
        <circle cx="20.8" cy="17.4" r="2.15" fill="#1a73e8" />
        <circle cx="12.8" cy="16.7" r="0.7" fill="#fff" />
        <circle cx="21.4" cy="16.7" r="0.7" fill="#fff" />
      </g>
      <path d="M16 19.2 19.2 22.4H12.8Z" fill="#F6A623" />
      <path d="M11 25.2c1.6 1.1 3.3 1.6 5 1.6s3.4-.5 5-1.6" fill="none" stroke="#E2C36A" strokeWidth="1.2" strokeLinecap="round" />
    </svg>
  );
}
