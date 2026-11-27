export type BrandMarkVariant = 'glow' | 'flat' | 'monogram';

export interface InvestigationXMarkProps {
  className?: string;
  /** Retained as optional for API compatibility across components */
  variant?: BrandMarkVariant;
  /** Retained as optional for API compatibility across components */
  animated?: boolean;
}

const OFFICIAL_LOGO_SRC = '/investigation-x-logo.png?v=2';

/**
 * Official INVESTIGATION X Brand Mark.
 * Renders the exact unmodified official PNG asset at its native 1:1 square aspect ratio.
 */
export function InvestigationXMark({
  className = 'h-10 w-10',
}: InvestigationXMarkProps) {
  return (
    <img
      src={OFFICIAL_LOGO_SRC}
      alt="Investigation X Logo"
      draggable={false}
      decoding="async"
      data-testid="ix-brand-mark"
      className={`aspect-square object-contain select-none ${className}`}
    />
  );
}

export interface InvestigationXLogoProps {
  size?: 'sm' | 'md' | 'lg';
  variant?: BrandMarkVariant;
  animated?: boolean;
  /** Compact mode hides the wordmark on ultra-narrow containers if needed */
  iconOnly?: boolean;
  className?: string;
}

const SIZE_MAP = {
  sm: {
    mark: 'h-8 w-8',
    gap: 'gap-2.5',
    text: 'text-[13px] tracking-[0.13em]',
    xText: 'text-[14px]',
  },
  md: {
    mark: 'h-9 w-9 sm:h-10 sm:w-10 lg:h-11 lg:w-11',
    gap: 'gap-2.5 sm:gap-3',
    text: 'text-[13px] tracking-[0.12em] sm:text-[15px] sm:tracking-[0.16em]',
    xText: 'text-[14.5px] sm:text-[17px]',
  },
  lg: {
    mark: 'h-12 w-12',
    gap: 'gap-3',
    text: 'text-lg tracking-[0.18em]',
    xText: 'text-[21px]',
  },
} as const;

/**
 * Full INVESTIGATION X Brand Lockup (Official PNG Mark + Wordmark).
 */
export function InvestigationXLogo({
  size = 'md',
  iconOnly = false,
  className = '',
}: InvestigationXLogoProps) {
  const tokens = SIZE_MAP[size];

  return (
    <span className={`inline-flex items-center ${tokens.gap} ${className}`}>
      <InvestigationXMark
        className={`${tokens.mark} shrink-0 transition-transform duration-200 group-hover:scale-[1.03]`}
      />
      {!iconOnly && (
        <span
          className={`inline-flex items-baseline font-display font-extrabold text-[#F5F7FF] select-none ${tokens.text}`}
        >
          <span>INVESTIGATION</span>
          <span
            className={`ix-logo-x-gradient ml-[0.26em] font-black leading-none ${tokens.xText}`}
          >
            X
          </span>
        </span>
      )}
    </span>
  );
}
