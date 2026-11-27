import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';

export interface CinematicRevealProps {
  children: ReactNode;
  className?: string;
  innerClassName?: string;
  /** Vertical start offset below resting position in px (default 124px; gently scaled on mobile) */
  distancePx?: number;
  /** Initial scale before emerging (default 0.91) */
  initialScale?: number;
  /** Initial blur in px during emergence (default 10px; stripped cleanly once settled) */
  initialBlurPx?: number;
  /** Initial backward 3D rotateX in deg (default 10deg) */
  initialRotateX?: number;
  /** Animation duration in ms (default 820ms) */
  durationMs?: number;
  /** Stagger delay in ms (default 0ms) */
  delayMs?: number;
  /** Whether to rise through an invisible clipped floor (released cleanly once settled) */
  masked?: boolean;
  /** Triggers a one-shot rainbow neon border pulse on child .ix-iridescent elements during entrance */
  neonEdgePulse?: boolean;
  /** Optional external trigger (e.g. synchronized with pinned hero timeline) */
  forceVisible?: boolean;
  /** IntersectionObserver rootMargin */
  rootMargin?: string;
  /** Semantic wrapper tag */
  as?: 'div' | 'article' | 'header';
  /** Optional test id */
  testId?: string;
}

/**
 * Reusable Disappear-to-Appear Masked Bottom-to-Top Reveal Component.
 *
 * Elements begin completely invisible (`opacity: 0`), positioned 100–180px below
 * their resting point, scaled down (`0.85–0.94`), angled slightly backward in 3D,
 * softly blurred, and masked beneath an invisible rising floor.
 *
 * Upon entering the viewport (or receiving `forceVisible`), they emerge smoothly
 * with `expo.out` (`cubic-bezier(0.16, 1, 0.3, 1)`), and release clip-path / blur
 * cleanly once settled so outer neon shadows, hover tilts, and focus outlines
 * are never clipped and zero permanent blur remains.
 */
export function CinematicReveal({
  children,
  className = '',
  innerClassName = '',
  distancePx = 124,
  initialScale = 0.91,
  initialBlurPx = 10,
  initialRotateX = 10,
  durationMs = 820,
  delayMs = 0,
  masked = true,
  neonEdgePulse = false,
  forceVisible = false,
  rootMargin = '0px 0px -36px 0px',
  as = 'div',
  testId,
}: CinematicRevealProps) {
  const outerRef = useRef<HTMLDivElement | null>(null);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
  });
  const [visible, setVisible] = useState<boolean>(() => reducedMotion || forceVisible);
  const [settled, setSettled] = useState<boolean>(() => reducedMotion);
  const [pulseActive, setPulseActive] = useState<boolean>(false);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    if (!mq) return;
    if (mq.matches) {
      setReducedMotion(true);
      setVisible(true);
      setSettled(true);
    }
  }, []);

  useEffect(() => {
    if (forceVisible && !visible) {
      setVisible(true);
    }
  }, [forceVisible, visible]);

  useEffect(() => {
    if (visible || reducedMotion) return;
    const node = outerRef.current;
    if (!node) return;

    const revealIfInView = () => {
      const rect = node.getBoundingClientRect();
      // Rapid-scroll fail-safe: if element is inside or already scrolled past top of viewport, reveal immediately
      if (rect.top <= window.innerHeight * 0.96 && rect.bottom >= -180) {
        setVisible(true);
        return true;
      }
      if (rect.bottom < 0) {
        setVisible(true);
        return true;
      }
      return false;
    };

    if (revealIfInView()) return;

    let observer: IntersectionObserver | null = null;
    if (typeof IntersectionObserver !== 'undefined') {
      observer = new IntersectionObserver(
        (entries) => {
          if (entries[0]?.isIntersecting) {
            setVisible(true);
            observer?.disconnect();
          }
        },
        { threshold: 0.03, rootMargin }
      );
      observer.observe(node);
    }

    let rafId = 0;
    const onScrollCheck = () => {
      if (rafId) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = 0;
        if (revealIfInView()) {
          observer?.disconnect();
          window.removeEventListener('scroll', onScrollCheck);
        }
      });
    };

    window.addEventListener('scroll', onScrollCheck, { passive: true });
    return () => {
      observer?.disconnect();
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('scroll', onScrollCheck);
    };
  }, [visible, reducedMotion, rootMargin]);

  // Release clip-path, filter, and willChange cleanly once transition completes
  useEffect(() => {
    if (!visible || reducedMotion) return;

    let pulseStartTimer: number | undefined;
    let pulseEndTimer: number | undefined;

    if (neonEdgePulse) {
      pulseStartTimer = window.setTimeout(() => {
        setPulseActive(true);
      }, Math.max(0, delayMs + 90));
      pulseEndTimer = window.setTimeout(() => {
        setPulseActive(false);
      }, delayMs + 1320);
    }

    const settleTimer = window.setTimeout(() => {
      setSettled(true);
    }, durationMs + delayMs + 95);

    return () => {
      window.clearTimeout(settleTimer);
      if (pulseStartTimer !== undefined) window.clearTimeout(pulseStartTimer);
      if (pulseEndTimer !== undefined) window.clearTimeout(pulseEndTimer);
    };
  }, [visible, reducedMotion, durationMs, delayMs, neonEdgePulse]);

  const effectiveDistance =
    typeof window !== 'undefined' && window.innerWidth < 640
      ? Math.round(distancePx * 0.65)
      : distancePx;

  const ease = 'cubic-bezier(0.16, 1, 0.3, 1)';

  const outerStyle: CSSProperties = reducedMotion
    ? {}
    : {
        perspective: settled ? undefined : '1150px',
        clipPath:
          masked && !settled
            ? visible
              ? 'inset(-12% -12% 0% -12%)'
              : 'inset(0% -12% 100% -12%)'
            : undefined,
        transition:
          masked && !settled
            ? `clip-path ${durationMs}ms ${ease} ${delayMs}ms`
            : undefined,
      };

  const innerStyle: CSSProperties = reducedMotion
    ? {}
    : settled
    ? {
        opacity: 1,
        transform: 'none',
        filter: 'none',
      }
    : {
        opacity: visible ? 1 : 0,
        transform: visible
          ? 'translate3d(0, 0, 0) scale(1) rotateX(0deg)'
          : `translate3d(0, ${effectiveDistance}px, -44px) scale(${initialScale}) rotateX(${initialRotateX}deg)`,
        filter:
          initialBlurPx > 0
            ? visible
              ? 'blur(0px)'
              : `blur(${initialBlurPx}px)`
            : undefined,
        transformOrigin: '50% 85%',
        willChange: 'transform, opacity, filter',
        transition: [
          `opacity ${Math.round(durationMs * 0.88)}ms ${ease} ${delayMs}ms`,
          `transform ${durationMs}ms ${ease} ${delayMs}ms`,
          initialBlurPx > 0
            ? `filter ${Math.round(durationMs * 0.92)}ms ${ease} ${delayMs}ms`
            : '',
        ]
          .filter(Boolean)
          .join(', '),
      };

  const Tag = as;

  return (
    <Tag
      ref={outerRef}
      data-testid={testId}
      data-revealed={visible ? 'true' : 'false'}
      data-reveal-settled={settled ? 'true' : 'false'}
      data-reveal-pulse={pulseActive ? 'true' : undefined}
      style={outerStyle}
      className={className}
    >
      <div style={innerStyle} className={innerClassName}>
        {children}
      </div>
    </Tag>
  );
}
