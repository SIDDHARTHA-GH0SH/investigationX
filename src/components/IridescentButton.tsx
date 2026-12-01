import { useRef, useState, type ReactNode } from 'react';
import { clamp } from '../utils/particleFieldEngine';

interface IridescentButtonProps {
  children: ReactNode;
  onClick?: () => void;
  variant?: 'primary' | 'secondary' | 'subtle';
  size?: 'sm' | 'md' | 'lg' | 'hero';
  className?: string;
  ariaLabel?: string;
  ariaExpanded?: boolean;
  ariaHaspopup?: 'dialog' | 'menu' | 'listbox' | 'tree' | 'grid' | boolean;
  active?: boolean;
  type?: 'button' | 'submit' | 'reset';
}

export function IridescentButton({
  children,
  onClick,
  variant = 'primary',
  size = 'md',
  className = '',
  ariaLabel,
  ariaExpanded,
  ariaHaspopup,
  active = false,
  type = 'button',
}: IridescentButtonProps) {
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const [offset, setOffset] = useState({ x: 0, y: 0, gx: 50, gy: 50, hovering: false });

  const handlePointerMove = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.pointerType !== 'mouse' || window.innerWidth < 768) return;
    const rect = btnRef.current?.getBoundingClientRect();
    if (!rect || rect.width === 0 || rect.height === 0) return;

    const rx = (e.clientX - rect.left) / rect.width;
    const ry = (e.clientY - rect.top) / rect.height;

    // Clamped subtle magnetic pull (max ±4px) so clicking stays effortless
    const mx = clamp((rx - 0.5) * 8, -4, 4);
    const my = clamp((ry - 0.5) * 6, -3, 3);

    setOffset({
      x: mx,
      y: my,
      gx: rx * 100,
      gy: ry * 100,
      hovering: true,
    });
  };

  const handlePointerLeave = () => {
    setOffset({ x: 0, y: 0, gx: 50, gy: 50, hovering: false });
  };

  const sizeClass =
    size === 'sm'
      ? 'min-h-[38px] px-4 py-1.5 text-xs gap-2'
      : size === 'hero'
      ? 'h-[44px] px-3.5 min-[390px]:px-4 py-0 text-[13px] min-[390px]:text-[13.5px] sm:h-auto sm:min-h-[52px] sm:px-8 sm:py-3.5 sm:text-[15px]'
      : size === 'lg'
      ? 'min-h-[52px] px-8 py-3.5 text-sm sm:text-[15px] gap-2.5'
      : 'min-h-[46px] px-6 py-2.5 text-sm gap-2';

  const variantClass =
    variant === 'primary'
      ? 'ix-iridescent ix-iridescent-primary text-[#F5F7FF]'
      : variant === 'subtle'
      ? 'ix-iridescent text-[#E2E8F0] hover:text-white'
      : 'glass-panel glass-panel-hover text-[#D7E1F5] hover:text-white';

  return (
    <button
      ref={btnRef}
      type={type}
      onClick={onClick}
      aria-label={ariaLabel}
      aria-expanded={ariaExpanded}
      aria-haspopup={ariaHaspopup}
      data-active={active ? 'true' : undefined}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      style={{
        transform: offset.hovering
          ? `translate3d(${offset.x.toFixed(1)}px, ${offset.y.toFixed(1)}px, 0) scale(1.018)`
          : 'translate3d(0, 0, 0) scale(1)',
        willChange: 'transform',
      }}
      className={`group relative inline-flex items-center justify-center overflow-hidden rounded-full font-display font-semibold tracking-tight whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00DFFF] cursor-pointer ${sizeClass} ${variantClass} ${className}`}
    >
      {/* Subtle cursor-following rainbow highlight reflection */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 rounded-full opacity-0 transition-opacity duration-200 group-hover:opacity-100"
        style={{
          background: `radial-gradient(120px circle at ${offset.gx}% ${offset.gy}%, rgba(0, 223, 255, 0.22), rgba(104, 61, 255, 0.12) 48%, transparent 75%)`,
        }}
      />
      <span className="relative z-10 inline-flex items-center gap-1.5 sm:gap-2">{children}</span>
    </button>
  );
}
