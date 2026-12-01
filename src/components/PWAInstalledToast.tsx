import { Check, X } from 'lucide-react';

interface PWAInstalledToastProps {
  visible: boolean;
  onDismiss: () => void;
}

/**
 * Premium temporary notification shown ONLY after genuine confirmed installation
 * (via browser appinstalled event or accepted native install prompt).
 */
export function PWAInstalledToast({ visible, onDismiss }: PWAInstalledToastProps) {
  if (!visible) return null;

  return (
    <div
      aria-live="polite"
      data-testid="pwa-installed-toast"
      className="pointer-events-none fixed bottom-5 right-5 z-50 flex max-w-sm px-4 sm:px-0"
    >
      <div
        role="status"
        className="ix-install-success-toast animate-fade-up pointer-events-auto flex items-start gap-3.5 rounded-2xl border border-[#00E5FF]/35 bg-[#050A18]/92 p-4 shadow-[0_20px_50px_-14px_rgba(0,0,0,0.9),0_0_28px_-6px_rgba(0,229,255,0.4)] backdrop-blur-2xl"
      >
        <span className="ix-checkmark-pop mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[#00E5FF]/25 via-[#0066FF]/20 to-[#783AFF]/25 text-[#00E5FF] ring-1 ring-[#00E5FF]/45 shadow-[0_0_16px_rgba(0,229,255,0.35)]">
          <Check className="h-5 w-5 stroke-[2.5]" aria-hidden="true" />
        </span>

        <div className="min-w-0 flex-1">
          <p className="font-display text-sm font-bold tracking-tight text-[#F5F7FF]">
            Investigation X Installed Successfully
          </p>
          <p className="mt-1 text-xs leading-relaxed text-[#B6C3DC]">
            Your digital investigation workspace is now available directly from your device.
          </p>
        </div>

        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss installation confirmation"
          className="rounded-lg p-1 text-[#9BA6BE] transition-colors hover:bg-white/[0.08] hover:text-white focus-visible:outline-2 focus-visible:outline-[#00E5FF] cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
