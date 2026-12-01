import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  Share,
  Sparkles,
  X,
} from 'lucide-react';
import type { PWAInstallController } from '../hooks/usePWAInstall';
import {
  getMinimalFallbackHint,
  isPlatformCompatibleWithDevice,
  PLATFORM_DISPLAY_NAMES,
  PWA_PLATFORM_OPTIONS,
  type SelectablePwaPlatform,
} from '../utils/pwaHelpers';
import { InvestigationXMark } from './BrandLogo';

interface PWAInstallModalProps {
  pwaInstall: PWAInstallController;
}

function PlatformIcon({
  platform,
  className = 'h-6 w-6',
}: {
  platform: SelectablePwaPlatform;
  className?: string;
}) {
  switch (platform) {
    case 'windows':
      return (
        <svg
          viewBox="0 0 24 24"
          fill="currentColor"
          className={className}
          aria-hidden="true"
        >
          <path d="M3 5.55 10.94 4.5v7.08H3V5.55Zm0 12.9 7.94 1.05v-7.03H3v5.98Zm8.88 1.18L21 21v-8.53h-9.12v7.16Zm0-15.26v7.21H21V3l-9.12 1.37Z" />
        </svg>
      );
    case 'macos':
      return (
        <svg
          viewBox="0 0 24 24"
          fill="currentColor"
          className={className}
          aria-hidden="true"
        >
          <path d="M16.36 12.64c-.02-2.1 1.72-3.11 1.8-3.16-.98-1.44-2.51-1.63-3.05-1.66-1.29-.13-2.53.77-3.19.77-.66 0-1.67-.75-2.75-.73-1.41.02-2.72.83-3.44 2.1-1.47 2.55-.38 6.32 1.05 8.39.7 1.01 1.53 2.14 2.63 2.1 1.05-.04 1.45-.68 2.72-.68 1.27 0 1.63.68 2.74.66 1.14-.02 1.85-1.02 2.54-2.04.81-1.18 1.14-2.32 1.16-2.38-.03-.01-2.19-.84-2.21-3.37Zm-2.1-6.18c.58-.71.97-1.68.86-2.66-.84.04-1.86.56-2.45 1.26-.53.61-1 1.6-.88 2.56.94.07 1.89-.47 2.47-1.16Z" />
        </svg>
      );
    case 'linux':
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={className}
          aria-hidden="true"
        >
          <rect x="3" y="4" width="18" height="16" rx="3" />
          <path d="m7.5 9.5 3 2.5-3 2.5" />
          <path d="M12.5 14.5h4" />
        </svg>
      );
    case 'android':
      return (
        <svg
          viewBox="0 0 24 24"
          fill="currentColor"
          className={className}
          aria-hidden="true"
        >
          <path d="M16.53 8.18 18 5.64a.55.55 0 0 0-.2-.75.55.55 0 0 0-.75.2l-1.5 2.6a9.06 9.06 0 0 0-7.1 0l-1.5-2.6a.55.55 0 0 0-.75-.2.55.55 0 0 0-.2.75l1.47 2.54A8.17 8.17 0 0 0 3.5 15h17a8.17 8.17 0 0 0-3.97-6.82ZM8.75 12.6a.95.95 0 1 1 0-1.9.95.95 0 0 1 0 1.9Zm6.5 0a.95.95 0 1 1 0-1.9.95.95 0 0 1 0 1.9ZM4.5 16.5h15a1 1 0 0 1 1 1v1.25a1.25 1.25 0 0 1-1.25 1.25h-14.5A1.25 1.25 0 0 1 3.5 18.75V17.5a1 1 0 0 1 1-1Z" />
        </svg>
      );
    case 'ios':
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={className}
          aria-hidden="true"
        >
          <rect x="6.5" y="2.5" width="11" height="19" rx="2.75" />
          <path d="M10.5 5.5h3" />
          <path d="M10 18.5h4" />
        </svg>
      );
  }
}

export function PWAInstallModal({ pwaInstall }: PWAInstallModalProps) {
  const {
    dialogOpen,
    environment,
    installState,
    canPromptNatively,
    isOpeningPrompt,
    publishedUrl,
    closeDialog,
    installNow,
  } = pwaInstall;

  const defaultSelection: SelectablePwaPlatform = environment.recommendedPlatform ?? 'windows';
  const [selectedPlatform, setSelectedPlatform] =
    useState<SelectablePwaPlatform>(defaultSelection);
  const [showMinimalFallback, setShowMinimalFallback] = useState(false);

  useEffect(() => {
    if (dialogOpen) {
      setSelectedPlatform(environment.recommendedPlatform ?? 'windows');
      setShowMinimalFallback(false);
    }
  }, [dialogOpen, environment.recommendedPlatform]);

  useEffect(() => {
    if (!dialogOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeDialog();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [dialogOpen, closeDialog]);

  if (!dialogOpen) return null;

  const isSelectedCompatible = isPlatformCompatibleWithDevice(
    selectedPlatform,
    environment.platform
  );
  const isIosSelected = selectedPlatform === 'ios';
  const currentDeviceName = environment.recommendedPlatform
    ? PLATFORM_DISPLAY_NAMES[environment.recommendedPlatform]
    : 'your device';

  const handleInstallNowClick = () => {
    if (!isSelectedCompatible) return;

    // Trigger genuine browser install dialog synchronously from click handler
    const result = installNow();
    if (result === 'unavailable') {
      setShowMinimalFallback(true);
    }
  };

  const fallbackHint = getMinimalFallbackHint(environment);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="pwa-install-modal-title"
      aria-describedby="pwa-install-modal-subtitle"
      data-testid="pwa-install-modal"
      data-install-state={installState}
      onClick={(e) => {
        if (e.target === e.currentTarget) closeDialog();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-[#020309]/82 p-4 backdrop-blur-md"
    >
      <div className="ix-install-modal-shell glass-panel-dense relative w-full max-w-[540px] overflow-hidden rounded-2xl">
        {/* Compact Header */}
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.09] px-5 py-4 sm:px-6 sm:py-5">
          <div className="flex items-center gap-3.5 min-w-0">
            <InvestigationXMark className="h-10 w-10 shrink-0" />
            <div className="min-w-0">
              <h2
                id="pwa-install-modal-title"
                className="font-display text-base font-bold tracking-tight text-[#F5F7FF] sm:text-lg"
              >
                Install Investigation X
              </h2>
              <p
                id="pwa-install-modal-subtitle"
                className="mt-0.5 text-xs leading-snug text-[#9BA6BE]"
              >
                Choose your platform to install Investigation X on your device.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={closeDialog}
            aria-label="Close installation dialog"
            className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/[0.1] bg-white/[0.04] text-[#CBD5E1] transition-colors hover:bg-white/[0.1] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Platform Selection Grid (5 Platforms) */}
        <div className="px-5 py-4 sm:px-6 sm:py-5">
          <div
            role="radiogroup"
            aria-label="Select your device platform"
            className="grid grid-cols-2 gap-2.5 sm:grid-cols-6 sm:gap-3"
          >
            {PWA_PLATFORM_OPTIONS.map((option) => {
              const isRecommended = environment.recommendedPlatform === option.id;
              const isCompatible = isPlatformCompatibleWithDevice(
                option.id,
                environment.platform
              );
              const isSelected = selectedPlatform === option.id;
              const gridSpanClass =
                option.category === 'desktop'
                  ? 'col-span-1 sm:col-span-2'
                  : option.id === 'ios'
                    ? 'col-span-2 sm:col-span-3'
                    : 'col-span-1 sm:col-span-3';

              return (
                <button
                  key={option.id}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  disabled={!isCompatible}
                  data-testid={`pwa-platform-${option.id}`}
                  data-recommended={isRecommended ? 'true' : undefined}
                  data-compatible={isCompatible ? 'true' : 'false'}
                  title={
                    isCompatible
                      ? `Install Investigation X for ${option.label}`
                      : `Open Investigation X on a ${option.label} device to install`
                  }
                  onClick={() => {
                    if (!isCompatible) return;
                    setSelectedPlatform(option.id);
                    setShowMinimalFallback(false);
                  }}
                  className={`${gridSpanClass} group relative flex flex-col items-start rounded-xl px-3.5 py-3 text-left transition-all focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
                    isSelected
                      ? 'ix-platform-card-selected text-[#F5F7FF] cursor-pointer'
                      : isCompatible
                        ? 'border border-white/[0.12] bg-[#060A18]/85 text-[#CBD5E1] hover:border-[#00E5FF]/40 hover:bg-[#081024]/90 hover:text-[#F5F7FF] cursor-pointer'
                        : 'border border-white/[0.09] bg-[#060A17]/70 text-[#94A3B8] opacity-75 cursor-not-allowed'
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span
                      className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 transition-colors ${
                        isSelected
                          ? 'bg-gradient-to-br from-[#00E5FF]/22 via-[#0066FF]/22 to-[#783AFF]/26 text-[#00E5FF] ring-[#00E5FF]/45 shadow-[0_0_16px_-4px_rgba(0,229,255,0.45)]'
                          : isCompatible
                            ? 'bg-white/[0.05] text-[#CBD5E1] ring-white/[0.12] group-hover:text-[#00E5FF]'
                            : 'bg-white/[0.04] text-[#8A97B2] ring-white/[0.09]'
                      }`}
                    >
                      <PlatformIcon platform={option.id} className="h-4.5 w-4.5" />
                    </span>

                    {isSelected && (
                      <CheckCircle2
                        className="h-4 w-4 shrink-0 text-[#00E5FF]"
                        aria-hidden="true"
                      />
                    )}
                  </div>

                  <span className="mt-2.5 font-display text-sm font-semibold leading-tight text-current">
                    {option.label}
                  </span>

                  {isRecommended ? (
                    <span
                      data-testid="pwa-recommended-badge"
                      className="mt-1.5 inline-flex items-center gap-1 text-[10px] font-semibold leading-tight text-[#00E5FF]"
                    >
                      <Sparkles className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                      <span>Recommended for your device</span>
                    </span>
                  ) : !isCompatible ? (
                    <span className="mt-1 text-[11px] leading-tight text-[#8492AD]">
                      Requires {option.label}
                    </span>
                  ) : (
                    <span className="mt-1 text-[11px] leading-tight text-[#9BA6BE]">
                      {option.tagline}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {/* Subtle device compatibility note */}
          {environment.recommendedPlatform && (
            <p className="mt-3 text-[11px] text-[#8A97B2]">
              Detected <span className="font-medium text-[#CBD5E1]">{environment.detectedLabel}</span>.
              Other operating systems must be installed directly from their respective devices.
            </p>
          )}

          {/* Contextual State Feedback (only rendered for cancelled, embedded preview, iOS, or genuinely unavailable fallback) */}
          {installState === 'cancelled' && (
            <div
              data-testid="pwa-cancelled-status"
              className="mt-3.5 flex items-center gap-2.5 rounded-xl border border-amber-400/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-100"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <span>Installation cancelled. You can install Investigation X anytime.</span>
            </div>
          )}

          {!canPromptNatively && environment.isEmbeddedPreview && (
            <div
              data-testid="pwa-embedded-preview-banner"
              className="mt-3.5 flex items-start gap-2.5 rounded-xl border border-[#00E5FF]/30 bg-[#0066FF]/12 px-3.5 py-2.5 text-xs leading-relaxed text-[#DCEBFF]"
            >
              <ExternalLink
                className="mt-0.5 h-4 w-4 shrink-0 text-[#00E5FF]"
                aria-hidden="true"
              />
              <span>
                Browser installation prompts are restricted inside preview frames. Open the
                published website in a regular browser tab to install directly on {currentDeviceName}.
              </span>
            </div>
          )}

          {!canPromptNatively && !environment.isEmbeddedPreview && isIosSelected && (
            <div
              data-testid="pwa-ios-guidance"
              className="mt-3.5 flex items-center gap-2.5 rounded-xl border border-[#00E5FF]/25 bg-[#060C1D]/90 px-3.5 py-2.5 text-xs text-[#DCEBFF]"
            >
              <Share className="h-4 w-4 shrink-0 text-[#00E5FF]" aria-hidden="true" />
              <span>
                On iPhone &amp; iPad, tap <strong className="text-white">Share</strong> in Safari,
                then select <strong className="text-white">Add to Home Screen</strong>.
              </span>
            </div>
          )}

          {!canPromptNatively &&
            !environment.isEmbeddedPreview &&
            !isIosSelected &&
            showMinimalFallback && (
              <div
                data-testid="pwa-minimal-fallback"
                className="mt-3.5 flex items-start gap-2.5 rounded-xl border border-white/[0.12] bg-[#060C1D]/90 px-3.5 py-2.5 text-xs leading-relaxed text-[#CBD5E1]"
              >
                <AlertCircle
                  className="mt-0.5 h-4 w-4 shrink-0 text-[#00E5FF]"
                  aria-hidden="true"
                />
                <span>
                  Native browser prompt is currently unavailable here. {fallbackHint}
                </span>
              </div>
            )}
        </div>

        {/* Primary Action Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] bg-[#040712]/90 px-5 py-3.5 sm:px-6">
          <div className="flex items-center gap-2 text-[11px] text-[#9BA6BE]">
            <span
              className={`h-2 w-2 shrink-0 rounded-full ${
                canPromptNatively
                  ? 'bg-[#39FF88] shadow-[0_0_8px_rgba(57,255,136,0.8)]'
                  : isOpeningPrompt
                    ? 'bg-[#00E5FF] animate-pulse'
                    : 'bg-[#4388FF]'
              }`}
              aria-hidden="true"
            />
            <span>
              {installState === 'ready'
                ? 'Ready for direct installation'
                : installState === 'opening'
                  ? 'Opening browser installation dialog…'
                  : installState === 'cancelled'
                    ? 'Installation cancelled'
                    : installState === 'standalone' || installState === 'confirmed'
                      ? 'Already installed on this device'
                      : environment.isEmbeddedPreview
                        ? 'Open published website to install'
                        : isIosSelected
                          ? 'Install via Safari Share menu'
                          : 'Standalone desktop & mobile app'}
            </span>
          </div>

          <div className="flex w-full items-center gap-2.5 sm:w-auto">
            {!canPromptNatively && environment.isEmbeddedPreview ? (
              <a
                href={publishedUrl}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="pwa-open-published-btn"
                className="ix-iridescent ix-iridescent-primary inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl px-4 py-2 font-display text-xs font-semibold text-[#F5F7FF] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] sm:min-h-[40px] sm:w-auto"
              >
                <ExternalLink className="h-3.5 w-3.5 text-[#00E5FF]" aria-hidden="true" />
                <span>Open Published Website</span>
              </a>
            ) : !canPromptNatively && isIosSelected ? (
              <button
                type="button"
                onClick={closeDialog}
                className="inline-flex min-h-[42px] w-full items-center justify-center rounded-xl border border-[#00E5FF]/35 bg-[#0066FF]/18 px-4 py-2 font-display text-xs font-semibold text-[#F5F7FF] transition-all hover:border-[#00E5FF]/65 hover:bg-[#0066FF]/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] sm:min-h-[40px] sm:w-auto cursor-pointer"
              >
                Got It
              </button>
            ) : (
              <button
                type="button"
                data-testid="pwa-install-now-btn"
                onClick={handleInstallNowClick}
                disabled={isOpeningPrompt || !isSelectedCompatible}
                className="ix-iridescent ix-iridescent-primary inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl px-5 py-2 font-display text-xs font-semibold text-[#F5F7FF] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] disabled:opacity-60 disabled:cursor-not-allowed sm:min-h-[40px] sm:w-auto cursor-pointer"
              >
                {isOpeningPrompt ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[#00E5FF]" aria-hidden="true" />
                    <span>Opening…</span>
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5 text-[#00E5FF]" aria-hidden="true" />
                    <span>Install Now</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
