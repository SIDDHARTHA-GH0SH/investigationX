import { useCallback, useEffect, useRef, useState } from 'react';
import type { ScanReport } from './types/breach';
import type { VtQuotaInfo } from './utils/virusTotalParser';
import type { ActiveView, ToolId } from './utils/toolRegistry';
import {
  NetworkScanError,
  RateLimitError,
  scanEmailExposure,
} from './services/xposedApi';
import { fetchEmailPublicOsint, type EmailOsintResult } from './services/osintApi';
import { fetchVtStatus, type VtEngineStatus } from './services/virusTotalClient';
import { ErrorBoundary } from './components/ErrorBoundary';
import { DigitalDnaCanvas } from './components/DigitalDnaCanvas';
import { Navbar, type HomepageSectionId } from './components/Navbar';
import { ToolsLauncherModal } from './components/ToolsLauncherModal';
import { InteractiveHomepage } from './components/InteractiveHomepage';
import { VtQuotaPopover } from './components/VtQuotaPopover';
import { FileFormatSpoofLab } from './components/FileFormatSpoofLab';
import { VirusTotalWorkspace } from './components/VirusTotalWorkspace';
import { HeroScanner } from './components/HeroScanner';
import { ScanningOverlay } from './components/ScanningOverlay';
import { SafeResultView } from './components/SafeResultView';
import { ThreatSummaryBanner } from './components/ThreatSummaryBanner';
import { AnalyticsCharts } from './components/AnalyticsCharts';
import { PastesPanel } from './components/PastesPanel';
import { OsintFootprintPanel } from './components/OsintFootprintPanel';
import { ExposedInventoryPanel } from './components/ExposedInventoryPanel';
import { BreachGridSection } from './components/BreachGridSection';
import { GlobalBreachDirectory } from './components/GlobalBreachDirectory';
import { PasswordAnalyzerModule } from './components/PasswordAnalyzerModule';
import { StegoLab } from './components/StegoLab';
import { MetadataFinder } from './components/MetadataFinder';
import { FileRecoveryTool } from './components/FileRecoveryTool';
import { ToastNotification, type ToastMessage } from './components/ToastNotification';
import { Footer } from './components/Footer';
import { usePWAInstall } from './hooks/usePWAInstall';
import { PWAInstallModal } from './components/PWAInstallModal';
import { PWAInstalledToast } from './components/PWAInstalledToast';

const SAMPLE_BREACHED_EMAIL = 'test@example.com';
const MIN_SCAN_SWEEP_MS = 950;

const INITIAL_VT_STATUS: VtEngineStatus = {
  configured: false,
  quota: {
    perMinuteLimit: 4,
    remainingInMinute: 4,
    resetInSec: 0,
    dailyUsed: 0,
    dailyLimit: 500,
  },
};

function ForensicCommandCenter() {
  // Default landing screen: Clean All Tools Hub Grid
  const [activeView, setActiveView] = useState<ActiveView>('hub');
  const [toolsLauncherOpen, setToolsLauncherOpen] = useState(false);
  const pwaInstall = usePWAInstall();

  // Server-side VirusTotal Proxy & sliding-window quota status
  const [vtStatus, setVtStatus] = useState<VtEngineStatus>(INITIAL_VT_STATUS);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [vtHashHandoff, setVtHashHandoff] = useState<{ sha256: string; id: number } | null>(null);

  // Email Breach Scanner state (100% preserved)
  const [emailInput, setEmailInput] = useState('');
  const [scanningEmail, setScanningEmail] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [osintResult, setOsintResult] = useState<EmailOsintResult | null>(null);
  const [isOsintLoading, setIsOsintLoading] = useState(false);
  const [selectedDataClass, setSelectedDataClass] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showToast = useCallback(
    (variant: ToastMessage['variant'], title: string, description: string) => {
      if (toastTimerRef.current) {
        clearTimeout(toastTimerRef.current);
      }
      setToast({ id: Date.now(), variant, title, description });
      toastTimerRef.current = setTimeout(() => {
        setToast(null);
      }, 6500);
    },
    []
  );

  const refreshVtStatus = useCallback(async (signal?: AbortSignal) => {
    const status = await fetchVtStatus(signal);
    if (!signal?.aborted) {
      setVtStatus(status);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refreshVtStatus(controller.signal);
    return () => controller.abort();
  }, [refreshVtStatus]);

  // Global Ctrl+K / Cmd+K shortcut to toggle the Tools Launcher from anywhere
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setToolsLauncherOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleQuotaUpdate = useCallback((quota?: VtQuotaInfo) => {
    if (!quota) return;
    setVtStatus((prev) => ({ ...prev, quota }));
  }, []);

  const handleVtRateLimit = useCallback(
    (retryAfterSec: number, message: string) => {
      showToast(
        'rate-limit',
        `VirusTotal rate limit (${retryAfterSec}s cooldown)`,
        message ||
          `VirusTotal free-tier rate limit reached (4 req/min)—retrying in ${retryAfterSec}s.`
      );
    },
    [showToast]
  );

  const handleXposedRateLimitToast = useCallback(() => {
    showToast(
      'rate-limit',
      'Scanning too fast',
      'XposedOrNot limits requests to ~2/sec—please wait 2 seconds and retry.'
    );
  }, [showToast]);

  const handleErrorToast = useCallback(
    (title: string, description: string) => {
      showToast('error', title, description);
    },
    [showToast]
  );

  const dismissToast = useCallback(() => {
    if (toastTimerRef.current) {
      clearTimeout(toastTimerRef.current);
    }
    setToast(null);
  }, []);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (toastTimerRef.current) {
        clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const executeScan = useCallback(
    async (targetEmail: string) => {
      const cleaned = targetEmail.trim();
      if (!cleaned) return;

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setActiveView('email');
      setEmailInput(cleaned);
      setScanningEmail(cleaned);
      setIsScanning(true);
      setOsintResult(null);
      setIsOsintLoading(true);
      setSelectedDataClass(null);

      void fetchEmailPublicOsint(cleaned, controller.signal)
        .then((res) => {
          if (!controller.signal.aborted) {
            setOsintResult(res);
          }
        })
        .catch(() => {
          // Silently absorb OSINT 404/CORS/rate limits
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setIsOsintLoading(false);
          }
        });

      const startedAt = Date.now();

      try {
        const result = await scanEmailExposure(cleaned, controller.signal);

        const elapsed = Date.now() - startedAt;
        if (elapsed < MIN_SCAN_SWEEP_MS) {
          await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(() => {
              controller.signal.removeEventListener('abort', onAbort);
              resolve();
            }, MIN_SCAN_SWEEP_MS - elapsed);
            const onAbort = () => {
              clearTimeout(timer);
              reject(new DOMException('Aborted', 'AbortError'));
            };
            controller.signal.addEventListener('abort', onAbort, { once: true });
          });
        }

        if (!controller.signal.aborted) {
          setReport(result);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (err instanceof RateLimitError) {
          handleXposedRateLimitToast();
        } else if (err instanceof NetworkScanError) {
          handleErrorToast('Connection interrupted', err.message);
        } else {
          handleErrorToast(
            'Scan failed',
            'Unable to complete the breach lookup right now. Please retry in a moment.'
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setIsScanning(false);
        }
      }
    },
    [handleErrorToast, handleXposedRateLimitToast]
  );

  const handleTrySample = useCallback(() => {
    void executeScan(SAMPLE_BREACHED_EMAIL);
  }, [executeScan]);

  const handleResetToHero = useCallback(() => {
    abortRef.current?.abort();
    setIsScanning(false);
    setReport(null);
    setOsintResult(null);
    setIsOsintLoading(false);
    setEmailInput('');
    setScanningEmail('');
    setSelectedDataClass(null);
    setActiveView('email');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleSelectTool = useCallback((toolId: ToolId) => {
    setActiveView(toolId);
    setToolsLauncherOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleGoToHub = useCallback(() => {
    setActiveView('hub');
    setToolsLauncherOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleNavigateSection = useCallback((section: HomepageSectionId) => {
    setToolsLauncherOpen(false);
    const scrollNow = () => {
      if (section === 'home') {
        window.scrollTo({ top: 0, behavior: 'smooth' });
        return;
      }
      const target = document.getElementById(section);
      target?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };

    if (activeView !== 'hub') {
      setActiveView('hub');
      window.setTimeout(scrollNow, 60);
    } else {
      scrollNow();
    }
  }, [activeView]);

  const handleSendHashToVirusTotal = useCallback((sha256: string) => {
    setActiveView('vt');
    setVtHashHandoff({ sha256, id: Date.now() });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const isToolWorkspace = activeView !== 'hub';

  return (
    <div className="sentinel-backdrop relative flex min-h-screen flex-col">
      <DigitalDnaCanvas calmMode={isToolWorkspace} />

      <div className="relative z-10 flex min-h-screen flex-col">
        <Navbar
          activeView={activeView}
          toolsLauncherOpen={toolsLauncherOpen}
          settingsOpen={settingsOpen}
          pwaInstall={pwaInstall}
          onGoToHub={handleGoToHub}
          onNavigateSection={handleNavigateSection}
          onToggleToolsLauncher={() => setToolsLauncherOpen((open) => !open)}
          onToggleSettings={() => setSettingsOpen((open) => !open)}
        />

        <ToolsLauncherModal
          isOpen={toolsLauncherOpen}
          activeView={activeView}
          onSelectTool={handleSelectTool}
          onGoToHub={handleGoToHub}
          onOpenSettings={() => setSettingsOpen(true)}
          onClose={() => setToolsLauncherOpen(false)}
        />

        <VtQuotaPopover
          isOpen={settingsOpen}
          status={vtStatus}
          onRefreshStatus={() => void refreshVtStatus()}
          onClose={() => setSettingsOpen(false)}
        />

        <PWAInstallModal pwaInstall={pwaInstall} />

        <main className="mx-auto w-full max-w-[1220px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {activeView === 'hub' ? (
            <InteractiveHomepage
              onSelectTool={handleSelectTool}
              onOpenToolbox={() => setToolsLauncherOpen(true)}
              pwaInstall={pwaInstall}
            />
          ) : activeView === 'spoof' ? (
          <FileFormatSpoofLab onSendHashToVirusTotal={handleSendHashToVirusTotal} />
        ) : activeView === 'vt' ? (
          <VirusTotalWorkspace
            vtStatus={vtStatus}
            onQuotaUpdate={handleQuotaUpdate}
            onRateLimit={handleVtRateLimit}
            onOpenQuotaPopover={() => setSettingsOpen(true)}
            externalHashRequest={vtHashHandoff}
          />
        ) : activeView === 'directory' ? (
          <GlobalBreachDirectory
            onRateLimit={handleXposedRateLimitToast}
            onErrorToast={handleErrorToast}
          />
        ) : activeView === 'password' ? (
          <PasswordAnalyzerModule />
        ) : activeView === 'stego-encode' ? (
          <StegoLab initialTab="encode" />
        ) : activeView === 'stego-decode' ? (
          <StegoLab initialTab="decode" />
        ) : activeView === 'metadata' ? (
          <MetadataFinder onSendHashToVirusTotal={handleSendHashToVirusTotal} />
        ) : activeView === 'recovery' ? (
          <FileRecoveryTool onSendHashToVirusTotal={handleSendHashToVirusTotal} />
        ) : isScanning ? (
          <ScanningOverlay key="scanning" email={scanningEmail} />
        ) : report === null ? (
          <div key="hero" className="animate-fade-up">
            <HeroScanner
              email={emailInput}
              onEmailChange={setEmailInput}
              onSubmitScan={executeScan}
              onTrySample={handleTrySample}
              isScanning={isScanning}
            />
          </div>
        ) : report.status === 'safe' ? (
          <div key={`safe-${report.email}`} className="animate-fade-up space-y-6">
            <HeroScanner
              email={emailInput}
              onEmailChange={setEmailInput}
              onSubmitScan={executeScan}
              onTrySample={handleTrySample}
              isScanning={isScanning}
              compact
            />
            <SafeResultView
              report={report}
              onScanAnother={handleResetToHero}
              onTrySample={handleTrySample}
            />
            <OsintFootprintPanel osint={osintResult} isLoading={isOsintLoading} />
          </div>
        ) : (
          <div key={`breached-${report.email}`} className="animate-fade-up space-y-6">
            <HeroScanner
              email={emailInput}
              onEmailChange={setEmailInput}
              onSubmitScan={executeScan}
              onTrySample={handleTrySample}
              isScanning={isScanning}
              compact
            />

            <ThreatSummaryBanner report={report} />

            <OsintFootprintPanel osint={osintResult} isLoading={isOsintLoading} />

            <AnalyticsCharts
              exposedDataStats={report.exposedDataStats}
              timeline={report.timeline}
              selectedDataClass={selectedDataClass}
              onSelectDataClass={setSelectedDataClass}
            />

            <ExposedInventoryPanel breaches={report.breaches} />

            <PastesPanel
              pastesCount={report.pastesCount}
              summaryDomain={report.pastesSummaryDomain}
              summaryTimestamp={report.pastesSummaryTimestamp}
              pastes={report.pastes}
            />

            <BreachGridSection
              breaches={report.breaches}
              selectedDataClass={selectedDataClass}
              onClearDataClass={() => setSelectedDataClass(null)}
            />
          </div>
        )}
        </main>

        <Footer
          onNavigateSection={handleNavigateSection}
          onOpenToolbox={() => setToolsLauncherOpen(true)}
        />
      </div>

      <ToastNotification toast={toast} onDismiss={dismissToast} />
      <PWAInstalledToast
        visible={pwaInstall.showInstalledSuccess}
        onDismiss={pwaInstall.dismissInstalledSuccess}
      />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <ForensicCommandCenter />
    </ErrorBoundary>
  );
}
