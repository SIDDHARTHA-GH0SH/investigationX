import { useEffect, useState } from 'react';
import { Activity, ArrowLeft, LayoutGrid, Menu, X } from 'lucide-react';
import { getToolById, type ActiveView } from '../utils/toolRegistry';
import { IridescentButton } from './IridescentButton';
import { InvestigationXLogo, InvestigationXMark } from './BrandLogo';

export { InvestigationXMark };

export type HomepageSectionId = 'home' | 'tools' | 'about' | 'features';

interface NavbarProps {
  activeView: ActiveView;
  toolsLauncherOpen: boolean;
  settingsOpen: boolean;
  onGoToHub: () => void;
  onNavigateSection: (section: HomepageSectionId) => void;
  onToggleToolsLauncher: () => void;
  onToggleSettings: () => void;
}

const NAV_ITEMS: { id: HomepageSectionId; label: string }[] = [
  { id: 'home', label: 'Home' },
  { id: 'tools', label: 'Tools' },
  { id: 'about', label: 'About' },
  { id: 'features', label: 'Features' },
];

export function Navbar({
  activeView,
  toolsLauncherOpen,
  settingsOpen,
  onGoToHub,
  onNavigateSection,
  onToggleToolsLauncher,
  onToggleSettings,
}: NavbarProps) {
  const [scrolled, setScrolled] = useState(false);
  const [activeSection, setActiveSection] = useState<HomepageSectionId>('home');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const activeTool = activeView !== 'hub' ? getToolById(activeView) : null;
  const ActiveToolIcon = activeTool?.icon || null;

  useEffect(() => {
    const onScroll = () => {
      setScrolled(window.scrollY > 28);

      if (activeView !== 'hub') return;

      const scrollPos = window.scrollY + window.innerHeight * 0.35;
      const aboutEl = document.getElementById('about');
      const featuresEl = document.getElementById('features');
      const toolsEl = document.getElementById('tools');

      if (aboutEl && scrollPos >= aboutEl.offsetTop) {
        setActiveSection('about');
      } else if (featuresEl && scrollPos >= featuresEl.offsetTop) {
        setActiveSection('features');
      } else if (toolsEl && scrollPos >= toolsEl.offsetTop) {
        setActiveSection('tools');
      } else {
        setActiveSection('home');
      }
    };

    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, [activeView]);

  const handleNavClick = (section: HomepageSectionId) => {
    setMobileMenuOpen(false);
    setActiveSection(section);
    onNavigateSection(section);
  };

  return (
    <header className="sticky top-0 z-40 px-3 pt-3 sm:px-6 lg:px-8">
      {/* Floating Translucent Frosted-Glass Navigation Bar */}
      <div
        className={`mx-auto max-w-[1220px] rounded-2xl border transition-all duration-300 ${
          scrolled || mobileMenuOpen
            ? 'border-[#426BFF]/25 bg-[#050814]/88 shadow-[0_14px_40px_-14px_rgba(0,0,0,0.85),0_0_24px_-10px_rgba(22,119,255,0.24)] backdrop-blur-2xl'
            : 'border-white/[0.09] bg-[#040611]/58 shadow-[0_10px_32px_-16px_rgba(0,0,0,0.7)] backdrop-blur-xl'
        }`}
      >
        <div className="flex h-15 items-center justify-between gap-2 px-3 sm:gap-4 sm:px-5">
          {/* Left: Official Investigation X Brand Logo */}
          <button
            type="button"
            onClick={() => {
              setMobileMenuOpen(false);
              onGoToHub();
            }}
            aria-label="INVESTIGATION X — Return to Home"
            className="group flex min-w-0 items-center text-left transition-opacity hover:opacity-95 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00E5FF] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <InvestigationXLogo size="md" />
          </button>

          {/* Center: Clean 4-Item Single-Line Navigation */}
          <nav
            aria-label="Primary Navigation"
            className="hidden items-center gap-7 md:flex"
          >
            {NAV_ITEMS.map((item) => {
              const isCurrent =
                activeView === 'hub'
                  ? activeSection === item.id
                  : item.id === 'tools';

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavClick(item.id)}
                  className={`relative py-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00DFFF] cursor-pointer ${
                    isCurrent
                      ? 'text-[#F5F7FF]'
                      : 'text-[#9BA6BE] hover:text-[#F5F7FF]'
                  }`}
                >
                  <span>{item.label}</span>
                  {isCurrent && (
                    <span
                      aria-hidden="true"
                      className="ix-nav-active-bar absolute right-0 -bottom-0.5 left-0 h-[2px] rounded-full shadow-[0_0_10px_rgba(0,223,255,0.65)]"
                    />
                  )}
                </button>
              );
            })}
          </nav>

          {/* Right: Launch Toolbox CTA + Mobile Menu Toggle */}
          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <div className="hidden sm:block">
              <IridescentButton
                onClick={() => {
                  setMobileMenuOpen(false);
                  onToggleToolsLauncher();
                }}
                variant="primary"
                size="sm"
                active={toolsLauncherOpen}
                ariaExpanded={toolsLauncherOpen}
                ariaHaspopup="dialog"
              >
                <LayoutGrid className="h-3.5 w-3.5 text-[#00DFFF]" aria-hidden="true" />
                <span>Launch Toolbox</span>
              </IridescentButton>
            </div>

            <button
              type="button"
              onClick={() => {
                setMobileMenuOpen(false);
                onToggleToolsLauncher();
              }}
              aria-label="Launch Toolbox"
              aria-expanded={toolsLauncherOpen}
              aria-haspopup="dialog"
              className="ix-iridescent ix-iridescent-primary inline-flex min-h-[36px] items-center gap-1.5 rounded-full px-3 py-1.5 font-display text-xs font-semibold text-[#F5F7FF] sm:hidden cursor-pointer"
            >
              <LayoutGrid className="h-3.5 w-3.5 text-[#00DFFF]" aria-hidden="true" />
              <span>Toolbox</span>
            </button>

            <button
              type="button"
              data-testid="mobile-menu-toggle"
              onClick={() => setMobileMenuOpen((open) => !open)}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={mobileMenuOpen}
              className="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-white/[0.1] bg-white/[0.04] text-[#CBD5E1] transition-colors hover:bg-white/[0.1] hover:text-white md:hidden cursor-pointer"
            >
              {mobileMenuOpen ? (
                <X className="h-4.5 w-4.5" aria-hidden="true" />
              ) : (
                <Menu className="h-4.5 w-4.5" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {/* Collapsible Responsive Mobile Menu */}
        {mobileMenuOpen && (
          <nav
            aria-label="Mobile Navigation"
            className="border-t border-white/[0.08] px-4 py-3 md:hidden"
          >
            <div className="flex flex-col gap-1">
              {NAV_ITEMS.map((item) => {
                const isCurrent =
                  activeView === 'hub'
                    ? activeSection === item.id
                    : item.id === 'tools';
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavClick(item.id)}
                    className={`flex min-h-[44px] items-center justify-between rounded-xl px-3.5 py-2 text-left text-sm font-medium transition-colors cursor-pointer ${
                      isCurrent
                        ? 'bg-[#1677FF]/15 text-[#F5F7FF] ring-1 ring-[#00DFFF]/35'
                        : 'text-[#9BA6BE] hover:bg-white/[0.05] hover:text-[#F5F7FF]'
                    }`}
                  >
                    <span>{item.label}</span>
                    {isCurrent && (
                      <span className="h-1.5 w-1.5 rounded-full bg-[#00DFFF]" aria-hidden="true" />
                    )}
                  </button>
                );
              })}
            </div>
          </nav>
        )}

        {/* Active Forensic Tool Breadcrumb Bar (only shown inside a tool page) */}
        {activeTool && ActiveToolIcon && (
          <div className="border-t border-white/[0.08] bg-[#040713]/70 px-4 py-2 sm:px-5 rounded-b-2xl">
            <div className="flex items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2.5 min-w-0">
                <button
                  type="button"
                  onClick={onGoToHub}
                  className="inline-flex min-h-[30px] items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 font-medium text-[#CBD5E1] transition-colors hover:border-[#00DFFF]/40 hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ArrowLeft className="h-3.5 w-3.5 text-[#00DFFF]" aria-hidden="true" />
                  <span>Home</span>
                </button>

                <span className="text-slate-600" aria-hidden="true">
                  /
                </span>

                <span className="inline-flex items-center gap-1.5 truncate font-semibold text-[#F5F7FF]">
                  <ActiveToolIcon className="h-3.5 w-3.5 shrink-0 text-[#00DFFF]" aria-hidden="true" />
                  <span className="truncate">{activeTool.name}</span>
                </span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {activeView === 'vt' && (
                  <button
                    type="button"
                    onClick={onToggleSettings}
                    aria-expanded={settingsOpen}
                    className={`inline-flex min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 font-mono text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                      settingsOpen
                        ? 'bg-[#1677FF]/20 text-[#00DFFF] ring-1 ring-[#00DFFF]/45'
                        : 'bg-white/[0.05] text-[#CBD5E1] ring-1 ring-white/[0.1] hover:bg-white/[0.1] hover:text-white'
                    }`}
                  >
                    <Activity className="h-3 w-3" aria-hidden="true" />
                    <span>VT Quota</span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={onToggleToolsLauncher}
                  className="hidden text-xs font-medium text-[#9BA6BE] transition-colors hover:text-[#00DFFF] whitespace-nowrap shrink-0 sm:inline cursor-pointer"
                >
                  Switch tool
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </header>
  );
}
