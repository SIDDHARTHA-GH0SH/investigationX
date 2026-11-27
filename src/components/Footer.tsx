import type { HomepageSectionId } from './Navbar';
import { InvestigationXLogo } from './BrandLogo';

interface FooterProps {
  onNavigateSection?: (section: HomepageSectionId) => void;
  onOpenToolbox?: () => void;
}

export function Footer({ onNavigateSection, onOpenToolbox }: FooterProps) {
  const currentYear = new Date().getFullYear();

  return (
    <footer className="relative z-10 mt-auto border-t border-white/[0.08] bg-[#040712]/72 backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1220px] flex-col items-center justify-between gap-6 px-4 py-10 text-center sm:flex-row sm:px-6 sm:text-left lg:px-8">
        {/* Left: Brand & Tagline */}
        <div className="space-y-1.5">
          <InvestigationXLogo size="sm" />
          <p className="text-xs font-medium tracking-wide text-[#CBD5E1]">
            Explore. Analyze. Uncover.
          </p>
        </div>

        {/* Center: Clean Functional Navigation */}
        <nav
          aria-label="Footer Navigation"
          className="flex items-center gap-4 text-xs font-medium text-[#9BA6BE]"
        >
          <button
            type="button"
            onClick={() => onNavigateSection?.('home')}
            className="transition-colors hover:text-[#F5F7FF] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00DFFF] cursor-pointer"
          >
            Home
          </button>
          <span className="text-slate-700" aria-hidden="true">
            |
          </span>
          <button
            type="button"
            onClick={() => {
              if (onOpenToolbox) onOpenToolbox();
              else onNavigateSection?.('tools');
            }}
            className="transition-colors hover:text-[#F5F7FF] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00DFFF] cursor-pointer"
          >
            Tools
          </button>
          <span className="text-slate-700" aria-hidden="true">
            |
          </span>
          <button
            type="button"
            onClick={() => onNavigateSection?.('about')}
            className="transition-colors hover:text-[#F5F7FF] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00DFFF] cursor-pointer"
          >
            About
          </button>
        </nav>

        {/* Right: Supporting Text & Dynamic Year */}
        <div className="space-y-1 text-xs text-[#9BA6BE] sm:text-right">
          <p>Digital Forensics &amp; Cybersecurity Research.</p>
          <p className="font-mono text-[11px] text-[#9BA6BE]/75">
            © {currentYear} INVESTIGATION X
          </p>
        </div>
      </div>
    </footer>
  );
}
