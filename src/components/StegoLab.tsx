import { useEffect, useState } from 'react';
import { Lock, ScanSearch, Shield } from 'lucide-react';
import { StegoEncoderTab } from './StegoEncoderTab';
import { StegoDecoderTab } from './StegoDecoderTab';

interface StegoLabProps {
  initialTab?: 'encode' | 'decode';
}

export function StegoLab({ initialTab = 'encode' }: StegoLabProps) {
  const [activeTab, setActiveTab] = useState<'encode' | 'decode'>(initialTab);
  const [handoffFile, setHandoffFile] = useState<File | null>(null);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  const handleSendToDecoder = (file: File) => {
    setHandoffFile(file);
    setActiveTab('decode');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="animate-fade-up space-y-6">
      {/* Lab Header & Tab Switcher */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-medium text-violet-400">
              100% Client-Side Binary &amp; Pixel Forensics · Web Crypto AES-256-GCM
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold text-white sm:text-3xl">
              Steganography &amp; Steganalysis Lab
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
              Embed encrypted text or arbitrary files inside lossless PNG pixel LSBs, audio/video EOF tails, or invisible zero-width Unicode text—and forensically inspect suspicious artifacts locally.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Steganography lab mode"
            className="grid w-full grid-cols-2 items-center gap-1 rounded-xl bg-[#050811]/90 p-1 ring-1 ring-white/[0.1] sm:inline-flex sm:w-auto sm:self-start shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'encode'}
              onClick={() => setActiveTab('encode')}
              className={`inline-flex min-h-[42px] items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer sm:px-4 ${
                activeTab === 'encode'
                  ? 'bg-violet-500 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="sm:hidden">Encoder</span>
              <span className="hidden sm:inline">Steganography Encoder</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'decode'}
              onClick={() => setActiveTab('decode')}
              className={`inline-flex min-h-[42px] items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer sm:px-4 ${
                activeTab === 'decode'
                  ? 'bg-[#00F0FF] text-[#050811]'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <ScanSearch className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="sm:hidden">Decoder</span>
              <span className="hidden sm:inline">Steganalysis &amp; Decoder</span>
            </button>
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-white/[0.07] pt-4 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5 text-emerald-400">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Zero-Upload Execution</span>
          </span>
          <span aria-hidden="true">·</span>
          <span>HTML5 Canvas LSB</span>
          <span aria-hidden="true">·</span>
          <span>ArrayBuffer DataView</span>
          <span aria-hidden="true">·</span>
          <span>PBKDF2 + AES-256-GCM</span>
        </div>
      </section>

      {activeTab === 'encode' ? (
        <StegoEncoderTab onSendToDecoder={handleSendToDecoder} />
      ) : (
        <StegoDecoderTab
          incomingFile={handoffFile}
          onIncomingFileConsumed={() => setHandoffFile(null)}
        />
      )}
    </div>
  );
}
