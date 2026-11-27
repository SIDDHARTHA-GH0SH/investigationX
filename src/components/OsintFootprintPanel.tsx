import { useState } from 'react';
import { ExternalLink, Globe, MapPin, User } from 'lucide-react';
import type { EmailOsintResult, PublicOsintProfile } from '../services/osintApi';

interface OsintFootprintPanelProps {
  osint: EmailOsintResult | null;
  isLoading: boolean;
}

function ProfileAvatar({ profile }: { profile: PublicOsintProfile }) {
  const [failed, setFailed] = useState(false);

  if (!profile.avatarUrl || failed) {
    const initials = profile.displayName
      .split(/\s+/)
      .slice(0, 2)
      .map((p) => p[0]?.toUpperCase() || '')
      .join('');
    return (
      <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[#00F0FF]/20 to-violet-500/20 font-display text-sm font-bold text-white ring-1 ring-white/[0.14]">
        {initials || <User className="h-5 w-5 text-slate-300" aria-hidden="true" />}
      </div>
    );
  }

  return (
    <img
      src={profile.avatarUrl}
      alt={`${profile.displayName} public ${profile.source} avatar`}
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className="h-12 w-12 shrink-0 rounded-xl object-cover ring-1 ring-white/[0.14]"
    />
  );
}

export function OsintFootprintPanel({ osint, isLoading }: OsintFootprintPanelProps) {
  return (
    <section
      aria-label="Public digital footprint OSINT"
      className="glass-panel rounded-2xl p-6"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-xs font-medium text-[#00F0FF]">
            Keyless Public OSINT Footprint · Gravatar &amp; GitHub
          </p>
          <h2 className="mt-0.5 font-display text-lg font-semibold text-white">
            Public Identity &amp; Profile Exposure
          </h2>
        </div>

        {osint?.sha256Hash && (
          <p className="font-mono text-xs text-slate-400 truncate max-w-full sm:max-w-xs" title={osint.sha256Hash}>
            SHA-256: <span className="text-slate-300">{osint.sha256Hash.slice(0, 18)}…</span>
          </p>
        )}
      </div>

      {isLoading ? (
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2" aria-busy="true">
          <div className="h-24 animate-pulse rounded-xl bg-white/[0.04]" />
          <div className="h-24 animate-pulse rounded-xl bg-white/[0.04]" />
        </div>
      ) : !osint || osint.profiles.length === 0 ? (
        <div className="mt-4 flex items-start gap-3 border-t border-white/[0.07] pt-4 text-sm text-slate-400">
          <Globe className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
          <p>
            No public Gravatar profile or public GitHub email-linked developer account was returned for this address. Reducing public profile linkages limits reconnaissance exposure.
          </p>
        </div>
      ) : (
        <div className="mt-4 grid grid-cols-1 gap-4 border-t border-white/[0.07] pt-4 md:grid-cols-2">
          {osint.profiles.map((profile) => (
            <article
              key={`${profile.source}-${profile.profileUrl}`}
              className="flex flex-col justify-between gap-3 rounded-xl bg-[#050811]/70 p-4 ring-1 ring-white/[0.08]"
            >
              <div className="flex items-start gap-3.5">
                <ProfileAvatar profile={profile} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="truncate font-display text-sm font-semibold text-white">
                      {profile.displayName}
                    </h3>
                    <span className="font-mono text-xs text-[#00F0FF] shrink-0">
                      {profile.source}
                    </span>
                  </div>

                  <p className="mt-0.5 text-xs text-slate-400">
                    {[profile.username, profile.location].filter(Boolean).join(' · ') ||
                      'Publicly indexed profile'}
                  </p>

                  {profile.bio && (
                    <p className="mt-2 line-clamp-2 text-xs leading-relaxed text-slate-300">
                      {profile.bio}
                    </p>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] pt-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-400">
                  {profile.location && (
                    <span className="inline-flex items-center gap-1">
                      <MapPin className="h-3 w-3 text-slate-500" aria-hidden="true" />
                      <span>{profile.location}</span>
                    </span>
                  )}
                  {profile.verifiedLinks.map((lnk) => (
                    <a
                      key={lnk.url}
                      href={lnk.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-slate-300 hover:text-[#00F0FF] hover:underline"
                    >
                      {lnk.label}
                    </a>
                  ))}
                </div>

                <a
                  href={profile.profileUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-[#00F0FF] hover:underline shrink-0"
                >
                  <span>View Profile</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
