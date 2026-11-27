import { computeStringSha256Hex } from '../utils/hashUtils';

export interface PublicOsintProfile {
  source: 'Gravatar' | 'GitHub';
  displayName: string;
  username?: string;
  avatarUrl?: string;
  bio?: string;
  location?: string;
  profileUrl: string;
  verifiedLinks: Array<{ label: string; url: string }>;
}

export interface EmailOsintResult {
  sha256Hash: string;
  profiles: PublicOsintProfile[];
}

interface RawGravatarResponse {
  entry?: Array<{
    displayName?: string;
    preferredUsername?: string;
    thumbnailUrl?: string;
    aboutMe?: string;
    currentLocation?: string;
    profileUrl?: string;
    urls?: Array<{ title?: string; value?: string }>;
  }>;
}

interface RawGitHubSearchResponse {
  items?: Array<{
    login?: string;
    avatar_url?: string;
    html_url?: string;
    type?: string;
  }>;
}

interface RawGitHubUserResponse {
  name?: string;
  login?: string;
  avatar_url?: string;
  bio?: string;
  location?: string;
  blog?: string;
  html_url?: string;
}

/**
 * Runs keyless public OSINT lookups via Promise.allSettled (Gravatar SHA-256 + GitHub email search).
 * Silently ignores 404s or rate limits so breach dashboards never degrade.
 */
export async function fetchEmailPublicOsint(
  email: string,
  signal?: AbortSignal
): Promise<EmailOsintResult> {
  const normalized = email.trim().toLowerCase();
  const sha256Hash = await computeStringSha256Hex(normalized);
  const encodedEmail = encodeURIComponent(normalized);

  const [gravatarSettled, githubSettled] = await Promise.allSettled([
    fetch(`https://en.gravatar.com/${sha256Hash}.json`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    }).then(async (res) => {
      if (!res.ok) return null;
      return (await res.json()) as RawGravatarResponse;
    }),
    fetch(`https://api.github.com/search/users?q=${encodedEmail}+in:email`, {
      method: 'GET',
      headers: { Accept: 'application/vnd.github+json' },
      signal,
    }).then(async (res) => {
      if (!res.ok) return null;
      const search = (await res.json()) as RawGitHubSearchResponse;
      const top = search.items?.[0];
      if (!top?.login) return null;

      // Enrich top GitHub user with public bio/location/blog
      const detailRes = await fetch(`https://api.github.com/users/${encodeURIComponent(top.login)}`, {
        method: 'GET',
        headers: { Accept: 'application/vnd.github+json' },
        signal,
      });
      if (detailRes.ok) {
        return (await detailRes.json()) as RawGitHubUserResponse;
      }
      return {
        login: top.login,
        avatar_url: top.avatar_url,
        html_url: top.html_url,
      } as RawGitHubUserResponse;
    }),
  ]);

  const profiles: PublicOsintProfile[] = [];

  if (gravatarSettled.status === 'fulfilled' && gravatarSettled.value?.entry?.[0]) {
    const g = gravatarSettled.value.entry[0];
    profiles.push({
      source: 'Gravatar',
      displayName: g.displayName || g.preferredUsername || 'Gravatar Profile',
      username: g.preferredUsername,
      avatarUrl: g.thumbnailUrl,
      bio: g.aboutMe,
      location: g.currentLocation,
      profileUrl: g.profileUrl || `https://gravatar.com/${sha256Hash}`,
      verifiedLinks: (g.urls || [])
        .filter((u) => Boolean(u.value))
        .slice(0, 4)
        .map((u) => ({
          label: u.title || u.value || 'Link',
          url: u.value!,
        })),
    });
  }

  if (githubSettled.status === 'fulfilled' && githubSettled.value?.login) {
    const gh = githubSettled.value;
    const login = githubSettled.value.login;
    const links: Array<{ label: string; url: string }> = [];
    if (gh.blog && gh.blog.trim()) {
      const blogUrl = /^https?:\/\//i.test(gh.blog.trim())
        ? gh.blog.trim()
        : `https://${gh.blog.trim()}`;
      links.push({ label: 'Website', url: blogUrl });
    }
    profiles.push({
      source: 'GitHub',
      displayName: gh.name || login,
      username: `@${login}`,
      avatarUrl: gh.avatar_url,
      bio: gh.bio || undefined,
      location: gh.location || undefined,
      profileUrl: gh.html_url || `https://github.com/${login}`,
      verifiedLinks: links,
    });
  }

  return { sha256Hash, profiles };
}
