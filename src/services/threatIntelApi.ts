import type { DnsSecuritySummary } from '../utils/threatTypes';

interface GoogleDohResponse {
  Status?: number;
  Answer?: Array<{ name?: string; type?: number; TTL?: number; data?: string }>;
}

/**
 * Live keyless Google DNS-over-HTTPS (DoH) lookup for A, AAAA, MX, TXT (SPF/DMARC), and TTL records.
 */
export async function fetchGoogleDohSummary(
  hostname: string,
  signal?: AbortSignal
): Promise<DnsSecuritySummary> {
  const cleanHost = hostname.trim().toLowerCase();
  const encoded = encodeURIComponent(cleanHost);

  const [aSettled, aaaaSettled, mxSettled, txtSettled, dmarcSettled] = await Promise.allSettled([
    fetch(`https://dns.google/resolve?name=${encoded}&type=A`, { signal }).then(
      (r) => (r.ok ? (r.json() as Promise<GoogleDohResponse>) : null)
    ),
    fetch(`https://dns.google/resolve?name=${encoded}&type=AAAA`, { signal }).then(
      (r) => (r.ok ? (r.json() as Promise<GoogleDohResponse>) : null)
    ),
    fetch(`https://dns.google/resolve?name=${encoded}&type=MX`, { signal }).then(
      (r) => (r.ok ? (r.json() as Promise<GoogleDohResponse>) : null)
    ),
    fetch(`https://dns.google/resolve?name=${encoded}&type=TXT`, { signal }).then(
      (r) => (r.ok ? (r.json() as Promise<GoogleDohResponse>) : null)
    ),
    fetch(`https://dns.google/resolve?name=${encodeURIComponent(`_dmarc.${cleanHost}`)}&type=TXT`, {
      signal,
    }).then((r) => (r.ok ? (r.json() as Promise<GoogleDohResponse>) : null)),
  ]);

  const aRes = aSettled.status === 'fulfilled' ? aSettled.value : null;
  const aaaaRes = aaaaSettled.status === 'fulfilled' ? aaaaSettled.value : null;
  const mxRes = mxSettled.status === 'fulfilled' ? mxSettled.value : null;
  const txtRes = txtSettled.status === 'fulfilled' ? txtSettled.value : null;
  const dmarcRes = dmarcSettled.status === 'fulfilled' ? dmarcSettled.value : null;

  const aAnswers = (aRes?.Answer || []).filter((ans) => ans.type === 1 && ans.data);
  const aRecords = aAnswers.map((ans) => ans.data!.trim());

  const aaaaRecords = (aaaaRes?.Answer || [])
    .filter((ans) => ans.type === 28 && ans.data)
    .map((ans) => ans.data!.trim());

  const mxRecords = (mxRes?.Answer || [])
    .filter((ans) => ans.type === 15 && ans.data)
    .map((ans) => ans.data!.trim());

  const ttls = aAnswers
    .map((ans) => ans.TTL)
    .filter((t): t is number => typeof t === 'number' && Number.isFinite(t));
  const minTtl = ttls.length > 0 ? Math.min(...ttls) : null;

  const txtRecords = (txtRes?.Answer || [])
    .filter((ans) => ans.type === 16 && ans.data)
    .map((ans) => ans.data!.replace(/^"|"$/g, '').trim());

  const dmarcRecords = (dmarcRes?.Answer || [])
    .filter((ans) => ans.type === 16 && ans.data)
    .map((ans) => ans.data!.replace(/^"|"$/g, '').trim());

  const hasSpf = txtRecords.some((t) => t.toLowerCase().includes('v=spf1'));
  const hasDmarc =
    dmarcRecords.some((t) => t.toLowerCase().includes('v=dmarc1')) ||
    txtRecords.some((t) => t.toLowerCase().includes('v=dmarc1'));

  const lookupStatus: DnsSecuritySummary['lookupStatus'] =
    !aRes
      ? 'error'
      : aRes.Status === 3
      ? 'nxdomain'
      : aRecords.length > 0 || aaaaRecords.length > 0
      ? 'resolved'
      : 'nxdomain';

  return {
    hostname: cleanHost,
    aRecords,
    aaaaRecords,
    mxRecords,
    txtRecords: [...txtRecords, ...dmarcRecords].slice(0, 6),
    minTtl,
    hasSpf,
    hasDmarc,
    lookupStatus,
  };
}

/**
 * Attempts live macvendors.com lookup with graceful CORS fallback to local IEEE OUI table.
 */
export async function fetchMacVendorLive(
  normalizedMac: string,
  signal?: AbortSignal
): Promise<string | null> {
  try {
    const res = await fetch(`https://api.macvendors.com/${encodeURIComponent(normalizedMac)}`, {
      method: 'GET',
      signal,
    });
    if (!res.ok) return null;
    const vendorText = (await res.text()).trim();
    return vendorText || null;
  } catch {
    return null;
  }
}
