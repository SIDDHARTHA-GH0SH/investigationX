/**
 * Pure client-side AI-style Password Structural Forensics & CSPRNG Generator.
 * Evaluates Shannon entropy, keyspace entropy, offline GPU crack time, dictionary roots,
 * leetspeak obfuscations, keyboard walks, dates, repeats/sequences, and generates
 * cryptographically unbiased password & Diceware passphrase upgrades.
 */

export type PasswordStrengthGrade =
  | 'Compromised'
  | 'Critical'
  | 'Weak'
  | 'Moderate'
  | 'Strong'
  | 'Fortress';

export interface PasswordPatternAlert {
  id: string;
  severity: 'critical' | 'warn';
  category: string;
  title: string;
  detail: string;
  penaltyBits: number;
}

export interface PasswordAnalysisResult {
  length: number;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigits: boolean;
  hasSymbols: boolean;
  uniqueChars: number;
  poolSize: number;
  rawEntropyBits: number;
  effectiveEntropyBits: number;
  shannonBitsPerChar: number;
  gpuCrackTime: string;
  argon2CrackTime: string;
  score: number; // 0..100
  grade: PasswordStrengthGrade;
  alerts: PasswordPatternAlert[];
  coachingTips: string[];
}

export interface FortifiedSuggestion {
  id: string;
  label: string;
  strategy: string;
  value: string;
  entropyBits: number;
}

const COMMON_DICTIONARY_ROOTS = [
  'password', 'passw0rd', 'admin', 'administrator', 'welcome', 'qwerty', 'letmein',
  'iloveyou', 'dragon', 'football', 'baseball', 'sunshine', 'princess', 'monkey',
  'shadow', 'master', 'trustno1', 'superman', 'batman', 'starwars', 'pokemon',
  'freedom', 'whatever', 'michael', 'charlie', 'jessica', 'ashley', 'summer',
  'winter', 'spring', 'autumn', 'secret', 'login', 'guest', 'root', 'system',
  'default', 'change', 'changeme', 'company', 'office', 'server', 'backup',
  'account', 'banking', 'crypto', 'wallet', 'bitcoin', 'security', 'cyber',
  'sentinel', 'hunter', 'soccer', 'hockey', 'jordan', 'thomas', 'robert',
  'google', 'apple', 'microsoft', 'amazon', 'netflix', 'spotify', 'discord',
];

const KEYBOARD_WALKS = [
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  '1234567890',
  '0987654321',
  '!@#$%^&*()',
  '1qaz2wsx',
  'qazwsxedc',
  'zaq12wsx',
  'qweasdzxc',
  'poiuytrewq',
  'lkjhgfdsa',
  'mnbvcxz',
];

const LEET_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '!': 'i',
  '3': 'e',
  '4': 'a',
  '@': 'a',
  '5': 's',
  '$': 's',
  '7': 't',
  '8': 'b',
  '9': 'g',
};

// Curated 128-word EFF-inspired Diceware vocabulary (7 bits of entropy per word)
const DICEWARE_WORDS = [
  'amber', 'anchor', 'anvil', 'apricot', 'atlas', 'aurora', 'badger', 'bamboo',
  'beacon', 'bison', 'blizzard', 'boulder', 'bramble', 'breeze', 'bronze', 'canyon',
  'caravan', 'cascade', 'cedar', 'chalice', 'cinder', 'citadel', 'cobalt', 'comet',
  'compass', 'condor', 'copper', 'coral', 'crater', 'crimson', 'crystal', 'cypress',
  'dagger', 'delta', 'dolphin', 'dynamo', 'eclipse', 'ember', 'emerald', 'equinox',
  'falcon', 'fathom', 'fjord', 'flint', 'forest', 'fortress', 'fossil', 'foundry',
  'galaxy', 'garnet', 'geyser', 'glacier', 'granite', 'griffin', 'harbor', 'harvest',
  'helium', 'horizon', 'hyacinth', 'iceberg', 'indigo', 'island', 'ivory', 'jaguar',
  'jasper', 'jigsaw', 'juniper', 'kestrel', 'kindle', 'kinetic', 'lagoon', 'lantern',
  'laurel', 'leopard', 'lichen', 'linden', 'lotus', 'magnet', 'mammoth', 'mantis',
  'marble', 'meadow', 'mercury', 'meteor', 'mirage', 'monarch', 'monsoon', 'mosaic',
  'nebula', 'nectar', 'nickel', 'nomad', 'obsidian', 'ocelot', 'olive', 'onyx',
  'oracle', 'orchid', 'osprey', 'panther', 'paradox', 'pebble', 'pelican', 'pendulum',
  'pewter', 'phoenix', 'pioneer', 'planet', 'plasma', 'prism', 'pulsar', 'quartz',
  'quiver', 'radiant', 'raptor', 'redwood', 'relic', 'ripple', 'saffron', 'sapphire',
  'scarlet', 'sequoia', 'shimmer', 'sierra', 'solstice', 'sparrow', 'spindle', 'zenith',
];

function normalizeLeetspeak(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const ch = input[i].toLowerCase();
    out += LEET_MAP[ch] ?? ch;
  }
  return out;
}

export function formatDurationFromSeconds(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0.001) return 'Instant (< 1 ms)';
  if (seconds < 1) return `${Math.max(1, Math.round(seconds * 1000))} ms`;
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;
  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} days`;
  const years = days / 365.25;
  if (years < 1000) return `${Math.round(years).toLocaleString('en-US')} years`;
  if (years < 1_000_000) return `${(years / 1000).toFixed(1)}k years`;
  if (years < 1_000_000_000) return `${(years / 1_000_000).toFixed(1)}M years`;
  if (years < 1_000_000_000_000) return `${(years / 1_000_000_000).toFixed(1)}B years`;
  return 'Trillions of years';
}

export function analyzePasswordLocally(
  password: string,
  breachCount = 0
): PasswordAnalysisResult {
  const length = password.length;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigits = /[0-9]/.test(password);
  const hasSymbols = /[^a-zA-Z0-9]/.test(password);

  const freq = new Map<string, number>();
  for (let i = 0; i < length; i++) {
    const ch = password[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  const uniqueChars = freq.size;

  let shannonBitsPerChar = 0;
  if (length > 0) {
    for (const count of freq.values()) {
      const p = count / length;
      shannonBitsPerChar -= p * Math.log2(p);
    }
  }

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 33;
  if (poolSize === 0 && length > 0) poolSize = 26;

  const rawEntropyBits =
    length > 0 && poolSize > 1 ? length * Math.log2(poolSize) : 0;

  const alerts: PasswordPatternAlert[] = [];
  const lower = password.toLowerCase();
  const deLeeted = normalizeLeetspeak(password);

  // 1. Live Breach Compromise Override
  if (breachCount > 0) {
    alerts.push({
      id: 'breached-password',
      severity: 'critical',
      category: 'Live Breach Intelligence',
      title: `Exposed in ${breachCount.toLocaleString('en-US')} leaked credential records`,
      detail:
        'Matched XposedOrNot k-anonymity Keccak-512 leak corpus. Attackers test breached passwords first in automated credential-stuffing attacks.',
      penaltyBits: 45,
    });
  }

  // 2. Short length alert
  if (length > 0 && length < 12) {
    alerts.push({
      id: 'short-length',
      severity: length < 8 ? 'critical' : 'warn',
      category: 'Length Deficit',
      title: `Only ${length} character${length === 1 ? '' : 's'} (recommended minimum: 14+)`,
      detail:
        length < 8
          ? 'Passwords under 8 characters are exhaustively brute-forced in seconds on modern GPU clusters.'
          : 'Passwords under 12 characters have insufficient resistance against offline GPU cracking.',
      penaltyBits: length < 8 ? 22 : 10,
    });
  }

  // 3. Dictionary word & Leetspeak substitution detection
  const matchedDictWords: string[] = [];
  let usedLeetTrick = false;
  for (const word of COMMON_DICTIONARY_ROOTS) {
    if (word.length < 4) continue;
    if (lower.includes(word)) {
      matchedDictWords.push(word);
    } else if (deLeeted.includes(word)) {
      matchedDictWords.push(word);
      usedLeetTrick = true;
    }
  }

  if (matchedDictWords.length > 0) {
    const topWords = Array.from(new Set(matchedDictWords)).slice(0, 3);
    alerts.push({
      id: 'dictionary-leet',
      severity: 'critical',
      category: usedLeetTrick ? 'Leetspeak / Dictionary Root' : 'Common Dictionary Word',
      title: usedLeetTrick
        ? `Predictable leetspeak substitution around "${topWords[0]}"`
        : `Contains common breached root word ("${topWords.join('", "')}")`,
      detail: usedLeetTrick
        ? 'Hashcat rule-sets test common @/0/1/3/$ substitutions automatically—leetspeak adds almost zero real entropy.'
        : 'Dictionary-based words dramatically shrink the effective search space during rule-based cracking.',
      penaltyBits: 24,
    });
  }

  // 4. Keyboard Walk Detection (4+ contiguous keys)
  let detectedWalk: string | null = null;
  for (const row of KEYBOARD_WALKS) {
    for (let i = 0; i <= row.length - 4; i++) {
      const sub = row.slice(i, i + 4);
      if (lower.includes(sub)) {
        detectedWalk = sub;
        break;
      }
    }
    if (detectedWalk) break;
  }

  if (detectedWalk) {
    alerts.push({
      id: 'keyboard-walk',
      severity: 'critical',
      category: 'Keyboard Walk Pattern',
      title: `Adjacent keyboard sequence detected ("${detectedWalk}")`,
      detail:
        'Spatial keyboard patterns (qwerty, asdf, 1234, 1qaz) are among the top heuristics tested by cracking dictionaries.',
      penaltyBits: 20,
    });
  }

  // 5. Date / Year Pattern
  const yearMatch = password.match(/(?:19[5-9]\d|20[0-3]\d)/);
  if (yearMatch) {
    alerts.push({
      id: 'date-year',
      severity: 'warn',
      category: 'Predictable Year / Date',
      title: `Calendar year pattern detected ("${yearMatch[0]}")`,
      detail:
        'Appending recent years or birth years is one of the most predictable human password habits.',
      penaltyBits: 10,
    });
  }

  // 6. Repeated characters or ASCII sequential runs (e.g., "aaa", "abcd")
  const repeatMatch = password.match(/(.)\1{2,}/);
  let hasAlphaSeq = false;
  for (let i = 0; i <= lower.length - 4; i++) {
    const c0 = lower.charCodeAt(i);
    const c1 = lower.charCodeAt(i + 1);
    const c2 = lower.charCodeAt(i + 2);
    const c3 = lower.charCodeAt(i + 3);
    if (
      (c1 === c0 + 1 && c2 === c1 + 1 && c3 === c2 + 1) ||
      (c1 === c0 - 1 && c2 === c1 - 1 && c3 === c2 - 1)
    ) {
      hasAlphaSeq = true;
      break;
    }
  }

  if (repeatMatch || hasAlphaSeq) {
    alerts.push({
      id: 'sequence-repeat',
      severity: 'warn',
      category: 'Repetition / Sequence',
      title: repeatMatch
        ? `Repeated character run ("${repeatMatch[0]}")`
        : 'Sequential alphabetical or numeric run detected',
      detail:
        'Repeated characters and ascending/descending runs reduce Shannon entropy and make passwords easier to guess.',
      penaltyBits: 12,
    });
  }

  const totalPenalty = alerts.reduce((sum, a) => sum + a.penaltyBits, 0);
  const shannonFloor = shannonBitsPerChar * length;
  const baseEffective =
    length === 0 ? 0 : Math.min(rawEntropyBits, Math.max(shannonFloor * 1.35, rawEntropyBits * 0.6));
  const effectiveEntropyBits =
    length === 0 ? 0 : Math.max(4, Number((baseEffective - totalPenalty).toFixed(1)));

  // Crack time models:
  // Fast unsalted GPU cluster: 100 billion guesses/sec (1e11)
  // Hardened Argon2id/scrypt KDF: 50,000 guesses/sec (5e4)
  const searchSpaceHalf = length === 0 ? 0 : Math.pow(2, Math.max(0, effectiveEntropyBits - 1));
  const gpuCrackTime =
    breachCount > 0
      ? 'Instant (In Breach Corpus)'
      : length === 0
      ? '—'
      : formatDurationFromSeconds(searchSpaceHalf / 1e11);
  const argon2CrackTime =
    breachCount > 0
      ? 'Instant (Credential Stuffing)'
      : length === 0
      ? '—'
      : formatDurationFromSeconds(searchSpaceHalf / 5e4);

  let score = 0;
  if (length > 0) {
    // 95 bits of effective entropy maps to 100/100
    score = Math.round(Math.max(0, Math.min(100, (effectiveEntropyBits / 92) * 100)));
    if (breachCount > 0) {
      score = Math.min(score, 15);
    }
  }

  let grade: PasswordStrengthGrade = 'Critical';
  if (breachCount > 0) {
    grade = 'Compromised';
  } else if (score >= 85) {
    grade = 'Fortress';
  } else if (score >= 68) {
    grade = 'Strong';
  } else if (score >= 45) {
    grade = 'Moderate';
  } else if (score >= 25) {
    grade = 'Weak';
  } else {
    grade = 'Critical';
  }

  const coachingTips: string[] = [];
  if (breachCount > 0) {
    coachingTips.push(
      'Replace this password immediately on every site where it is reused—it already appears in public credential dumps.'
    );
  }
  if (length < 16) {
    coachingTips.push(
      'Increase length to at least 16 characters or use a 5-word CSPRNG Diceware passphrase.'
    );
  }
  if (!hasUpper || !hasLower || !hasDigits || !hasSymbols) {
    coachingTips.push(
      'Combine uppercase, lowercase, numbers, and non-alphanumeric symbols without predictable substitutions.'
    );
  }
  if (alerts.some((a) => a.id === 'dictionary-leet' || a.id === 'keyboard-walk')) {
    coachingTips.push(
      'Avoid dictionary words, leetspeak swaps, and keyboard patterns; rely on cryptographically random generation.'
    );
  }
  if (coachingTips.length === 0 && length > 0) {
    coachingTips.push(
      'Strong entropy profile. Store uniquely in a zero-knowledge password manager and pair with hardware/TOTP MFA.'
    );
  }

  return {
    length,
    hasLower,
    hasUpper,
    hasDigits,
    hasSymbols,
    uniqueChars,
    poolSize,
    rawEntropyBits: Number(rawEntropyBits.toFixed(1)),
    effectiveEntropyBits,
    shannonBitsPerChar: Number(shannonBitsPerChar.toFixed(2)),
    gpuCrackTime,
    argon2CrackTime,
    score,
    grade,
    alerts,
    coachingTips,
  };
}

// ============================================================================
// Unbiased CSPRNG Password & Diceware Passphrase Generators
// ============================================================================

function randomIntUnbiased(maxExclusive: number): number {
  if (maxExclusive <= 1) return 0;
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % maxExclusive);
  const buf = new Uint32Array(1);
  let val = 0;
  do {
    globalThis.crypto.getRandomValues(buf);
    val = buf[0];
  } while (val > limit);
  return val % maxExclusive;
}

export interface GeneratorOptions {
  length: number;
  includeUpper: boolean;
  includeLower: boolean;
  includeDigits: boolean;
  includeSymbols: boolean;
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}~?';

export function generateCsprngPassword(options: GeneratorOptions): string {
  const safeLen = Math.max(8, Math.min(64, Math.floor(options.length)));
  const buckets: string[] = [];
  if (options.includeUpper) buckets.push(UPPER);
  if (options.includeLower) buckets.push(LOWER);
  if (options.includeDigits) buckets.push(DIGITS);
  if (options.includeSymbols) buckets.push(SYMBOLS);
  if (buckets.length === 0) {
    buckets.push(LOWER, UPPER, DIGITS);
  }

  const allChars = buckets.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each enabled class
  for (const bucket of buckets) {
    if (chars.length < safeLen) {
      chars.push(bucket[randomIntUnbiased(bucket.length)]);
    }
  }
  while (chars.length < safeLen) {
    chars.push(allChars[randomIntUnbiased(allChars.length)]);
  }

  // Fisher-Yates unbiased shuffle via CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIntUnbiased(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function generateDicewarePassphrase(wordCount = 5): string {
  const words: string[] = [];
  const count = Math.max(4, Math.min(8, wordCount));
  for (let i = 0; i < count; i++) {
    const raw = DICEWARE_WORDS[randomIntUnbiased(DICEWARE_WORDS.length)];
    words.push(raw.charAt(0).toUpperCase() + raw.slice(1));
  }
  const suffixNum = 10 + randomIntUnbiased(90);
  return `${words.join('-')}-${suffixNum}`;
}

export function generateFortifiedSuggestions(): FortifiedSuggestion[] {
  const vaultKey = generateCsprngPassword({
    length: 20,
    includeUpper: true,
    includeLower: true,
    includeDigits: true,
    includeSymbols: true,
  });

  const passphrase = generateDicewarePassphrase(5);

  const enterpriseToken = generateCsprngPassword({
    length: 28,
    includeUpper: true,
    includeLower: true,
    includeDigits: true,
    includeSymbols: false,
  });

  return [
    {
      id: 'vault-key',
      label: 'Hardened Vault Key (20-Char CSPRNG)',
      strategy: 'Mixed-class unbiased rejection sampling',
      value: vaultKey,
      entropyBits: Math.round(20 * Math.log2(UPPER.length + LOWER.length + DIGITS.length + SYMBOLS.length)),
    },
    {
      id: 'diceware-passphrase',
      label: 'Memorable Diceware Passphrase',
      strategy: '5 random EFF-style words + CSPRNG suffix',
      value: passphrase,
      entropyBits: Math.round(5 * Math.log2(DICEWARE_WORDS.length) + Math.log2(90)),
    },
    {
      id: 'enterprise-token',
      label: 'Enterprise Secret Token (28-Char)',
      strategy: 'Alphanumeric high-entropy key without punctuation',
      value: enterpriseToken,
      entropyBits: Math.round(28 * Math.log2(UPPER.length + LOWER.length + DIGITS.length)),
    },
  ];
}
