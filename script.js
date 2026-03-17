// ─── Common passwords (100+) ──────────────────────────────────────────────────
const COMMON_PASSWORDS = new Set([
  '123456','123456789','12345678','12345','1234567','1234567890',
  'password','password1','password123','passw0rd','p@ssword','p@ssw0rd',
  'qwerty','qwerty123','qwertyuiop','qwert','asdfgh','asdfghjkl',
  'zxcvbn','zxcvbnm','abc123','abcdef','abcd1234',
  'letmein','login','welcome','admin','admin123','administrator',
  'monkey','dragon','master','sunshine','princess','superman',
  'shadow','michael','football','baseball','soccer','hockey',
  'iloveyou','loveme','lovely','love123','batman','spiderman',
  'trustno1','hello','hello123','test','test123','guest','guest123',
  'access','access123','root','toor','pass','pass123','passpass',
  'changeme','default','secret','secret123','temp','temp123',
  '111111','222222','333333','444444','555555','666666',
  '777777','888888','999999','000000','112233','121212',
  '123123','123321','654321','987654','987654321','11111111',
  '1q2w3e','1q2w3e4r','1qaz2wsx','2wsx3edc','qazwsx','qazwsxedc',
  'mustang','ferrari','porsche','corvette','harley',
  'dallas','jordan','hunter','ranger','buster','tigger',
  'pepper','cookie','cheese','butter','coffee','summer',
  'winter','spring','autumn','matrix','starwars','pokemon',
  'minecraft','roblox','fortnite','gaming','hacker','cyber',
]);

// ─── Keyboard walk sequences ──────────────────────────────────────────────────
const KEYBOARD_WALKS = [
  'qwerty','qwertyuiop','asdfgh','asdfghjkl','zxcvbn','zxcvbnm',
  '1qaz','2wsx','3edc','4rfv','5tgb','6yhn','7ujm',
  'qazwsx','qazwsxedc','1q2w3e4r','1q2w3e4r5t',
];

// ─── Pattern detectors ────────────────────────────────────────────────────────

/** True if password is in the common list */
function isCommonPassword(p) {
  return COMMON_PASSWORDS.has(p.toLowerCase());
}

/** True if password contains a keyboard walk (e.g. qwerty, asdf) */
function hasKeyboardWalk(p) {
  const lower = p.toLowerCase();
  return KEYBOARD_WALKS.some((walk) => lower.includes(walk));
}

/** True if password is a common word with numbers/symbols appended (password1, qwerty!) */
function hasCommonBase(p) {
  const stripped = p.toLowerCase().replace(/[^a-z]/g, '');
  const commonBases = [
    'password','qwerty','letmein','welcome','monkey','dragon',
    'master','sunshine','princess','superman','shadow','football',
    'baseball','iloveyou','admin','login','hello','access','secret',
  ];
  return commonBases.some((base) => stripped === base || stripped.startsWith(base));
}

/** True if password has 3+ repeated characters in a row (aaa, 111) */
function hasRepeatedChars(p) {
  return /(.)\1{2,}/.test(p);
}

/** True if password is a sequential number run (123456, 987654) */
function hasSequentialNumbers(p) {
  const digits = p.replace(/\D/g, '');
  if (digits.length < 4) return false;
  let asc = 0, desc = 0;
  for (let i = 1; i < digits.length; i++) {
    const diff = digits.charCodeAt(i) - digits.charCodeAt(i - 1);
    if (diff === 1)  asc++;
    if (diff === -1) desc++;
  }
  return asc >= 3 || desc >= 3;
}

/** True if password is a sequential letter run (abcdef, zyxwvu) */
function hasSequentialLetters(p) {
  const letters = p.toLowerCase().replace(/[^a-z]/g, '');
  if (letters.length < 4) return false;
  let asc = 0, desc = 0;
  for (let i = 1; i < letters.length; i++) {
    const diff = letters.charCodeAt(i) - letters.charCodeAt(i - 1);
    if (diff === 1)  asc++;
    if (diff === -1) desc++;
  }
  return asc >= 3 || desc >= 3;
}

/** Collect all active pattern warnings as { id, label } */
function detectPatterns(password) {
  const warnings = [];
  if (isCommonPassword(password))      warnings.push({ id: 'common',     label: 'Extremely common password' });
  if (hasKeyboardWalk(password))       warnings.push({ id: 'keyboard',   label: 'Keyboard walk pattern detected' });
  if (hasCommonBase(password))         warnings.push({ id: 'base',       label: 'Based on a common word' });
  if (hasRepeatedChars(password))      warnings.push({ id: 'repeated',   label: 'Repeated characters detected' });
  if (hasSequentialNumbers(password))  warnings.push({ id: 'seqnum',     label: 'Sequential numbers detected' });
  if (hasSequentialLetters(password))  warnings.push({ id: 'seqlet',     label: 'Sequential letters detected' });
  return warnings;
}

// ─── Criteria checkers ────────────────────────────────────────────────────────
const criteria = {
  length:  (p) => p.length >= 8,
  upper:   (p) => /[A-Z]/.test(p),
  lower:   (p) => /[a-z]/.test(p),
  number:  (p) => /[0-9]/.test(p),
  special: (p) => /[^A-Za-z0-9]/.test(p),
};

// ─── Entropy core ─────────────────────────────────────────────────────────────
/**
 * Returns the effective charset size based on which character classes are used.
 * This is the pool size (C) in H = L * log2(C).
 */
function getCharsetSize(password) {
  let size = 0;
  if (/[a-z]/.test(password))      size += 26;
  if (/[A-Z]/.test(password))      size += 26;
  if (/[0-9]/.test(password))      size += 10;
  if (/[^A-Za-z0-9]/.test(password)) size += 32;
  return size || 10;
}

/**
 * Pattern penalty in bits — each detected weakness reduces effective entropy.
 * Values are calibrated so a single keyboard walk or common base costs ~10 bits,
 * which is roughly equivalent to losing 1.5 characters of random lowercase.
 */
const PATTERN_PENALTY_BITS = {
  common:   40, // effectively known to attacker — near-zero entropy
  keyboard: 12,
  base:     14,
  repeated: 8,
  seqnum:   10,
  seqlet:   10,
};

/**
 * Shannon entropy in bits: H = L * log2(C)
 * Then subtract penalty bits for detected weak patterns.
 * Result is clamped to [0, ∞).
 */
function calcEntropy(password) {
  if (!password) return 0;
  const C = getCharsetSize(password);
  const rawBits = password.length * Math.log2(C);

  const patterns = detectPatterns(password);
  const penalty  = patterns.reduce((sum, w) => sum + (PATTERN_PENALTY_BITS[w.id] || 8), 0);

  return Math.max(0, rawBits - penalty);
}

/**
 * Map entropy (bits) → 0–100 score for the progress bar.
 *   < 28 bits   → very weak
 *   28–35 bits  → weak
 *   36–59 bits  → medium
 *   60–99 bits  → strong
 *   ≥ 100 bits  → unbreakable (always 100%)
 */
function entropyToScore(bits) {
  if (bits <= 0)   return 0;
  if (bits < 28)   return (bits / 28) * 20;
  if (bits < 36)   return 20 + ((bits - 28) / 8) * 15;
  if (bits < 60)   return 35 + ((bits - 36) / 24) * 40;
  if (bits < 100)  return 75 + ((bits - 60) / 40) * 24;
  return 100;
}

// ─── Strength level (entropy-driven) ─────────────────────────────────────────
function getStrengthLevel(entropy, password) {
  if (!password) return null;
  if (isCommonPassword(password)) return 'weak';
  if (entropy < 36)  return 'weak';
  if (entropy < 60)  return 'medium';
  if (entropy < 100) return 'strong';
  return 'unbreakable';
}

// ─── Score for bar width (0–100) ─────────────────────────────────────────────
function scorePassword(password) {
  return entropyToScore(calcEntropy(password));
}

// ─── Bar width (just uses score directly now) ─────────────────────────────────
function getBarWidth(password) {
  if (!password) return 0;
  return scorePassword(password);
}

// ─── Crack time from entropy ──────────────────────────────────────────────────
/**
 * Combinations = 2^H (entropy already accounts for charset + length + penalties).
 * Attack rate: 1e10 guesses/sec (modern GPU, bcrypt would be far lower but
 * we assume worst-case fast hash like MD5/NTLM for conservative estimates).
 */
function estimateCrackTime(password) {
  if (!password) return '';
  const bits = calcEntropy(password);

  if (bits <= 0) return 'Crack time: instantly (known password)';

  // 2^bits / guesses_per_second  — use log math to avoid Infinity
  // seconds = 2^bits / 1e10  →  log2(seconds) = bits - log2(1e10)
  const log2GuessSec = Math.log2(1e10); // ≈ 33.22
  const log2Seconds  = bits - log2GuessSec;

  // Convert back for display
  const seconds = Math.pow(2, log2Seconds);

  const fmt = (n, unit) => `Crack time: ~${n.toLocaleString()} ${unit}`;

  if (seconds < 1)           return 'Crack time: instantly';
  if (seconds < 60)          return fmt(Math.round(seconds), 'seconds');
  if (seconds < 3600)        return fmt(Math.round(seconds / 60), 'minutes');
  if (seconds < 86400)       return fmt(Math.round(seconds / 3600), 'hours');
  if (seconds < 2592000)     return fmt(Math.round(seconds / 86400), 'days');
  if (seconds < 31536000)    return fmt(Math.round(seconds / 2592000), 'months');
  if (seconds < 3.154e13)    return fmt(Math.round(seconds / 31536000).toLocaleString(), 'years');
  return 'Crack time: centuries+';
}

// ─── Suggestions ──────────────────────────────────────────────────────────────
function getSuggestions(password) {
  const tips = [];
  const patterns = detectPatterns(password);

  patterns.forEach(({ id }) => {
    const map = {
      common:   'Avoid extremely common passwords',
      keyboard: 'Avoid keyboard patterns like "qwerty" or "asdf"',
      base:     'Don\'t use common words as a base — even with numbers appended',
      repeated: 'Avoid repeating the same character multiple times',
      seqnum:   'Avoid sequential numbers like "1234" or "9876"',
      seqlet:   'Avoid sequential letters like "abcd" or "zyxw"',
    };
    if (map[id]) tips.push(map[id]);
  });

  if (!criteria.length(password))  tips.push('Use at least 8 characters');
  if (!criteria.upper(password))   tips.push('Add uppercase letters (A–Z)');
  if (!criteria.lower(password))   tips.push('Add lowercase letters (a–z)');
  if (!criteria.number(password))  tips.push('Include at least one number');
  if (!criteria.special(password)) tips.push('Add special characters like !@#$%^&*');
  if (password.length > 0 && password.length < 12) tips.push('Aim for 12+ characters for stronger security');

  return tips;
}

// ─── DOM refs ─────────────────────────────────────────────────────────────────
const passwordInput  = document.getElementById('passwordInput');
const toggleBtn      = document.getElementById('toggleVisibility');
const eyeIcon        = document.getElementById('eyeIcon');
const strengthBar    = document.getElementById('strengthBar');
const strengthLabel  = document.getElementById('strengthLabel');
const entropyBadge   = document.getElementById('entropyBadge');
const crackTimeEl    = document.getElementById('crackTime');
const suggestionsEl  = document.getElementById('suggestions');
const warningBadges  = document.getElementById('warningBadges');
const meterSegments  = document.getElementById('meterSegments');
const segments       = Array.from(meterSegments.querySelectorAll('.seg'));

const criterionEls = {
  length:  document.getElementById('crit-length'),
  upper:   document.getElementById('crit-upper'),
  lower:   document.getElementById('crit-lower'),
  number:  document.getElementById('crit-number'),
  special: document.getElementById('crit-special'),
};

// ─── Animate meter segments ───────────────────────────────────────────────────
/**
 * Lights up `count` segments (1–5) with the given level class.
 * Each newly-activated segment gets a staggered shimmer delay.
 */
// Track pending timers so we can cancel stale ones before each update
let meterTimers = [];

function animateMeter(count, level) {
  // Cancel any in-flight stagger timers from previous call
  meterTimers.forEach(clearTimeout);
  meterTimers = [];

  segments.forEach((seg, i) => {
    // Synchronously clear ALL level classes including unbreakable
    seg.classList.remove('active', 'weak', 'medium', 'strong', 'unbreakable');

    if (i < count) {
      const id = setTimeout(() => {
        seg.classList.add('active', level);
      }, i * 55);
      meterTimers.push(id);
    }
  });
}

/**
 * Map 0–100 bar score → 0–5 lit segments.
 * Keeps at least 1 segment lit once the user starts typing.
 */
function scoreToSegments(score, password) {
  if (!password) return 0;
  if (score <= 0) return 1;
  return Math.min(5, Math.max(1, Math.ceil((score / 100) * 5)));
}

// ─── Update UI ────────────────────────────────────────────────────────────────
let lastLevel = null;

function updateUI(password) {
  const entropy  = calcEntropy(password);
  const barScore = password ? entropyToScore(entropy) : 0;
  const level    = getStrengthLevel(entropy, password);
  const tips     = password ? getSuggestions(password) : [];
  const patterns = password ? detectPatterns(password) : [];

  // Segmented meter
  const segCount = scoreToSegments(barScore, password);
  animateMeter(segCount, level || 'weak');

  // Strength label + entropy badge
  const labelMap = {
    weak:        ['Weak',        'label-weak'],
    medium:      ['Medium',      'label-medium'],
    strong:      ['Strong',      'label-strong'],
    unbreakable: ['Unbreakable', 'label-unbreakable'],
  };
  if (level) {
    const [text, cls] = labelMap[level];
    strengthLabel.textContent = text;
    strengthLabel.className   = `strength-label ${cls}`;
    entropyBadge.textContent  = `${Math.round(entropy)} bits`;
    entropyBadge.style.color  = '';
    if (level !== lastLevel) {
      strengthLabel.classList.remove('pulse');
      void strengthLabel.offsetWidth;
      strengthLabel.classList.add('pulse');
    }
  } else {
    strengthLabel.textContent = 'Waiting for input';
    strengthLabel.className   = 'strength-label';
    entropyBadge.textContent  = '— bits';
  }
  lastLevel = level;

  // Crack time
  crackTimeEl.textContent = password ? estimateCrackTime(password) : '';

  // Warning badges
  warningBadges.innerHTML = patterns
    .map((w) => `<span class="badge">${w.label}</span>`)
    .join('');

  // Suggestions
  suggestionsEl.innerHTML = tips
    .map((t) => `<li>${t}</li>`)
    .join('');

  // Criteria indicators
  Object.entries(criteria).forEach(([key, fn]) => {
    criterionEls[key].classList.toggle('met', fn(password));
  });
}

// ─── Events ───────────────────────────────────────────────────────────────────
passwordInput.addEventListener('input', () => updateUI(passwordInput.value));

toggleBtn.addEventListener('click', () => {
  const isPassword = passwordInput.type === 'password';
  passwordInput.type      = isPassword ? 'text' : 'password';
  eyeIcon.textContent     = isPassword ? '🙈' : '👁';
});

updateUI('');
