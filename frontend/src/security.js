const SCAN_RULES = [
  { type: 'Payment card', regex: /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, severity: 'Critical', tip: 'Remove payment details immediately. Contact the issuer if the number was public.' },
  { type: 'Aadhaar-like number', regex: /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g, severity: 'Critical', tip: 'Mask the identifier and share it only through an official, trusted channel.' },
  { type: 'PAN-like identifier', regex: /\b[A-Z]{5}\d{4}[A-Z]\b/g, severity: 'High', tip: 'Treat tax identifiers as sensitive. Remove them from public or broadly shared files.' },
  { type: 'Email address', regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, severity: 'Moderate', tip: 'Use an alias for public signups and remove personal addresses from shared documents.' },
  { type: 'Phone number', regex: /(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)/g, severity: 'High', tip: 'Remove personal numbers from public content; use a separate contact number.' },
];

function isPartOfLongerNumber(text, start, end) {
  let left = start;
  let right = end;
  while (left > 0 && /[\s-]/.test(text[left - 1])) left--;
  while (right < text.length && /[\s-]/.test(text[right])) right++;
  return (left > 0 && /\d/.test(text[left - 1])) || (right < text.length && /\d/.test(text[right]));
}

export function luhn(value) {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let digit = Number(digits[digits.length - 1 - i]);
    if (i % 2) { digit *= 2; if (digit > 9) digit -= 9; }
    sum += digit;
  }
  return sum % 10 === 0;
}

export function mask(value) {
  const compact = value.replace(/\s/g, '');
  if (compact.length < 5) return '•'.repeat(compact.length);
  return `${compact.slice(0, 2)}${'•'.repeat(Math.min(12, compact.length - 4))}${compact.slice(-2)}`;
}

export function scanText(text) {
  const matches = [];
  for (const rule of SCAN_RULES) {
    rule.regex.lastIndex = 0;
    for (const match of text.matchAll(rule.regex)) {
      if (rule.type === 'Payment card' && !luhn(match[0])) continue;
      const start = match.index;
      const end = start + match[0].length;
      if (['Aadhaar-like number', 'Phone number'].includes(rule.type) && isPartOfLongerNumber(text, start, end)) continue;
      if (matches.some(item => start < item.end && start + match[0].length > item.start)) continue;
      matches.push({
        type: rule.type,
        severity: rule.severity,
        preview: mask(match[0]),
        tip: rule.tip,
        start,
        end,
        line: text.slice(0, start).split('\n').length,
      });
    }
  }
  return matches.sort((a, b) => a.start - b.start);
}

export function strengthFor(password) {
  if (!password) return { score: 0, label: 'Not assessed', notes: ['Enter a password to get a private, on-device estimate.'] };
  let score = 0;
  const notes = [];
  if (password.length >= 16) score += 3;
  else if (password.length >= 12) score += 2;
  else if (password.length >= 8) score++;
  else notes.push('Aim for at least 12 characters; 16 or more is even better.');
  if (/[a-z]/.test(password)) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/\d/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;
  if (/(.)\1{2,}/.test(password)) { score -= 2; notes.push('Avoid repeated characters.'); }
  if (/password|qwerty|letmein|admin|welcome|123456/i.test(password)) {
    score = 0;
    notes.push('This contains a widely used password pattern.');
  }
  score = Math.max(0, Math.min(6, score));
  if (password.length < 16 && !notes.length) notes.push('Try a longer, unique passphrase. Length is easier to remember than symbol rules.');
  if (!notes.length) notes.push('Good length and variety. Keep it unique and store it in a password manager.');
  return { score, label: score >= 5 ? 'Strong' : score >= 3 ? 'Fair' : 'Needs work', notes };
}

export async function sha1Hex(value) {
  const digest = await globalThis.crypto.subtle.digest('SHA-1', new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
}

export function findBreachCount(body, suffix) {
  if (body.length > 2_000_000 || !/^[A-F0-9]{35}$/i.test(suffix)) {
    throw new Error('Invalid breach range response');
  }
  let count = 0;
  let found = false;
  for (const line of body.split(/\r?\n/)) {
    if (!line) continue;
    const parts = /^([A-F0-9]{35}):(\d+)$/i.exec(line);
    if (!parts) throw new Error('Invalid breach range response');
    const occurrences = Number(parts[2]);
    if (!Number.isSafeInteger(occurrences)) throw new Error('Invalid breach range response');
    if (parts[1].toUpperCase() === suffix.toUpperCase()) {
      if (found) throw new Error('Invalid breach range response');
      count = occurrences;
      found = true;
    }
  }
  if (!body.trim()) throw new Error('Empty breach range response');
  return count;
}

export function makeMaskedReport(findings, exposureScore, createdAt = new Date().toISOString()) {
  return {
    product: 'Data Defender',
    createdAt,
    privacyNote: 'Analysis ran locally in your browser. This report contains masked findings only.',
    exposureScore,
    findings: findings.map(({ type, severity, preview, line }) => ({ type, severity, preview, line })),
  };
}
