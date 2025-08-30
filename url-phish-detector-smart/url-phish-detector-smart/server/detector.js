// Detector: deceptive subdomains, homoglyphs, lookalike, entropy, suspicious words
const { parse } = require('tldts');
const punycode = require('punycode/');
const validUrl = require('valid-url');

// small brand list for demo - expand as needed
const KNOWN_BRANDS = ['google','facebook','paypal','amazon','apple','microsoft','github','netflix','whatsapp','instagram','twitter','hdfcbank','icici','sbi','axisbank','flipkart','bank','mybank'];

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  const len = str.length;
  let H = 0;
  for (const ch in freq) {
    const p = freq[ch] / len;
    H -= p * Math.log2(p);
  }
  return H;
}

function levenshtein(a, b) {
  a = a.toLowerCase(); b = b.toLowerCase();
  const m = Array.from({length: a.length + 1}, () => Array(b.length + 1).fill(0));
  for (let i=0;i<=a.length;i++) m[i][0] = i;
  for (let j=0;j<=b.length;j++) m[0][j] = j;
  for (let i=1;i<=a.length;i++) {
    for (let j=1;j<=b.length;j++) {
      const cost = a[i-1] === b[j-1] ? 0 : 1;
      m[i][j] = Math.min(
        m[i-1][j] + 1,
        m[i][j-1] + 1,
        m[i-1][j-1] + cost
      );
    }
  }
  return m[a.length][b.length];
}

function normalizeHomoglyphs(s) {
  return s.toLowerCase()
    .replace(/0/g,'o')
    .replace(/1/g,'l')
    .replace(/3/g,'e')
    .replace(/5/g,'s')
    .replace(/7/g,'t')
    .replace(/@/g,'a')
    .replace(/\brn\b/g,'m')
    .replace(/vv/g,'w');
}

function containsSuspiciousWords(url) {
  const arr = ['secure','account','webscr','login','signin','bank','confirm','update','verify','pay','reset','password','token','otp'];
  const lower = url.toLowerCase();
  return arr.filter(w => lower.includes(w));
}

function isShortener(h) {
  return /(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|tiny\.cc|rb\.gy|rebrand\.ly)/i.test(h);
}

function highlightSuspicious(url, features) {
  // basic highlights: wrap suspicious tokens in <mark class="sus">...</mark>
  let out = url;
  const tokens = new Set();
  if (features.suspiciousWords) features.suspiciousWords.forEach(t => tokens.add(t));
  if (features.brandInSub) tokens.add(features.brandInSub);
  if (features.brandMismatch) tokens.add(features.brandInSub);
  // also highlight suspicious path segments
  ['login','signin','verify','confirm','password','token','secure'].forEach(t => tokens.add(t));
  // sort longer tokens first to avoid partial overlaps
  const sorted = Array.from(tokens).filter(Boolean).sort((a,b)=>b.length-a.length);
  for (const t of sorted) {
    try {
      const re = new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'), 'ig');
      out = out.replace(re, m => `<mark class="sus">${m}</mark>`);
    } catch(e) {}
  }
  return out;
}

function extract(url) {
  try {
    const u = new URL(url);
    const parsed = parse(url);
    const hostname = u.hostname;
    const registrable = parsed.domain || hostname;
    const subdomain = parsed.subdomain || '';
    const publicSuffix = parsed.publicSuffix || '';
    const path = u.pathname || '';
    const query = u.search || '';

    const hostEntropy = shannonEntropy(hostname.replace(/\./g,''));
    const suspiciousWords = containsSuspiciousWords(url);
    const brandInSub = KNOWN_BRANDS.find(b => subdomain.toLowerCase().includes(b)) || null;
    const brandMismatch = brandInSub && !registrable.toLowerCase().startsWith(brandInSub);
    const domainRoot = registrable.split('.')[0];
    const normalized = normalizeHomoglyphs(domainRoot);
    const lookalike = KNOWN_BRANDS.find(b => {
      const lev = levenshtein(normalized, b);
      return lev > 0 && lev <= 2;
    }) || null;

    const hasPuny = hostname.toLowerCase().includes('xn--');
    const mixed = /[^\x00-\x7F]/.test(hostname);
    const short = isShortener(hostname);
    const at = url.includes('@');
    const enc = /(%2f|%00|%3a|%40|%5c|%2e%2e)/i.test(url);
    const doubleSlash = (url.indexOf('//', url.indexOf('//')+2) !== -1);
    const port = u.port !== '';

    return {
      valid: true,
      url, hostname, registrable, subdomain, publicSuffix, path, query,
      hostEntropy: Number(hostEntropy.toFixed(2)),
      suspiciousWords, brandInSub, brandMismatch, lookalike, hasPuny, mixed, short, at, enc, doubleSlash, port
    };
  } catch(e) {
    return { valid:false };
  }
}

function score(feat) {
  if (!feat.valid) return { score:100, verdict:'invalid', triggers:[] };
  let s = 0; const triggers = [];
  function add(p, reason){ s+=p; triggers.push({points:p, reason}); }

  if (feat.brandMismatch) {
    add(80, `Brand '${feat.brandInSub}' appears in subdomain but domain is ${feat.registrable}`);
  }
  if (feat.lookalike) add(40, `Domain root looks like known brand: ${feat.lookalike}`);
  if (feat.hasPuny) add(30, 'Punycode/IDN present');
  if (feat.mixed) add(24, 'Mixed/unicode scripts in hostname');
  if (feat.short) add(18, 'Known URL shortener');
  if (feat.at) add(18, 'Contains @ symbol');
  if (feat.enc) add(12, 'Encoded suspicious characters');
  if (feat.doubleSlash) add(10, 'Extra // in path');
  if (feat.hostEntropy >= 3.7) add(12, 'High hostname entropy');
  if (feat.suspiciousWords && feat.suspiciousWords.length) add(Math.min(30, 6*feat.suspiciousWords.length), 'Suspicious keywords in URL');
  if (feat.port) add(6, 'Non-standard port');

  if (s>100) s=100;
  let verdict='legitimate';
  if (s>=60) verdict='phishing';
  else if (s>=30) verdict='suspicious';
  return { score:s, verdict, triggers };
}

function run(url) {
  // normalize url for parsing (but keep original)
  const norm = url;
  const features = extract(norm);
  const result = score(features);
  features.highlighted = highlightSuspicious(url, features);
  return { features, result };
}

module.exports = { run };
