// Offline hoster / CDN classification — the browser port of domainexp/asn.py.
// A curated, deliberately small set of well-known CDN/cloud ranges, plus an
// owner-string fallback. No network calls: classification is pure CIDR
// membership (IPv4 and IPv6, via BigInt) and substring matching.
//
// Honest-by-design: this says who *hosts* an IP (the network owner), never that
// the tenant owns it. An address outside the set is unclassified, never guessed.

// (cidr, provider, is_cdn). Published, well-known ranges — a subset, kept in
// step with domainexp/asn.py.
const RANGES = [
  // Cloudflare
  ["104.16.0.0/13", "Cloudflare", true],
  ["172.64.0.0/13", "Cloudflare", true],
  ["173.245.48.0/20", "Cloudflare", true],
  ["103.21.244.0/22", "Cloudflare", true],
  ["131.0.72.0/22", "Cloudflare", true],
  ["2606:4700::/32", "Cloudflare", true],
  // Fastly
  ["151.101.0.0/16", "Fastly", true],
  ["199.232.0.0/16", "Fastly", true],
  // Akamai
  ["23.32.0.0/11", "Akamai", true],
  ["23.192.0.0/11", "Akamai", true],
  ["104.64.0.0/10", "Akamai", true],
  ["184.24.0.0/13", "Akamai", true],
  // Amazon CloudFront (edge)
  ["13.32.0.0/15", "Amazon CloudFront", true],
  ["13.224.0.0/14", "Amazon CloudFront", true],
  ["52.84.0.0/15", "Amazon CloudFront", true],
  ["143.204.0.0/16", "Amazon CloudFront", true],
  // Google
  ["142.250.0.0/15", "Google", true],
  ["172.217.0.0/16", "Google", true],
  ["216.58.192.0/19", "Google", true],
  ["34.96.0.0/20", "Google Cloud", true],
  // Microsoft Azure Front Door / CDN (a small, well-known slice)
  ["13.107.42.0/23", "Azure Front Door", true],
  ["13.107.21.0/24", "Azure Front Door", true],
  ["150.171.0.0/16", "Microsoft", true],
  // GitHub Pages
  ["185.199.108.0/22", "GitHub Pages", true],
  // Common PaaS / hosting
  ["76.76.21.0/24", "Vercel", false],
  ["75.2.60.0/24", "AWS (Netlify/ELB)", false],
  ["99.83.190.0/24", "AWS Global Accelerator", false],
];

// ── IP / CIDR primitives (BigInt, both families) ────────────────────────────

/** Parse an IPv4 or IPv6 address to { version, value } (BigInt), or null. */
export function parseIp(ip) {
  if (typeof ip !== "string") return null;
  const s = ip.trim();
  if (!s) return null;
  return s.includes(":") ? _parseV6(s) : _parseV4(s);
}

function _parseV4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return { version: 4, value };
}

function _parseV6(ip) {
  // Embedded IPv4 (e.g. ::ffff:1.2.3.4) is not handled — such an address simply
  // stays unclassified (honest unknown), never mis-matched. The curated ranges
  // and real DoH answers are pure-hex v6.
  if ((ip.match(/::/g) || []).length > 1) return null;
  let head, tail;
  if (ip.includes("::")) {
    const [h, t] = ip.split("::");
    head = h ? h.split(":") : [];
    tail = t ? t.split(":") : [];
  } else {
    head = ip.split(":");
    tail = [];
    if (head.length !== 8) return null;
  }
  const missing = 8 - head.length - tail.length;
  if (missing < 0) return null;
  const groups = [...head, ...Array(missing).fill("0"), ...tail];
  if (groups.length !== 8) return null;
  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return { version: 6, value };
}

/** Parse a CIDR to a comparable net object, or null. Host bits are tolerated
 * (equivalent to Python's strict=False): membership masks them off. */
export function parseCidr(cidr) {
  if (typeof cidr !== "string" || !cidr.includes("/")) return null;
  const slash = cidr.indexOf("/");
  const base = parseIp(cidr.slice(0, slash));
  if (!base) return null;
  const prefix = Number(cidr.slice(slash + 1));
  const bits = base.version === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return null;
  return { version: base.version, value: base.value, prefix, bits };
}

function _inCidr(addr, net) {
  if (addr.version !== net.version) return false;
  const shift = BigInt(net.bits - net.prefix);
  return (addr.value >> shift) === (net.value >> shift);
}

/** True when an IP string falls inside a parsed net (from parseCidr). */
export function ipInNet(ip, net) {
  const addr = parseIp(ip);
  return addr && net ? _inCidr(addr, net) : false;
}

const NETWORKS = RANGES
  .map(([cidr, provider, isCdn]) => ({ net: parseCidr(cidr), provider, isCdn }))
  .filter((x) => x.net);

// ── Public API ──────────────────────────────────────────────────────────────

/**
 * Classify an IP against the curated hoster/CDN ranges.
 * Returns { provider, isCdn }; provider is null when nothing matched (or the
 * input is not an IP) — never a guess.
 */
export function classifyIp(ip) {
  const addr = parseIp(ip);
  if (!addr) return { provider: null, isCdn: false };
  for (const { net, provider, isCdn } of NETWORKS) {
    if (_inCidr(addr, net)) return { provider, isCdn };
  }
  return { provider: null, isCdn: false };
}

// Owner/ASN substring → provider name, used when no curated CIDR matched. Order
// matters — more specific markers first. Kept in step with domainexp/asn.py.
const OWNER_MARKERS = [
  ["azure", "Microsoft Azure"],
  ["microsoft", "Microsoft"],
  ["msn-as", "Microsoft"],
  ["amazon", "Amazon AWS"],
  ["aws", "Amazon AWS"],
  ["google", "Google Cloud"],
  ["cloudflare", "Cloudflare"],
  ["akamai", "Akamai"],
  ["fastly", "Fastly"],
  ["digitalocean", "DigitalOcean"],
  ["digital ocean", "DigitalOcean"],
  ["oracle", "Oracle Cloud"],
  ["alibaba", "Alibaba Cloud"],
  ["tencent", "Tencent Cloud"],
  ["hetzner", "Hetzner"],
  ["ovh", "OVH"],
  ["linode", "Linode"],
  ["github", "GitHub"],
];

/**
 * Best-effort provider name from the network owner/ASN string (no lookup).
 * Says who hosts the IP, not that the tenant owns it. Returns "" when nothing
 * well-known matches.
 */
export function providerFromOwner(asn, org) {
  const hay = `${asn || ""} ${org || ""}`.toLowerCase();
  for (const [marker, name] of OWNER_MARKERS) {
    if (hay.includes(marker)) return name;
  }
  return "";
}
