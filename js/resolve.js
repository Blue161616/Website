// DNS-over-HTTPS resolver — the browser replacement for dnspython
// (domainexp/discovery/resolve.py). A/AAAA resolution, plus CNAME for
// dangling-alias detection. Best-effort: every failure yields an empty result,
// never an exception, matching the Python module's contract.
//
// Pure helpers (answersOfType, cnameFrom) are separated from the network so the
// parsing is unit-tested without a live DNS call.

// DoH providers, tried in order. Both send permissive CORS headers and return
// the same JSON shape. Cloudflare needs the application/dns-json Accept header;
// Google's /resolve does not.
const PROVIDERS = [
  { url: "https://cloudflare-dns.com/dns-query", headers: { accept: "application/dns-json" } },
  { url: "https://dns.google/resolve", headers: {} },
];

// DNS record type codes as they appear in a DoH JSON answer.
const TYPE = { A: 1, AAAA: 28, CNAME: 5 };

/** Data values of a given record type from a DoH JSON response (trimmed, non-empty). */
export function answersOfType(json, type) {
  const code = TYPE[type];
  const answers = (json && json.Answer) || [];
  return answers
    .filter((a) => a.type === code)
    .map((a) => String(a.data || "").trim())
    .filter(Boolean);
}

/** The first CNAME target (trailing dot removed), or "" when the name is not an alias. */
export function cnameFrom(json) {
  const target = answersOfType(json, "CNAME")[0];
  return target ? target.replace(/\.$/, "") : "";
}

// One DoH query, falling back across providers. Returns the parsed JSON or null.
// fetchImpl is injectable so tests can run without the network.
async function query(host, type, { fetchImpl = fetch } = {}) {
  for (const p of PROVIDERS) {
    try {
      const url = `${p.url}?name=${encodeURIComponent(host)}&type=${type}`;
      const resp = await fetchImpl(url, { headers: p.headers });
      if (!resp.ok) continue;
      return await resp.json();
    } catch {
      // try the next provider
    }
  }
  return null;
}

/** Resolve A and AAAA records to a sorted, de-duplicated list of IP strings. */
export async function resolveHost(host, opts = {}) {
  if (!host) return [];
  const ips = new Set();
  for (const type of ["A", "AAAA"]) {
    const json = await query(host, type, opts);
    if (json) for (const ip of answersOfType(json, type)) ips.add(ip);
  }
  return [...ips].sort();
}

/**
 * CNAME target for a host — used only for names with no A/AAAA answer, to spot
 * dangling aliases (a CNAME to a target that no longer resolves, a takeover
 * risk). Returns "" when the name is not an alias or the lookup failed.
 */
export async function cnameTarget(host, opts = {}) {
  if (!host) return "";
  const json = await query(host, "CNAME", opts);
  return json ? cnameFrom(json) : "";
}
