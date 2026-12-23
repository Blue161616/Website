// Entra trusted named locations via Microsoft Graph (delegated Policy.Read.All)
// — the browser port of domainexp/sources/named_locations.py.
//
// Returns the CIDR ranges of every IP named location marked isTrusted, as
// [cidr, displayName] pairs — the exact input classify.js buildTrustedNetworks
// expects. A 401/403 is NOT_AUTHORISED with its reason, never an empty pass.

import { SourceStatus, sourceResult } from "./result.js";

export const SOURCE_NAME = "trusted_named_locations";

const ENDPOINT = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations";

/**
 * Pull [cidr, name] pairs from one page's `value`. Only IP named locations that
 * are trusted contribute; each trusted location yields one pair per CIDR range.
 */
export function parseNamedLocations(data) {
  const out = [];
  for (const loc of (data && data.value) || []) {
    if (!String(loc["@odata.type"] || "").includes("ipNamedLocation")) continue;
    if (!loc.isTrusted) continue;
    const name = loc.displayName || "trusted location";
    for (const rng of loc.ipRanges || []) {
      const cidr = String((rng && rng.cidrAddress) || "").trim();
      if (cidr) out.push([cidr, name]);
    }
  }
  return out;
}

/**
 * Fetch the trusted ranges, following @odata.nextLink. Returns
 * { ranges, result } where ranges is [[cidr, name], ...]. fetchImpl is injectable.
 */
export async function fetchTrustedNamedLocations({ token, fetchImpl = fetch } = {}) {
  if (!token) {
    return { ranges: [], result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED,
      { reason: "no Graph token — not signed in" }) };
  }

  const headers = { Authorization: `Bearer ${token}`, Accept: "application/json" };
  const ranges = [];
  let url = ENDPOINT;
  try {
    while (url) {
      const resp = await fetchImpl(url, { method: "GET", headers });
      if (resp.status === 401 || resp.status === 403) {
        return { ranges: [], result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED,
          { reason: `Policy.Read.All required (HTTP ${resp.status})` }) };
      }
      if (resp.status !== 200) {
        const text = (await resp.text().catch(() => "")).slice(0, 200);
        return { ranges, result: sourceResult(SOURCE_NAME, SourceStatus.ERROR,
          { reason: `HTTP ${resp.status}: ${text}` }) };
      }
      const data = await resp.json();
      ranges.push(...parseNamedLocations(data));
      url = data["@odata.nextLink"] || "";
    }
    return { ranges, result: sourceResult(SOURCE_NAME, SourceStatus.OK, { count: ranges.length }) };
  } catch (exc) {
    return { ranges, result: sourceResult(SOURCE_NAME, SourceStatus.ERROR,
      { reason: String((exc && exc.message) || exc) }) };
  }
}
