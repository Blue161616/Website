// The tenant's verified public domains (Microsoft Graph /domains) — the browser
// port of domainexp/sources/domains.py. Populates the scan-target picker when
// signed in. Global Reader carries Domain.Read.All.
//
// The default *.onmicrosoft.com domain is excluded — the picker is for the
// organisation's real, externally-facing domains. A 403 is NOT_AUTHORISED with
// its reason, never an empty pass.

import { SourceStatus, sourceResult } from "./result.js";

export const SOURCE_NAME = "verified_domains";
const GRAPH = "https://graph.microsoft.com/v1.0";

/**
 * Pure filter: Graph domain objects → sorted verified custom domains. Drops
 * unverified domains and the *.onmicrosoft.com tenant default (the "not
 * Microsoft" rule), case-insensitively and de-duplicated.
 */
export function selectVerified(values) {
  const out = new Set();
  for (const d of values || []) {
    const dom = String((d && d.id) || "").toLowerCase().trim();
    if (dom && d.isVerified && !dom.endsWith(".onmicrosoft.com")) out.add(dom);
  }
  return [...out].sort();
}

/** Fetch the verified custom domains. Returns { domains, result }. fetchImpl injectable. */
export async function fetchVerifiedDomains({ token, fetchImpl = fetch } = {}) {
  if (!token) {
    return { domains: [], result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED, { reason: "not signed in" }) };
  }
  let resp;
  try {
    resp = await fetchImpl(`${GRAPH}/domains?$select=id,isVerified,isDefault`,
      { method: "GET", headers: { Authorization: `Bearer ${token}` } });
  } catch (exc) {
    return { domains: [], result: sourceResult(SOURCE_NAME, SourceStatus.ERROR, { reason: String((exc && exc.message) || exc) }) };
  }
  if (resp.status === 403) {
    return { domains: [], result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED, { reason: "Domain.Read.All not consented" }) };
  }
  if (resp.status !== 200) {
    return { domains: [], result: sourceResult(SOURCE_NAME, SourceStatus.ERROR, { reason: `graph returned ${resp.status}` }) };
  }
  const data = await resp.json();
  const domains = selectVerified((data && data.value) || []);
  return { domains, result: sourceResult(SOURCE_NAME, SourceStatus.OK, { count: domains.length }) };
}
