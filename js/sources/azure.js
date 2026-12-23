// Azure public IPs via Azure Resource Graph (ARM, delegated token) — the browser
// port of domainexp/sources/azure_ips.py.
//
// Needs the signed-in user to hold Azure RBAC **Reader** on the subscriptions —
// Entra Global Reader grants nothing in Azure RBAC, so a 403 here means "add
// Reader", not "no public IPs". That distinction is kept in the result reason so
// an authorisation gap never reads as an empty (safe) result.

import { SourceStatus, sourceResult } from "./result.js";

export const SOURCE_NAME = "azure_public_ips";

const ENDPOINT =
  "https://management.azure.com/providers/Microsoft.ResourceGraph/resources" +
  "?api-version=2021-03-01";

// Public IP resources, joined to their subscription name and tagged owner so the
// dashboard can show a real owner instead of a subscription GUID.
export const QUERY =
  "Resources " +
  "| where type =~ 'microsoft.network/publicipaddresses' " +
  "| where isnotempty(properties.ipAddress) " +
  "| extend owner = tostring(tags['owner']) " +
  "| join kind=leftouter (ResourceContainers " +
  "| where type =~ 'microsoft.resources/subscriptions' " +
  "| project subscriptionId, subName = name) on subscriptionId " +
  "| project id, ip = tostring(properties.ipAddress), " +
  "sub = subscriptionId, subName, owner, name";

/**
 * Parse one Resource Graph response page into { ip: {...} }. Accepts the
 * objectArray shape (a list of row dicts) and the columns/rows shape, exactly as
 * the Python does. Rows with no ipAddress are skipped.
 */
export function parseAzureRows(data) {
  let rows = (data && data.data) || [];
  if (rows && !Array.isArray(rows) && Array.isArray(rows.rows)) {
    const cols = (rows.columns || []).map((c) => c.name);
    rows = rows.rows.map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])));
  }
  const out = {};
  for (const row of rows) {
    const ip = String(row.ip || "").trim();
    if (ip) {
      out[ip] = {
        resource_id: row.id || "",
        subscription: row.sub || "",
        subscription_name: row.subName || "",
        owner_tag: row.owner || "",
        name: row.name || "",
      };
    }
  }
  return out;
}

/**
 * Fetch every public IP the signed-in user can read, following $skipToken
 * pagination. Returns { map, result } where map is keyed by IP (the shape
 * classify.js attributeIp expects) and result is a SourceResult. fetchImpl is
 * injectable for tests.
 */
export async function fetchAzurePublicIps({ token, subscriptions = null, fetchImpl = fetch } = {}) {
  if (!token) {
    return { map: {}, result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED,
      { reason: "no Azure (ARM) token — not signed in" }) };
  }

  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  const options = { resultFormat: "objectArray", $top: 1000 };
  const body = { query: QUERY, options };
  if (subscriptions) body.subscriptions = subscriptions;

  const out = {};
  try {
    for (;;) {
      const resp = await fetchImpl(ENDPOINT, { method: "POST", headers, body: JSON.stringify(body) });
      if (resp.status === 401 || resp.status === 403) {
        return { map: {}, result: sourceResult(SOURCE_NAME, SourceStatus.NOT_AUTHORISED,
          { reason: `Azure RBAC Reader required on the subscriptions (HTTP ${resp.status})` }) };
      }
      if (resp.status !== 200) {
        const text = (await resp.text().catch(() => "")).slice(0, 200);
        return { map: out, result: sourceResult(SOURCE_NAME, SourceStatus.ERROR,
          { reason: `HTTP ${resp.status}: ${text}` }) };
      }
      const data = await resp.json();
      Object.assign(out, parseAzureRows(data));
      const skip = data.$skipToken;
      if (!skip) break;
      options.$skipToken = skip;
    }
    return { map: out, result: sourceResult(SOURCE_NAME, SourceStatus.OK, { count: Object.keys(out).length }) };
  } catch (exc) {
    return { map: out, result: sourceResult(SOURCE_NAME, SourceStatus.ERROR,
      { reason: String((exc && exc.message) || exc) }) };
  }
}
