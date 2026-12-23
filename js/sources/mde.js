// Defender for Endpoint via Microsoft Graph advanced hunting (delegated
// ThreatHunting.Read.All) — the browser port of domainexp/sources/mde.py.
//
// POST /security/runHuntingQuery, the Graph replacement for the retiring
// advancedqueries endpoints. Three reads share the endpoint:
//   • fetchMdeInternetFacing — the internet-facing devices (DeviceInfo.IsInternetFacing)
//   • fetchMdeSoftware        — Defender TVM software inventory
//   • fetchMdeVulns           — Defender TVM known CVEs per device
//
// The honesty rule throughout: a 401/403 is NOT_AUTHORISED with the reason, and
// a missing TVM licence leaves an empty result *with its reason* — never a false
// "nothing found" that would read as clean.

import { SourceStatus, sourceResult } from "./result.js";

const ENDPOINT = "https://graph.microsoft.com/v1.0/security/runHuntingQuery";

export const MDE_INTERNET_FACING = "mde_internet_facing";
export const MDE_SOFTWARE = "mde_software";
export const MDE_VULNS = "mde_vulns";

// The internet-facing signal is set only on rows where Defender saw the external
// activity, so flagged devices are gathered first, then the latest record each.
const KQL_FACING =
  "let facing = DeviceInfo " +
  "| where Timestamp > ago(30d) " +
  "| where IsInternetFacing == true " +
  "| distinct DeviceId; " +
  "DeviceInfo " +
  "| where Timestamp > ago(30d) " +
  "| where DeviceId in (facing) " +
  "| summarize arg_max(Timestamp, *) by DeviceId " +
  "| where isnotempty(PublicIP) " +
  "| project DeviceName, PublicIP, OnboardingStatus, SensorHealthState, OSPlatform";

const KQL_SOFTWARE =
  "DeviceTvmSoftwareInventory " +
  "| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion";

const KQL_VULNS =
  "DeviceTvmSoftwareVulnerabilities " +
  "| project DeviceName, CveId, SoftwareVendor, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel";

/** Python str.title(): titlecase the first letter of each run of letters, lower the rest. */
export function pyTitle(s) {
  let out = "";
  let prevCased = false;
  for (const ch of String(s)) {
    if (/\p{L}/u.test(ch)) {
      out += prevCased ? ch.toLowerCase() : ch.toUpperCase();
      prevCased = true;
    } else {
      out += ch;
      prevCased = false;
    }
  }
  return out;
}

function headersFor(token) {
  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    Accept: "application/json",
  };
}

function rowsOf(data) {
  return (data && (data.results || data.Results)) || [];
}

// Run one hunting query. Returns { rows } on success, or { result } already built
// for the no-token / 401·403 / non-200 cases. notAuthorisedReason(code) lets each
// caller phrase its own permission reason.
async function runQuery(name, token, kql, fetchImpl, notAuthorisedReason) {
  if (!token) {
    return { result: sourceResult(name, SourceStatus.NOT_AUTHORISED, { reason: "no Graph token — not signed in" }) };
  }
  const resp = await fetchImpl(ENDPOINT, { method: "POST", headers: headersFor(token), body: JSON.stringify({ query: kql }) });
  if (resp.status === 401 || resp.status === 403) {
    return { result: sourceResult(name, SourceStatus.NOT_AUTHORISED, { reason: notAuthorisedReason(resp.status) }) };
  }
  if (resp.status !== 200) {
    const text = (await resp.text().catch(() => "")).slice(0, 200);
    return { result: sourceResult(name, SourceStatus.ERROR, { reason: `HTTP ${resp.status}: ${text}` }) };
  }
  return { rows: rowsOf(await resp.json()) };
}

/** Internet-facing devices → { ip: {device, onboarding, health, os} }. */
export async function fetchMdeInternetFacing({ token, fetchImpl = fetch } = {}) {
  try {
    const { rows, result } = await runQuery(MDE_INTERNET_FACING, token, KQL_FACING, fetchImpl,
      (code) => `ThreatHunting.Read.All / Defender hunting access required (HTTP ${code})`);
    if (result) return { map: {}, result };
    const out = {};
    for (const row of rows) {
      const ip = String(row.PublicIP || "").trim();
      if (ip) {
        out[ip] = {
          device: row.DeviceName || "",
          onboarding: row.OnboardingStatus || "",
          health: row.SensorHealthState || "",
          os: row.OSPlatform || "",
        };
      }
    }
    return { map: out, result: sourceResult(MDE_INTERNET_FACING, SourceStatus.OK, { count: Object.keys(out).length }) };
  } catch (exc) {
    return { map: {}, result: sourceResult(MDE_INTERNET_FACING, SourceStatus.ERROR, { reason: String((exc && exc.message) || exc) }) };
  }
}

/** TVM software inventory → { lower-case device: [labels] }. Needs Defender Vulnerability Management. */
export async function fetchMdeSoftware({ token, fetchImpl = fetch } = {}) {
  try {
    const { rows, result } = await runQuery(MDE_SOFTWARE, token, KQL_SOFTWARE, fetchImpl,
      (code) => `ThreatHunting.Read.All / TVM access required (HTTP ${code})`);
    if (result) return { map: {}, result };
    const out = {};
    for (const row of rows) {
      const dev = (row.DeviceName || "").toLowerCase();
      const sname = row.SoftwareName || "";
      if (!dev || !sname) continue;
      const vendor = row.SoftwareVendor || "";
      const ver = row.SoftwareVersion || "";
      const label = [vendor ? pyTitle(vendor) : "", sname, ver].filter(Boolean).join(" ").trim();
      if (!out[dev]) out[dev] = [];
      if (label && !out[dev].includes(label)) out[dev].push(label);
    }
    return { map: out, result: sourceResult(MDE_SOFTWARE, SourceStatus.OK, { count: Object.keys(out).length }) };
  } catch (exc) {
    return { map: {}, result: sourceResult(MDE_SOFTWARE, SourceStatus.ERROR, { reason: String((exc && exc.message) || exc) }) };
  }
}

/** TVM known CVEs per device → { lower-case device: [{cve, software, version, severity}] }. */
export async function fetchMdeVulns({ token, fetchImpl = fetch } = {}) {
  try {
    const { rows, result } = await runQuery(MDE_VULNS, token, KQL_VULNS, fetchImpl,
      (code) => `ThreatHunting.Read.All / TVM access required (HTTP ${code})`);
    if (result) return { map: {}, result };
    const out = {};
    for (const row of rows) {
      const dev = (row.DeviceName || "").toLowerCase();
      const cve = row.CveId || "";
      if (!dev || !cve) continue;
      const vendor = row.SoftwareVendor || "";
      const sname = row.SoftwareName || "";
      const entry = {
        cve,
        software: [vendor ? pyTitle(vendor) : "", sname].filter(Boolean).join(" ").trim(),
        version: row.SoftwareVersion || "",
        severity: row.VulnerabilitySeverityLevel || "",
      };
      if (!out[dev]) out[dev] = [];
      const key = JSON.stringify(entry);
      if (!out[dev].some((e) => JSON.stringify(e) === key)) out[dev].push(entry);
    }
    return { map: out, result: sourceResult(MDE_VULNS, SourceStatus.OK, { count: Object.keys(out).length }) };
  } catch (exc) {
    return { map: {}, result: sourceResult(MDE_VULNS, SourceStatus.ERROR, { reason: String((exc && exc.message) || exc) }) };
  }
}
