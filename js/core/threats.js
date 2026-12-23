// Phase 4 — threat profiles. The browser port of domainexp/threats.py.
//
// A threat is matched against an asset to produce one honest verdict:
//
//   confirmed       Defender CVE data lists the CVE, or a reliable version match
//                   shows the installed version is below the fixed one.
//   needs_checking  the product is present but nothing proves it patched (no
//                   Defender data, or only an unconfirmed external/Shodan signal).
//   patched         Defender has recent vulnerability data for the device and it
//                   does NOT list the CVE — the only basis on which "patched" is
//                   asserted for a cumulative-update flaw.
//   not_detected    the product is not in the detected software.
//   not_applicable  the threat cannot apply to this asset type.
//
// Never "patched" from the absence of a Shodan CVE, and never from a product
// banner alone. Facts live in threats.json next to this engine. Pure — the
// only I/O is loadProfiles(), which fetches that JSON.

// verdict → display label (one source for API and tests)
export const VERDICT_LABELS = {
  confirmed: "Confirmed",
  needs_checking: "Needs checking",
  patched: "Patched",
  not_detected: "Not detected",
  not_applicable: "Not applicable",
};
export function verdictLabel(v) { return VERDICT_LABELS[v] || ""; }

/** Fetch the threat profiles. Injectable fetchImpl + url for tests. */
export async function loadProfiles({ fetchImpl = fetch, url = "./js/core/threats.json" } = {}) {
  const res = await fetchImpl(url);
  const data = await res.json();
  return data.profiles;
}

/** Profiles without the matching internals — for the UI picker and refs. */
export function profileMeta(profiles) {
  const keep = ["id", "name", "cve", "product", "affected", "fix", "fix_date",
    "exploited", "severity", "references"];
  return profiles.map((p) => Object.fromEntries(keep.map((k) => [k, p[k] ?? null])));
}

function software(rec) {
  return [...(rec.mde_software || []), ...(rec.software || [])];
}

function hasMarker(low, markers) {
  for (const s of low) {
    for (const m of markers || []) {
      if (s.includes(m)) return s;
    }
  }
  return "";
}

function versionOf(label) {
  const m = String(label).match(/(\d+(?:[._]\d+)+|\d+)\s*$/);
  return m ? m[1].replace(/_/g, ".") : "";
}

// -1 / 0 / 1 comparing two dotted versions numerically, missing parts = 0.
function cmpVersion(a, b) {
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function result(verdict, evidence, source, profile, confidence = "high") {
  return {
    verdict,
    label: VERDICT_LABELS[verdict],
    evidence,
    source, // defender | version | shodan | heuristic
    confidence,
    cve: profile.cve || "",
    exploited: Boolean(profile.exploited),
  };
}

function evalDefenderCve(profile, rec, low, vulnDataPresent) {
  const cve = profile.cve || "";
  const mdeCves = new Set((rec.mde_vulns || []).map((v) => String(v.cve || "")));
  const shodanCves = new Set(rec.vulns || []);

  if (cve && mdeCves.has(cve)) {
    const dev = rec.mde_device || "the device";
    return result("confirmed", `Defender reports ${cve} on ${dev}`, "defender", profile);
  }

  const marker = hasMarker(low, profile.markers);
  if (!marker) return result("not_detected", "product not in the detected software", "heuristic", profile, "");

  // Product is present — a candidate. Patched only on recent Defender data.
  const onboarded = Boolean(rec.mde_device) && String(rec.mde_onboarding || "").toLowerCase().startsWith("onboard");
  if (cve && vulnDataPresent && onboarded && !mdeCves.has(cve)) {
    return result("patched",
      `Defender vulnerability data is present for ${rec.mde_device} and does not list ${cve}`,
      "defender", profile);
  }
  if (cve && shodanCves.has(cve)) {
    return result("needs_checking",
      `Shodan lists ${cve} — an unconfirmed external signal; verify with Defender`,
      "shodan", profile, "low");
  }
  return result("needs_checking", profile.candidate_note || "candidate — confirm with Defender",
    "heuristic", profile, "medium");
}

function evalVersionBranch(profile, rec, low, sw) {
  const branches = profile.branches || {};
  const markers = profile.markers || [];
  const hit = sw.find((s) => markers.some((m) => s.toLowerCase().includes(m))) || "";
  const ver = hit ? versionOf(hit) : "";
  if (ver) {
    const parts = ver.split(".");
    const branch = parts.length >= 2 ? parts.slice(0, 2).join(".") : ver;
    const fixed = branches[branch];
    if (!fixed) {
      return result("needs_checking",
        `${hit} — branch ${branch} is not in this profile (end-of-life?); verify`,
        "version", profile, "medium");
    }
    if (cmpVersion(ver, fixed) < 0) {
      return result("confirmed", `${hit} is below the fixed ${branch}.x release (${fixed})`, "version", profile);
    }
    return result("patched", `${hit} is at or above the fixed ${fixed}`, "version", profile);
  }

  const apache = hasMarker(low, profile.apache_markers);
  if (apache) {
    return result("needs_checking", profile.candidate_note || "Apache seen — check for mod_php",
      "heuristic", profile, "medium");
  }
  return result("not_detected", "product not in the detected software", "heuristic", profile, "");
}

/** One threat verdict for one IP record. */
export function evaluateIp(profile, rec, vulnDataPresent = false) {
  const sw = software(rec);
  const low = sw.map((s) => s.toLowerCase());
  if (profile.method === "version_branch") return evalVersionBranch(profile, rec, low, sw);
  return evalDefenderCve(profile, rec, low, vulnDataPresent);
}

/** Verdicts for every profile, keyed by profile id — stored on the record. */
export function evaluateAll(rec, vulnDataPresent = false, profiles = []) {
  const out = {};
  for (const p of profiles) out[p.id] = evaluateIp(p, rec, vulnDataPresent);
  return out;
}
