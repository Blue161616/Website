// Phase 2 — ownership, asset type and MDE status as three separate, honest
// fields, each with its own evidence. The browser port of domainexp/exposure.py.
//
// The hard rule throughout: never assert what the data does not show. A shared
// public IP does not prove monitoring; an IIS banner does not prove a VM; a
// hostname is only a hint. "Unknown" is never rendered as safe. Pure functions
// over an IP record, no network.

// ── enums (string values + label/helper maps) ────────────────────────────────

export const Ownership = { OURS: "ours", UNCLEAR: "unclear", THIRD_PARTY: "third_party" };
const OWNERSHIP_LABELS = { ours: "Internal", unclear: "Ownership unclear", third_party: "Third party" };
export function ownershipLabel(v) { return OWNERSHIP_LABELS[v] || ""; }

export const AssetType = {
  WINDOWS_HOST: "windows_host", LINUX_HOST: "linux_host", WAF_LB: "waf_lb",
  NETWORK_DEVICE: "network_device", PAAS: "paas", UNKNOWN: "unknown",
};
const ASSET_LABELS = {
  windows_host: "Windows host", linux_host: "Linux host", waf_lb: "WAF / load balancer",
  network_device: "Network / voice device", paas: "PaaS", unknown: "Unknown",
};
export function assetTypeLabel(v) { return ASSET_LABELS[v] || ""; }
export function assetTypeIsHost(v) { return v === AssetType.WINDOWS_HOST || v === AssetType.LINUX_HOST; }

export const MdeStatus = {
  COVERED: "covered", MDE_MISSING: "mde_missing", NOT_APPLICABLE: "not_applicable",
  IDENTIFY_FIRST: "identify_first", THIRD_PARTY: "third_party",
};
const MDE_LABELS = {
  covered: "Covered", mde_missing: "MDE missing", not_applicable: "Not applicable",
  identify_first: "Identify first", third_party: "Third party",
};
export function mdeStatusLabel(v) { return MDE_LABELS[v] || ""; }

// ── reference data (kept in step with exposure.py) ───────────────────────────

// Image publishers that mark an Azure VM as a network appliance, not a host.
const NETWORK_APPLIANCE_PUBLISHERS = [
  "fortinet", "palo alto", "paloalto", "checkpoint", "check point", "cisco",
  "barracuda", "sophos", "f5-networks", "f5networks", "f5 networks", "zscaler",
  "juniper", "arista", "netgate", "pfsense", "sonicwall", "watchguard",
  "citrix", "kemptechnologies", "kemp", "a10networks", "a10 networks", "vyos",
  "checkpointsoftwaretechnologies", "paloaltonetworks",
];

// Provider names (from asn.js) that mean "a cloud you could own resources in".
const IAAS_CLOUD_MARKERS = [
  "azure", "microsoft", "amazon aws", "aws", "google cloud", "oracle",
  "alibaba", "tencent", "digitalocean", "hetzner", "ovh", "linode",
];

// Hostname tokens that *hint* at a network/voice device — a low-confidence signal.
const NETDEV_HOST_RE = /(?:^|[.\-_])(vpn|sbc|dect|voip|pbx|sip|firewall|fw|gw|gateway|router|rtr|switch)(?:$|[.\-_0-9])/i;
const WEB_BANNER_RE = /iis|internet information|nginx|openresty|apache|httpd|tomcat|lighttpd/i;

function anyIn(hay, needles) {
  const low = String(hay || "").toLowerCase();
  return needles.some((n) => low.includes(n));
}

// Microsoft 365 service endpoints: the org owns the DNS name but Microsoft runs
// the service. No host to patch or onboard — Microsoft-managed SaaS, never "unclear".
const M365_SAAS_DOMAINS = [
  "outlook.com", "office.com", "office365.com", "microsoftonline.com",
  "lync.com", "skypeforbusiness.com", "sharepoint.com", "onmicrosoft.com",
];
const M365_HOST_LABELS = {
  autodiscover: "Exchange Online",
  lyncdiscover: "Teams / Skype for Business",
  enterpriseregistration: "Entra device registration",
  enterpriseenrollment: "Intune enrollment",
  msoid: "Microsoft 365 sign-in",
};

function m365FromTarget(name) {
  const n = String(name || "").toLowerCase().replace(/\.+$/, "");
  if (!M365_SAAS_DOMAINS.some((d) => n === d || n.endsWith("." + d))) return "";
  if (n.includes("outlook.com") || n.includes("office365.com")) return "Exchange Online";
  if (n.includes("lync.com") || n.includes("skypeforbusiness.com")) return "Teams / Skype for Business";
  if (n.includes("sharepoint.com")) return "SharePoint Online";
  return "Microsoft 365";
}

/**
 * Name of the Microsoft 365 service this endpoint belongs to, or "". A CNAME
 * into a Microsoft 365 service domain is definitive; otherwise a known service
 * hostname (autodiscover, ...) resolving onto a Microsoft-owned address — the
 * hostname alone is not enough.
 */
export function microsoft365Service(rec, hostnames = null) {
  const names = (hostnames || []).filter(Boolean);
  for (const target of [rec.cname || ""].concat(names)) {
    const svc = m365FromTarget(target);
    if (svc) return svc;
  }
  const provider = (rec.asn_provider || "").toLowerCase();
  const msIp = provider.includes("microsoft") || provider.includes("azure") || Boolean(rec.azure_resource_id);
  if (msIp) {
    for (const h of names) {
      const svc = M365_HOST_LABELS[h.toLowerCase().split(".")[0]];
      if (svc) return svc;
    }
  }
  return "";
}

/** Ownership of the IP: ours, unclear (a cloud IP not in the imports), or third party. */
export function classifyOwnership(rec, m365 = "") {
  if (rec.azure_resource_id || rec.named_location) return Ownership.OURS;
  if (m365) return Ownership.THIRD_PARTY; // Microsoft-managed SaaS — Microsoft runs it
  const provider = rec.asn_provider || "";
  if (provider) {
    if (rec.is_cdn) return Ownership.THIRD_PARTY;         // CDN/edge — never an address you own
    if (anyIn(provider, IAAS_CLOUD_MARKERS)) return Ownership.UNCLEAR; // maybe an unimported subscription
    return Ownership.THIRD_PARTY;
  }
  return Ownership.THIRD_PARTY; // outside the imports, hoster unknown
}

/**
 * Asset type with confidence (high/medium/low) and evidence. Most-reliable
 * evidence first; a web banner or hostname pattern is only a hint and never
 * raises confidence above low. Returns { type, confidence, evidence }.
 */
export function classifyAssetType(rec, hostnames = null, m365 = "") {
  hostnames = hostnames || [];
  if (m365) return { type: AssetType.PAAS, confidence: "high", evidence: `Microsoft-managed SaaS — ${m365}` };
  const pub = rec.azure_image_publisher || "";
  const osType = (rec.azure_os_type || "").trim().toLowerCase();

  // 1. Azure VM image publisher that is a network/firewall appliance.
  if (pub && anyIn(pub, NETWORK_APPLIANCE_PUBLISHERS)) {
    return { type: AssetType.NETWORK_DEVICE, confidence: "high", evidence: `Azure image publisher '${pub}' — network appliance` };
  }
  // 2. Azure public IP with a backend pool → load balancer / app gateway.
  if (rec.azure_backend_hosts && rec.azure_backend_hosts.length) {
    const n = rec.azure_backend_hosts.length;
    return { type: AssetType.WAF_LB, confidence: "high", evidence: `Azure public IP with a backend pool (${n} backend${n !== 1 ? "s" : ""})` };
  }
  // 3. Azure VM osType — a real host, high confidence.
  if (osType === "windows" || osType === "linux") {
    const t = osType === "windows" ? AssetType.WINDOWS_HOST : AssetType.LINUX_HOST;
    const vm = rec.azure_vm_name ? ` (${rec.azure_vm_name})` : "";
    return { type: t, confidence: "high", evidence: `Azure VM osType ${osType}${vm}` };
  }
  // 4. Defender device flagged internet-facing here → host evidence.
  const dtype = (rec.mde_device_type || "").toLowerCase();
  if (dtype.includes("network")) {
    return { type: AssetType.NETWORK_DEVICE, confidence: "high", evidence: `Defender DeviceType '${rec.mde_device_type}'` };
  }
  if (rec.mde_internet_facing && rec.mde_device && (dtype || rec.mde_os)) {
    const osLow = (rec.mde_os || "").toLowerCase();
    if (osLow.includes("linux")) {
      return { type: AssetType.LINUX_HOST, confidence: "medium", evidence: `Defender internet-facing device, OS ${rec.mde_os}` };
    }
    if (osLow.includes("windows") || ["server", "workstation", "client"].includes(dtype)) {
      return { type: AssetType.WINDOWS_HOST, confidence: "medium", evidence: `Defender internet-facing ${rec.mde_device_type || "device"} (${rec.mde_os || "OS unknown"})` };
    }
  }
  // 5. CDN / edge provider address → effectively a WAF/load balancer tier.
  if (rec.is_cdn && rec.asn_provider) {
    return { type: AssetType.WAF_LB, confidence: "medium", evidence: `${rec.asn_provider} edge/CDN address` };
  }
  // 6. Our Azure public IP not attached to a VM or a backend pool → likely PaaS.
  if (rec.azure_resource_id && !rec.azure_vm_name && !rec.azure_attached_to) {
    return { type: AssetType.PAAS, confidence: "medium", evidence: "Azure public IP, not attached to a VM (likely App Service / PaaS)" };
  }
  // 7. A web banner suggests a server but does NOT prove a VM — it can be PaaS.
  const banner = [...(rec.mde_software || []), ...(rec.software || [])].find((s) => WEB_BANNER_RE.test(s)) || "";
  if (banner) {
    return { type: AssetType.UNKNOWN, confidence: "low", evidence: `'${banner}' banner — could be a VM or a PaaS service` };
  }
  // 8. Hostname hint only — low confidence.
  const hinted = hostnames.find((h) => NETDEV_HOST_RE.test(h || "")) || "";
  if (hinted) {
    return { type: AssetType.NETWORK_DEVICE, confidence: "low", evidence: `hostname '${hinted}' hints a network/voice device (unconfirmed)` };
  }
  return { type: AssetType.UNKNOWN, confidence: "low", evidence: "no reliable type evidence" };
}

/**
 * MDE status with a reason. Covered demands a confirmed host AND evidence that
 * the monitored device really is this exposed asset — a shared NAT IP is never
 * enough. Returns { status, reason }.
 */
export function classifyMde(rec, ownership, assetType, confidence, m365 = "") {
  if (m365) return { status: MdeStatus.NOT_APPLICABLE, reason: "Microsoft 365 SaaS — Defender for Endpoint not applicable" };
  if (ownership === Ownership.THIRD_PARTY) return { status: MdeStatus.THIRD_PARTY, reason: "third-party address — the hoster is responsible" };
  if (ownership === Ownership.UNCLEAR) return { status: MdeStatus.THIRD_PARTY, reason: "ownership unclear — confirm whether this is yours before judging coverage" };

  const firm = confidence === "high" || confidence === "medium";
  // Types MDE cannot run on.
  if (firm && (assetType === AssetType.WAF_LB || assetType === AssetType.NETWORK_DEVICE || assetType === AssetType.PAAS)) {
    return { status: MdeStatus.NOT_APPLICABLE, reason: `${assetTypeLabel(assetType)} — Defender for Endpoint is not installable here` };
  }
  // A confirmed Windows/Linux host.
  if (firm && assetTypeIsHost(assetType)) {
    const hostEvidence = Boolean(rec.azure_os_type) || Boolean(rec.mde_internet_facing);
    if (rec.mde_device && hostEvidence) {
      return { status: MdeStatus.COVERED, reason: `matched to ${rec.mde_device}` };
    }
    if (rec.mde_device && !hostEvidence) {
      return { status: MdeStatus.IDENTIFY_FIRST, reason: "a Defender device maps to this IP but only as a shared address; confirm it is this host before counting it as covered" };
    }
    return { status: MdeStatus.MDE_MISSING, reason: `ours, confirmed ${assetTypeLabel(assetType).toLowerCase()}, no Defender device` };
  }
  // Ours but the type is not established — never call this MDE missing.
  return { status: MdeStatus.IDENTIFY_FIRST, reason: "ours, but the asset type is not confirmed — identify it before judging MDE" };
}

/**
 * For a WAF / load balancer, judge each backend host on its own. A backend is
 * covered when its name matches a monitored device, else MDE is missing.
 */
export function evaluateBackends(rec, monitoredDevices) {
  const monitored = new Set([...(monitoredDevices || [])].filter(Boolean).map((d) => d.toLowerCase()));
  const out = [];
  for (const host of rec.azure_backend_hosts || []) {
    const covered = monitored.has(host.toLowerCase());
    out.push({
      host,
      mde_status: covered ? MdeStatus.COVERED : MdeStatus.MDE_MISSING,
      mde_status_label: mdeStatusLabel(covered ? MdeStatus.COVERED : MdeStatus.MDE_MISSING),
      reason: covered ? `matched to ${host}` : "no Defender device for this backend",
    });
  }
  return out;
}

/** Set the three Phase 2 fields (and backend evaluations) on an IP record. */
export function applyExposure(rec, hostnames = null, monitoredDevices = null) {
  const m365 = microsoft365Service(rec, hostnames);
  const ownership = classifyOwnership(rec, m365);
  const { type, confidence, evidence } = classifyAssetType(rec, hostnames, m365);
  const { status, reason } = classifyMde(rec, ownership, type, confidence, m365);

  rec.saas_service = m365;
  rec.ownership = ownership;
  rec.ownership_label = ownershipLabel(ownership);
  rec.asset_type = type;
  rec.asset_type_label = assetTypeLabel(type);
  rec.asset_type_confidence = confidence;
  rec.asset_type_evidence = evidence;
  rec.mde_status = status;
  rec.mde_status_label = mdeStatusLabel(status);
  rec.mde_reason = reason;
  if (type === AssetType.WAF_LB && rec.azure_backend_hosts && rec.azure_backend_hosts.length) {
    rec.backends = evaluateBackends(rec, monitoredDevices);
  }
}
