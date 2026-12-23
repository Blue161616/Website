// Attribution and bucket assignment — the browser port of domainexp/classify.py.
// Given the tenant datasets (Azure public IPs, Defender devices, trusted named
// locations) pulled once per run, decide which exposure bucket each public IP
// falls in. Pure logic, fully unit-testable.

import { classifyIp, parseCidr, ipInNet, parseIp } from "./asn.js";
import { Bucket, newIpRecord, isOwned, isMonitored } from "./model.js";

/** Parse (cidr, name) pairs into { net, name }, skipping bad entries. */
export function buildTrustedNetworks(cidrs) {
  const nets = [];
  for (const [cidr, name] of cidrs || []) {
    const net = parseCidr(cidr);
    if (net) nets.push({ net, name });
  }
  return nets;
}

function ipVersion(ip) {
  const parsed = parseIp(ip);
  return parsed ? parsed.version : 4;
}

function inTrusted(ip, trustedNets) {
  for (const { net, name } of trustedNets || []) {
    if (ipInNet(ip, net)) return name;
  }
  return "";
}

/**
 * Build an attributed IpRecord for one IP. Maps are keyed by IP string;
 * softwareMap (Defender TVM inventory) and vulnMap (Defender TVM known CVEs) are
 * keyed by lower-case device name.
 */
export function attributeIp(ip, azureMap, mdeMap, trustedNets, softwareMap = null, vulnMap = null) {
  const rec = newIpRecord(ip, ipVersion(ip));

  const az = azureMap && azureMap[ip];
  if (az) {
    rec.azure_resource_id = az.resource_id || az.id || az.name || "azure";
    rec.azure_subscription = az.subscription || "";
    rec.azure_subscription_name = az.subscription_name || "";
    rec.azure_owner_tag = az.owner_tag || "";
    rec.azure_resource_group = az.resource_group || "";
    rec.azure_attached_to = az.associated || az.attached || "";
    rec.azure_vm_name = az.vm_name || "";
    rec.azure_os_type = az.os_type || "";
    rec.azure_image_publisher = az.image_publisher || "";
    rec.azure_backend_hosts = [...(az.backend_hosts || [])];
  }

  const mde = mdeMap && mdeMap[ip];
  if (mde) {
    rec.mde_device = mde.device || mde.computerDnsName || "device";
    rec.mde_device_id = mde.device_id || mde.deviceId || "";
    rec.mde_device_type = mde.device_type || mde.deviceType || "";
    rec.mde_onboarding = mde.onboarding || mde.onboardingStatus || "";
    rec.mde_os = mde.os || mde.osplatform || "";
    rec.mde_internet_facing = Boolean(mde.internet_facing);
    if (softwareMap) rec.mde_software = [...(softwareMap[rec.mde_device.toLowerCase()] || [])];
    if (vulnMap) rec.mde_vulns = [...(vulnMap[rec.mde_device.toLowerCase()] || [])];
  }

  const named = inTrusted(ip, trustedNets);
  if (named) rec.named_location = named;

  const { provider, isCdn } = classifyIp(ip);
  if (provider) {
    rec.asn_provider = provider;
    rec.is_cdn = isCdn;
  }

  assignBucket(rec);
  return rec;
}

/** Set rec.bucket from its attribution flags, in priority order. */
export function assignBucket(rec) {
  const owned = isOwned(rec);
  const monitored = isMonitored(rec);
  if (owned && monitored) {
    rec.bucket = Bucket.OWNED_MONITORED;
  } else if (monitored && !owned) {
    rec.bucket = Bucket.OWNED_MONITORED;
    rec.notes.push("Defender-monitored device, not in the Azure public-IP set");
  } else if (owned && !monitored) {
    rec.bucket = Bucket.OWNED_UNMONITORED;
    rec.notes.push("Azure public IP with no Defender internet-facing device behind it");
  } else if (rec.named_location) {
    rec.bucket = Bucket.TRUSTED_PERIMETER;
  } else if (rec.asn_provider) {
    rec.bucket = Bucket.EXTERNAL_HOSTER;
    if (rec.is_cdn) rec.notes.push(`Behind ${rec.asn_provider}; the true origin is not asserted`);
  } else {
    rec.bucket = Bucket.UNATTRIBUTED;
    rec.notes.push("Resolves but matches no owned/trusted source and no known hoster");
  }
  return rec;
}
