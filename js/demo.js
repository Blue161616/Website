// Synthetic demo run — no packets, no sign-in, fictional data. Mirrors
// domainexp/pipeline.py demo_run() so the static dashboard reflects the real
// classifier end to end. Buckets, ownership, asset type, MDE status and threat
// verdicts all come from the ported core, never from hand-set values.

import { attributeIp, buildTrustedNetworks } from "./core/classify.js";
import { webSoftwareOnly } from "./core/software.js";
import { applyExposure } from "./core/exposure.js";
import { evaluateAll } from "./core/threats.js";

// ── the fictional tenant data (contoso.example — a reserved example domain) ───

const AZURE_MAP = {
  "20.50.1.10": { name: "www-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "", resource_group: "rg-web-prod", associated: "WWW-EDGE01-nic",
    vm_name: "WWW-EDGE01", os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
  "20.50.1.20": { name: "api-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "api-team", resource_group: "rg-api-prod", associated: "api-lb",
    backend_hosts: ["api-vmss-0", "api-vmss-1"] },
  // A confirmed Windows VM that no Defender device sits behind → MDE missing.
  "20.50.1.30": { name: "web2-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "web-team", resource_group: "rg-web-prod", associated: "WEB02-nic",
    vm_name: "WEB02", os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
  // A firewall sold as a VM: osType reads Linux, but the image publisher gives it
  // away → network device, MDE not applicable.
  "20.50.1.40": { name: "fw-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "network-team", resource_group: "rg-edge", associated: "FGT01-nic",
    vm_name: "FGT01", os_type: "Linux", image_publisher: "fortinet" },
  // An Azure public IP that no discovered hostname resolves to — its own asset.
  "20.238.191.144": { name: "srv000-ip", subscription: "1111-demo",
    subscription_name: "Visual Studio Enterprise", owner_tag: "platform-team",
    resource_group: "rg-legacy", associated: "SRV000-nic", vm_name: "SRV000",
    os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
};

const MDE_MAP = {
  "20.50.1.10": { device: "WWW-EDGE01", device_id: "d0000000edge01", device_type: "Server",
    onboarding: "Onboarded", health: "Active", os: "WindowsServer2022", internet_facing: true },
  // A laptop behind the same NAT egress IP as the VPN gateway. Its presence must
  // NOT mark the gateway "Covered" — host evidence is required.
  "198.51.100.10": { device: "LAPTOP-7", device_id: "d0000000lap07", device_type: "Workstation",
    onboarding: "Onboarded", health: "Active", os: "Windows11", internet_facing: false },
  "20.238.191.144": { device: "SRV000", device_id: "d0000000srv000", device_type: "Server",
    onboarding: "Onboarded", health: "Active", os: "WindowsServer2016", internet_facing: true },
};

const VULN_MAP = {
  "www-edge01": [{ cve: "CVE-2026-105519", software: "Internet Information Services",
    version: "10.0.19041", severity: "Critical" }],
  "srv000": [{ cve: "CVE-2026-105519", software: "Internet Information Services",
    version: "10.0.14393", severity: "Critical" }],
};

const TRUSTED = [["198.51.100.0/24", "HQ Amsterdam"]];

const HOSTS = [
  ["www.contoso.example", "subfinder", ["20.50.1.10"]],
  ["web2.contoso.example", "subfinder", ["20.50.1.30"]],
  ["fw.contoso.example", "subfinder", ["20.50.1.40"]],
  ["api.contoso.example", "subfinder", ["20.50.1.20"]],
  // One host, several IPs — collapses to a single asset row.
  ["app.contoso.example", "subfinder", ["104.16.5.5", "104.16.5.6", "104.16.5.7"]],
  ["vpn.contoso.example", "subfinder", ["198.51.100.10"]],
  // A Microsoft 365 service endpoint — Exchange Online, Microsoft-managed SaaS.
  ["autodiscover.contoso.example", "subfinder", ["52.96.10.20"]],
  ["cdn.contoso.example", "subfinder", ["104.16.5.5"]],
  ["shadow.contoso-labs.example", "apex", ["203.0.113.99"]],
  ["legacy.contoso.example", "crtsh", []],
];

const GEO = {
  "20.50.1.10": { country: "Netherlands", city: "Amsterdam" },
  "20.50.1.20": { country: "Netherlands", city: "Utrecht" },
  "198.51.100.10": { country: "Netherlands", city: "Groningen" },
  "104.16.5.5": { country: "United States", city: "San Francisco" },
  "203.0.113.99": { country: "Singapore", city: "Singapore" },
};

const SW = {
  "20.50.1.10": { software: ["Microsoft IIS 10.0"], ports: [80, 443],
    mde_software: ["Microsoft IIS 10.0.19041", "Apache Tomcat 9.0.98"] },
  "20.238.191.144": { software: ["Microsoft IIS 10.0"], ports: [80, 3389],
    mde_software: ["Microsoft IIS 10.0.14393"] },
  "104.16.5.5": { software: ["nginx"], ports: [80, 443] },
  "203.0.113.99": { software: ["Apache HTTP Server 2.4.49", "PHP 8.4.10"], ports: [80],
    vulns: ["CVE-2021-41773"] },
};

const SHODAN = {
  "20.238.191.144": ["srv000.oldvendor.example"],   // different domain → highlight
  "203.0.113.99": ["shadow.contoso-labs.example"],   // a scanned apex → no highlight
};

const APEXES = ["contoso.example", "contoso-labs.example"];

// Registrable domain = last two labels (enough for the demo's example names).
function registrable(host) {
  const parts = String(host || "").toLowerCase().replace(/\.+$/, "").split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : parts.join(".");
}
function shodanForeign(names, apexes) {
  const scanned = new Set(apexes.map(registrable));
  for (const h of names || []) {
    const d = registrable(h);
    if (d && !scanned.has(d)) return d;
  }
  return "";
}

/**
 * Run the fictional dataset through the ported core, in the same order as the
 * Flask pipeline: attribute → geo/software/shodan → threats (full software) →
 * web-software filter → exposure. Returns { apex, apexes, hosts, records }.
 */
export function buildDemoRun() {
  const trustedNets = buildTrustedNetworks(TRUSTED);
  const records = {};
  const ipToHosts = {};
  const allIps = new Set();
  for (const [host, , ips] of HOSTS) {
    for (const ip of ips) {
      allIps.add(ip);
      (ipToHosts[ip] ||= []).push(host);
    }
  }

  for (const ip of [...allIps].sort()) {
    records[ip] = attributeIp(ip, AZURE_MAP, MDE_MAP, trustedNets, null, VULN_MAP);
  }
  // Owned IPs with no discovered hostname still appear, as their own asset.
  for (const ip of [...new Set([...Object.keys(AZURE_MAP), ...Object.keys(MDE_MAP)])].sort()) {
    if (!records[ip]) {
      const rec = attributeIp(ip, AZURE_MAP, MDE_MAP, trustedNets, null, VULN_MAP);
      rec.notes.push("Listed by Azure/Defender — no discovered hostname resolves here");
      records[ip] = rec;
    }
  }

  for (const [ip, rec] of Object.entries(records)) {
    const g = GEO[ip];
    if (g) { rec.country = g.country; rec.city = g.city; }
    const d = SW[ip];
    if (d) {
      rec.software = d.software || [];
      rec.ports = d.ports || [];
      rec.vulns = d.vulns || [];
      rec.mde_software = d.mde_software || [];
    }
    const names = SHODAN[ip];
    if (names) {
      rec.shodan_hostnames = names;
      rec.shodan_foreign_domain = shodanForeign(names, APEXES);
    }
  }

  // autodiscover on a Microsoft address → recognised as Exchange Online SaaS.
  if (records["52.96.10.20"]) records["52.96.10.20"].asn_provider = "Microsoft Azure";

  // Monitored device names — for judging WAF/LB backends.
  const monitored = new Set();
  for (const v of Object.values(MDE_MAP)) if (v.device) monitored.add(v.device);
  for (const k of Object.keys(VULN_MAP)) monitored.add(k);

  // Threats on FULL software (before the web-only filter), then filter, then exposure.
  const profiles = buildDemoRun.profiles || [];
  for (const rec of Object.values(records)) rec.threats = evaluateAll(rec, true, profiles);
  for (const rec of Object.values(records)) {
    rec.mde_software = webSoftwareOnly(rec.mde_software);
    rec.software = webSoftwareOnly(rec.software);
  }
  for (const [ip, rec] of Object.entries(records)) {
    applyExposure(rec, ipToHosts[ip] || [], monitored);
  }

  const hosts = HOSTS.map(([hostname, via, ips]) => ({
    hostname, discovered_via: via, ips,
    ...(hostname === "legacy.contoso.example"
      ? { cname: "legacy-app.azurewebsites.net", dangling: true } : {}),
  }));

  return {
    apex: "contoso.example", apexes: APEXES, hosts, records,
    ipToHosts,
    sources: [
      { name: "azure_public_ips", status: "OK", count: Object.keys(AZURE_MAP).length },
      { name: "mde_internet_facing", status: "OK", count: Object.keys(MDE_MAP).length },
      { name: "trusted_named_locations", status: "OK", count: TRUSTED.length },
    ],
  };
}
// profiles are injected by the caller (loaded from threats.json) before running.
buildDemoRun.profiles = [];
