// Data model — the browser port of domainexp/model.py (the parts the core needs:
// exposure buckets and the per-IP record). The Python dataclass becomes a plain
// factory so the record is the same snake_case JSON the UI already consumes.
// Run / HostRecord / SourceResult orchestration is ported later with the pipeline.

// Exposure buckets, in the Python enum's order.
export const Bucket = {
  OWNED_MONITORED: "owned_monitored",
  OWNED_UNMONITORED: "owned_unmonitored",
  TRUSTED_PERIMETER: "trusted_perimeter",
  EXTERNAL_HOSTER: "external_hoster",
  UNATTRIBUTED: "unattributed",
  UNRESOLVED: "unresolved",
};

const BUCKET_LABELS = {
  owned_monitored: "Owned + Monitored",
  owned_unmonitored: "Owned, unmonitored",
  trusted_perimeter: "Trusted perimeter",
  external_hoster: "External hoster",
  unattributed: "Unattributed",
  unresolved: "Unresolved",
};

/** Display label for a bucket value, or "" if unknown. */
export function bucketLabel(value) {
  return BUCKET_LABELS[value] || "";
}

/**
 * A fresh IpRecord with the same defaults as the Python dataclass. Fields are
 * snake_case to match the shape the UI consumes and the exposure/classify ports
 * read and write.
 */
export function newIpRecord(ip, version = 4) {
  return {
    ip,
    version,
    // Azure attribution
    azure_resource_id: "",
    azure_subscription: "",
    azure_subscription_name: "",
    azure_owner_tag: "",
    azure_resource_group: "",
    azure_attached_to: "",
    azure_vm_name: "",
    azure_os_type: "",
    azure_image_publisher: "",
    azure_backend_hosts: [],
    // Defender attribution
    mde_device: "",
    mde_device_id: "",
    mde_device_type: "",
    mde_onboarding: "",
    mde_os: "",
    mde_internet_facing: false,
    mde_software: [],
    mde_vulns: [],
    // trusted perimeter / hoster
    named_location: "",
    asn_provider: "",
    is_cdn: false,
    // geolocation (best-effort)
    lat: null,
    lon: null,
    country: "",
    city: "",
    geo_org: "",
    asn: "",
    // Shodan InternetDB (external view)
    ports: [],
    software: [],
    vulns: [],
    shodan_hostnames: [],
    shodan_foreign_domain: "",
    bucket: Bucket.UNATTRIBUTED,
    notes: [],
    // Phase 2 — evidence-based classification (set by exposure.applyExposure)
    ownership: "third_party",
    ownership_label: "Third party",
    asset_type: "unknown",
    asset_type_label: "Unknown",
    asset_type_confidence: "low",
    asset_type_evidence: "",
    mde_status: "identify_first",
    mde_status_label: "Identify first",
    mde_reason: "",
    saas_service: "",
    backends: [],
    threats: {}, // Phase 4 — profile id → verdict result
  };
}

/** rec.owned — true when an Azure public-IP resource backs this IP. */
export function isOwned(rec) {
  return Boolean(rec.azure_resource_id);
}

/** rec.monitored — true when a Defender device sits on this IP. */
export function isMonitored(rec) {
  return Boolean(rec.mde_device);
}

/** Materialize the derived fields the Python to_dict adds, for the UI/JSON. */
export function ipRecordToDict(rec) {
  return {
    ...rec,
    bucket_label: bucketLabel(rec.bucket),
    owned: isOwned(rec),
    monitored: isMonitored(rec),
  };
}
