// Web/service software filter — the browser port of domainexp/software_filter.py.
// A device's full installed inventory (browsers, runtimes, office apps, SDKs) is
// noise when the question is "what is listening on this public IP". This keeps
// only internet-facing service software. It is a display policy; the raw
// inventory is untouched upstream.

export const WEB_KEYWORDS = [
  // web / application servers
  "internet information services", "iis",
  "apache", "tomcat", "httpd",
  "nginx", "openresty", "lighttpd", "caddy", "haproxy", "traefik",
  "jboss", "wildfly", "websphere", "weblogic", "glassfish", "jetty",
  "kestrel", "node.js", "nodejs",
  // databases
  "mysql", "mariadb", "postgresql", "postgres", "sql server", "mssql",
  "redis", "mongodb", "memcached", "elasticsearch",
  // mail / ftp / remote access
  "openssh", "exchange server", "postfix", "exim", "dovecot",
  "vsftpd", "proftpd", "pure-ftpd", "openvpn", "wireguard",
];

/** True when the label names an internet-facing service (web/db/mail/ssh…). */
export function isWebSoftware(label) {
  const low = String(label || "").toLowerCase();
  return WEB_KEYWORDS.some((k) => low.includes(k));
}

/** Filter a software-label list to the web/server entries, order preserved, de-duplicated. */
export function webSoftwareOnly(labels) {
  const out = [];
  for (const label of labels || []) {
    if (isWebSoftware(label) && !out.includes(label)) out.push(label);
  }
  return out;
}
