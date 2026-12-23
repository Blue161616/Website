// Delegated Microsoft Entra sign-in for the static build — the browser port of
// domainexp/auth.py. Single-tenant, secretless (PKCE), via MSAL.js. The library
// is vendored and loaded as a classic script, so it arrives as the global
// `window.msal`; this module drives it.
//
// Config (client/tenant IDs) comes from window.DOMAINEXP_CONFIG, which the
// deployer provides in a gitignored config.js — never committed, never a secret
// anyway (a SPA has none). Tokens live in sessionStorage and are acquired
// per resource, exactly as auth.py does.

// Delegated scopes, grouped by token audience (mirrors config.py / auth.py).
export const LOGIN_SCOPES = ["User.Read"];                                  // minimal interactive sign-in
export const GRAPH_SCOPES = ["Policy.Read.All", "ThreatHunting.Read.All"];  // named locations + MDE hunting
export const DOMAIN_SCOPES = ["Domain.Read.All"];                           // verified domains (admin-consented)
export const ARM_SCOPES = ["https://management.azure.com/user_impersonation"]; // Azure public IPs

/** Single-tenant authority pinned to the deployer's own tenant. */
export function authorityFor(tenantId) {
  return `https://login.microsoftonline.com/${tenantId || "organizations"}`;
}

function currentPageUrl() {
  if (typeof window === "undefined") return "";
  return window.location.origin + window.location.pathname;
}

/**
 * Pure: build the MSAL configuration from the deployer config, or null when the
 * two required IDs are missing. Kept side-effect-free so it is unit-testable.
 */
export function buildMsalConfig(cfg, pageUrl = currentPageUrl()) {
  if (!cfg || !cfg.clientId || !cfg.tenantId) return null;
  return {
    auth: {
      clientId: cfg.clientId,
      authority: authorityFor(cfg.tenantId),
      redirectUri: cfg.redirectUri || pageUrl,
    },
    cache: { cacheLocation: "sessionStorage", storeAuthStateInCookie: false },
  };
}

export function getConfig() {
  return (typeof window !== "undefined" && window.DOMAINEXP_CONFIG) || null;
}

export function isConfigured() {
  const c = getConfig();
  return Boolean(c && c.clientId && c.tenantId);
}

// ── runtime (needs window.msal) ──────────────────────────────────────────────

let pca = null;
let account = null;

/**
 * Initialise MSAL and settle any redirect that is coming back. Returns
 * { configured, account }. Safe to call when unconfigured — it just reports so.
 */
export async function init() {
  const msalConfig = buildMsalConfig(getConfig());
  if (!msalConfig) return { configured: false, account: null };
  if (!window.msal) throw new Error("MSAL library not loaded");

  pca = new window.msal.PublicClientApplication(msalConfig);
  await pca.initialize();

  const resp = await pca.handleRedirectPromise();
  account = (resp && resp.account) || pca.getAllAccounts()[0] || null;
  if (account) pca.setActiveAccount(account);
  return { configured: true, account };
}

export function getAccount() { return account; }

export async function signIn() {
  if (!pca) throw new Error("auth not initialised");
  await pca.loginRedirect({ scopes: LOGIN_SCOPES });
}

export async function signOut() {
  if (!pca || !account) return;
  await pca.logoutRedirect({ account });
}

/** Acquire an access token for one resource — silent first, interactive fallback. */
async function acquire(scopes) {
  if (!pca) throw new Error("auth not initialised");
  if (!account) throw new Error("not signed in");
  try {
    const r = await pca.acquireTokenSilent({ scopes, account });
    return r.accessToken;
  } catch (e) {
    if (e instanceof window.msal.InteractionRequiredAuthError) {
      await pca.acquireTokenRedirect({ scopes, account });
      return null; // a redirect is now in progress; the call resumes after it
    }
    throw e;
  }
}

export const getGraphToken = () => acquire(GRAPH_SCOPES);
export const getDomainToken = () => acquire(DOMAIN_SCOPES);
export const getArmToken = () => acquire(ARM_SCOPES);
