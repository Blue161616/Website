// Deployer configuration — copy this file to `config.js` (gitignored) and fill
// in the two IDs from YOUR OWN Entra app registration. They are not secrets, but
// they identify your tenant, so they stay out of version control.
//
// Create a *single-tenant* app registration (one per deployer) — see
// MIGRATION-static-spa.md §2:
//   • Platform:        Single-page application
//   • Redirect URIs:   the exact URL(s) where this page loads, e.g.
//                        dev   http://localhost:8099/Domain-Posture.html
//                        prod  https://your-host/Domain-Posture.html
//   • Graph (delegated):  User.Read, Policy.Read.All, ThreatHunting.Read.All, Domain.Read.All
//   • Azure Service Management (delegated):  user_impersonation
//   • Grant admin consent for the three .Read.All permissions
//   • Do NOT create a client secret — a SPA must not have one (it uses PKCE)

window.DOMAINEXP_CONFIG = {
  clientId: "",          // Application (client) ID — from the registration's Overview
  tenantId: "",          // Directory (tenant) ID — single tenant
  // redirectUri: "",    // optional; defaults to the current page's URL
};
