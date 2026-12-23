# Vendored third-party libraries

These are committed as static files so the build runs with no bundler and no
network install. Keep provenance accurate when you update one.

## msal-browser.min.js

- **Package:** [`@azure/msal-browser`](https://www.npmjs.com/package/@azure/msal-browser) — Microsoft Authentication Library for JavaScript (browser).
- **Version:** 5.32.0 (built 2026-12-18)
- **Source:** the official npm release, obtained with `npm pack @azure/msal-browser@5.32.0`, file `package/lib/msal-browser.min.js`. Unmodified.
- **npm integrity:** `sha512-y1d1a7pmVUU9Wm3QrZA5Ci0eO2wcdFsp3kpOb7qOTBeM2VdMJqWXdFKAvZep+CqyNecuZn854aKLIS9W8efkhw==`
- **Build:** UMD — loaded with a classic `<script>` tag and exposes the global `window.msal` (which `js/auth.js` uses).

To update: `npm pack @azure/msal-browser@<version>`, extract `package/lib/msal-browser.min.js`, replace the file, and update the version/integrity above.
