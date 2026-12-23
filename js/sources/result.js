// Shared outcome type for every tenant source fetch — the browser port of
// model.py's SourceStatus / SourceResult. Honest by construction: a source that
// could not be read keeps its reason, never a silent empty pass.

export const SourceStatus = {
  OK: "ok",
  NOT_AUTHORISED: "not_authorised",
  ERROR: "error",
  SKIPPED: "skipped",
};

export function sourceResult(name, status, { reason = "", count = 0 } = {}) {
  return { name, status, reason, count, fetched_at: Date.now() / 1000 };
}
