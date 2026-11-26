/**
 * Timestamp formatting shared by the audit log and the file lists.
 *
 * Two timestamp shapes reach the UI:
 *   - the app's own tables write naive UTC  -> "2026-09-15T09:30:21.012832"
 *   - the v1 API writes offset-aware UTC    -> "2026-09-15T09:30:21.012832+00:00"
 *
 * Blindly appending "Z" (the old behaviour) turns the second form into
 * "...+00:00Z", which Date parses as Invalid Date — and because an invalid Date
 * does not throw, it rendered the literal text "Invalid Date" in the table.
 */

const OFFSET_RE = /(Z|[+-]\d{2}:?\d{2})$/;

/** Parse a backend timestamp, assuming UTC when no offset is given. */
export function parseTimestamp(ts) {
    if (!ts) return null;
    if (ts instanceof Date) return Number.isNaN(ts.getTime()) ? null : ts;

    const raw = String(ts).trim();
    if (!raw) return null;

    const normalized = OFFSET_RE.test(raw) ? raw : `${raw}Z`;
    const date = new Date(normalized);
    if (!Number.isNaN(date.getTime())) return date;

    // Last resort: let the browser try the original string as-is.
    const fallback = new Date(raw);
    return Number.isNaN(fallback.getTime()) ? null : fallback;
}

const DEFAULT_OPTIONS = {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
};

/** Format a timestamp for display, falling back to the raw value. */
export function formatTimestamp(ts, options = {}) {
    const date = parseTimestamp(ts);
    if (!date) return ts ? String(ts) : '-';
    return date.toLocaleString('en-IN', { ...DEFAULT_OPTIONS, ...options });
}

/** Same, including seconds — used by the audit log. */
export function formatTimestampWithSeconds(ts) {
    return formatTimestamp(ts, { second: '2-digit' });
}

/** "just now" / "5m ago" style label for recent events. */
export function formatRelative(ts) {
    const date = parseTimestamp(ts);
    if (!date) return '';

    const seconds = Math.round((Date.now() - date.getTime()) / 1000);
    if (seconds < 45) return 'just now';
    if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
    return `${Math.round(seconds / 86400)}d ago`;
}
