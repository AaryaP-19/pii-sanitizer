/**
 * Purpose-module metadata, fetched from GET /api/v1/modules.
 *
 * The backend owns which PII types each purpose keeps in the clear and what
 * minimum k it requires. Keeping a second hardcoded copy in the UI meant the
 * "Preserved PII" badge drifted out of sync with what masking actually did, so
 * this caches the authoritative list instead.
 *
 * Every accessor works before the fetch resolves — callers get a sensible
 * fallback rather than a crash or a blank screen.
 */
import { getModules } from './piiApi';

/** Last-resort labels used only until the API responds. */
const FALLBACK_LABELS = {
    general: 'General',
    medical: 'Medical Staff',
    hr: 'HR Department',
    legal: 'Legal Team',
    vendor: 'Vendor / Third Party',
    research: 'Research',
};

let modulesById = {};
let inFlight = null;
let loaded = false;

/** Fetch the module list once and cache it. Never rejects. */
export function loadPurposeModules() {
    if (loaded) return Promise.resolve(modulesById);
    if (inFlight) return inFlight;

    inFlight = getModules()
        .then((data) => {
            modulesById = {};
            (data.modules || []).forEach((m) => {
                modulesById[m.id] = m;
            });
            loaded = true;
            return modulesById;
        })
        .catch(() => modulesById) // the UI still works without it
        .finally(() => {
            inFlight = null;
        });

    return inFlight;
}

/** PII types this purpose deliberately leaves readable. */
export function exemptTypesFor(purposeId) {
    return modulesById[purposeId]?.exempt_types || [];
}

/** Minimum k-anonymity this purpose accepts for a tabular release. */
export function minKFor(purposeId) {
    return modulesById[purposeId]?.min_k_target ?? null;
}

/** Human-readable name for a purpose. */
export function labelFor(purposeId) {
    return modulesById[purposeId]?.label || FALLBACK_LABELS[purposeId] || purposeId;
}

export function isLoaded() {
    return loaded;
}

/** Test seam — lets tests inject modules without a network round trip. */
export function __setModulesForTest(modules) {
    modulesById = {};
    (modules || []).forEach((m) => {
        modulesById[m.id] = m;
    });
    loaded = true;
}

export function __resetForTest() {
    modulesById = {};
    loaded = false;
    inFlight = null;
}
