/**
 * Client for the PII Sanitizer v1 API.
 *
 * The frontend is a first-party consumer of the same public API everyone else
 * calls — it authenticates with its own internal API key rather than reaching
 * into backend functions directly.
 *
 * The key comes from REACT_APP_PII_API_KEY, which the backend writes to
 * frontend/.env.local on first start (see backend/api/bootstrap.py).
 */
import axios from 'axios';

export const API_BASE =
    process.env.REACT_APP_PII_API_BASE || 'http://localhost:8000';

export const API_KEY = process.env.REACT_APP_PII_API_KEY || '';

const client = axios.create({ baseURL: API_BASE });

client.interceptors.request.use((config) => {
    if (API_KEY) {
        config.headers.Authorization = `Bearer ${API_KEY}`;
    }
    return config;
});

/** Turn an axios failure into a message worth showing a user. */
export function describeApiError(err) {
    const status = err?.response?.status;
    const detail = err?.response?.data?.detail;

    if (status === 401) {
        return 'The app\'s API key was rejected. Restart the backend to reissue it.';
    }
    if (status === 403) {
        return detail || 'This API key is not permitted to use that purpose module.';
    }
    if (status === 429) {
        const retry = err.response.headers?.['retry-after'];
        return retry
            ? `Rate limit reached. Try again in ${retry}s.`
            : 'Rate limit reached. Try again shortly.';
    }
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) return detail.map((d) => d.msg).join('; ');
    return err?.message || 'Request failed.';
}

export const isApiKeyConfigured = () => Boolean(API_KEY);

/** POST /api/v1/sanitize/text */
export async function sanitizeText({ text, purpose = 'general', mode = 'redact' }) {
    const res = await client.post('/api/v1/sanitize/text', { text, purpose, mode });
    return res.data;
}

/** POST /api/v1/sanitize/file */
export async function sanitizeFile({
    file,
    purpose = 'general',
    mode = 'redact',
    runResidualRisk = true,
    kTarget = 0,
    sensitiveColumn = '',
    lTarget = 2,
    libraryUsername = localStorage.getItem('username') || '',
    onUploadProgress,
}) {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('purpose', purpose);
    formData.append('mode', mode);
    formData.append('run_residual_risk', String(runResidualRisk));
    formData.append('k_target', String(kTarget));
    // Same optional contract as the dedicated audit call: omitted entirely
    // when unset, so the request is unchanged from the k-only default.
    if (sensitiveColumn) {
        formData.append('sensitive_column', sensitiveColumn);
        formData.append('l_target', String(lTarget));
    }
    // Keeps the dashboard's file library in step with API-driven sanitization.
    if (libraryUsername) formData.append('library_username', libraryUsername);

    const res = await client.post('/api/v1/sanitize/file', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        onUploadProgress,
    });
    return res.data;
}

/**
 * POST /api/v1/audit/residual-risk — on an already-masked file.
 *
 * `sensitiveColumn` is optional. Left unset, the backend runs the
 * k-anonymity audit exactly as before; the field is omitted from the request
 * entirely rather than sent empty, so the server sees no difference from the
 * pre-l-diversity call.
 */
export async function auditResidualRisk({
    file,
    purpose = 'general',
    quasiIdentifiers = [],
    kTarget = 0,
    sensitiveColumn = '',
    lTarget = 2,
}) {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('purpose', purpose);
    formData.append('k_target', String(kTarget));
    if (quasiIdentifiers.length) {
        formData.append('quasi_identifiers', quasiIdentifiers.join(','));
    }
    if (sensitiveColumn) {
        formData.append('sensitive_column', sensitiveColumn);
        formData.append('l_target', String(lTarget));
    }

    const res = await client.post('/api/v1/audit/residual-risk', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
    });
    return res.data;
}

/**
 * POST /api/v1/audit/residual-risk with rows supplied inline (JSON path).
 *
 * Same optional-diversity contract as the multipart call above.
 */
export async function auditResidualRiskRows({
    rows,
    purpose = 'general',
    quasiIdentifiers = [],
    kTarget = 0,
    sensitiveColumn = '',
    lTarget = 2,
    filename = 'inline-dataset',
    generalize = true,
}) {
    const payload = { purpose, rows, filename, generalize };
    if (quasiIdentifiers.length) payload.quasi_identifiers = quasiIdentifiers;
    if (kTarget) payload.k_target = kTarget;
    if (sensitiveColumn) {
        payload.sensitive_column = sensitiveColumn;
        payload.l_target = lTarget;
    }

    const res = await client.post('/api/v1/audit/residual-risk', payload);
    return res.data;
}

/** GET /api/v1/jobs/{job_id} */
export async function getJob(jobId) {
    const res = await client.get(`/api/v1/jobs/${jobId}`);
    return res.data;
}

/** GET /api/v1/modules */
export async function getModules() {
    const res = await client.get('/api/v1/modules');
    return res.data;
}

/** GET /api/v1/audit-log */
export async function getAuditLog({ limit = 100, offset = 0 } = {}) {
    const res = await client.get('/api/v1/audit-log', { params: { limit, offset } });
    return res.data;
}

/** POST /api/v1/keys/rotate */
export async function rotateKey({ label } = {}) {
    const res = await client.post('/api/v1/keys/rotate', { label });
    return res.data;
}

export default client;
