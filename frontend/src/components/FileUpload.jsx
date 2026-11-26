import React, { useState, useCallback, useRef } from 'react';
import { sanitizeFile, describeApiError, isApiKeyConfigured } from '../api/piiApi';
import ResidualRiskReport from './ResidualRiskReport';
import RiskBadge from './RiskBadge';
import SensitiveColumnPicker from './SensitiveColumnPicker';
import { InlineError } from './States';

const MASKING_MODES = [
    {
        value: 'redact',
        label: 'Redact',
        desc: 'Replace with [REDACTED]',
        color: 'text-red-400 border-red-500/50 bg-red-500/5',
        icon: '🚫',
    },
    {
        value: 'mask',
        label: 'Mask',
        desc: 'Partial masking (98765*****)',
        color: 'text-yellow-400 border-yellow-500/50 bg-yellow-500/5',
        icon: '🎭',
    },
    {
        value: 'tokenize',
        label: 'Tokenize',
        desc: 'Replace with TOKEN_001...',
        color: 'text-blue-400 border-blue-500/50 bg-blue-500/5',
        icon: '🏷️',
    },
];

// Mirrors the min_k_target each backend purpose module declares
// (GET /api/v1/modules is the source of truth; this is display-only).
const MIN_K = { general: 10, medical: 5, hr: 5, legal: 3, vendor: 20, research: 5 };

const MASKING_PURPOSES = [
    { id: 'general', label: 'General Def', icon: '🌍', desc: 'Mask all PII', color: 'text-gray-400 border-gray-500/50 bg-gray-500/5' },
    { id: 'medical', label: 'Medical Staff', icon: '🏥', desc: 'Keeps health/name', color: 'text-emerald-400 border-emerald-500/50 bg-emerald-500/5' },
    { id: 'hr', label: 'HR Department', icon: '👥', desc: 'Keeps salary/name', color: 'text-blue-400 border-blue-500/50 bg-blue-500/5' },
    { id: 'legal', label: 'Legal Team', icon: '⚖️', desc: 'Keeps identity info', color: 'text-purple-400 border-purple-500/50 bg-purple-500/5' },
    { id: 'vendor', label: 'Vendor / Third Party', icon: '🤝', desc: 'Strictest masking', color: 'text-orange-400 border-orange-500/50 bg-orange-500/5' },
    { id: 'research', label: 'Research', icon: '🔬', desc: 'Keeps medical/loc', color: 'text-yellow-400 border-yellow-500/50 bg-yellow-500/5' },
];

export default function FileUpload({ onUploadSuccess }) {
    const [dragActive, setDragActive] = useState(false);
    const [selectedFile, setSelectedFile] = useState(null);
    const [maskingMode, setMaskingMode] = useState('redact');
    const [maskingPurpose, setMaskingPurpose] = useState('general');
    const [sensitiveColumn, setSensitiveColumn] = useState('');
    const [lTarget, setLTarget] = useState(2);
    const [uploading, setUploading] = useState(false);
    const [progress, setProgress] = useState(0);
    const [result, setResult] = useState(null);
    const [error, setError] = useState('');
    const inputRef = useRef(null);

    const ACCEPTED = '.pdf,.docx,.doc,.csv,.sql,.txt,.json,.xlsx,.xls';

    const handleDrag = useCallback((e) => {
        e.preventDefault();
        e.stopPropagation();
        if (e.type === 'dragenter' || e.type === 'dragover') setDragActive(true);
        else setDragActive(false);
    }, []);

    const handleDrop = useCallback((e) => {
        e.preventDefault();
        e.stopPropagation();
        setDragActive(false);
        const file = e.dataTransfer.files?.[0];
        if (file) {
            setSelectedFile(file);
            setSensitiveColumn('');
            setError(validate(file));
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const handleChange = (e) => {
        const file = e.target.files?.[0];
        if (!file) return;
        setSelectedFile(file);
        setSensitiveColumn('');
        setError(validate(file));
    };

    const getFileIcon = (name) => {
        const ext = name?.split('.').pop()?.toLowerCase();
        const icons = {
            pdf: '📄', docx: '📝', doc: '📝', csv: '📊',
            sql: '🗄️', txt: '📃', json: '🔧',
            xlsx: '📊', xls: '📊',
        };
        return icons[ext] || '📁';
    };

    const formatSize = (bytes) => {
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    };

    const MAX_UPLOAD_MB = 25;   // matches the API's PII_MAX_UPLOAD_MB cap

    /** Reject the obvious mistakes before spending a round trip on them. */
    const validate = (file) => {
        if (!file) return 'Choose a file first.';
        if (file.size === 0) return `"${file.name}" is empty (0 bytes).`;
        if (file.size > MAX_UPLOAD_MB * 1024 * 1024) {
            return `"${file.name}" is ${(file.size / 1024 / 1024).toFixed(1)} MB — the limit is ${MAX_UPLOAD_MB} MB.`;
        }
        const ext = '.' + (file.name.split('.').pop() || '').toLowerCase();
        if (!ACCEPTED.split(',').includes(ext)) {
            return `${ext} files are not supported. Accepted: ${ACCEPTED.replace(/,/g, ', ')}`;
        }
        return '';
    };

    const handleUpload = async () => {
        const problem = validate(selectedFile);
        if (problem) { setError(problem); return; }
        setError('');
        setResult(null);
        setUploading(true);
        setProgress(10);

        try {
            setProgress(30);
            // Goes through the public v1 API with the app's own key — the same
            // path any other client takes.
            const data = await sanitizeFile({
                file: selectedFile,
                purpose: maskingPurpose,
                mode: maskingMode,
                runResidualRisk: true,
                sensitiveColumn,
                lTarget,
                onUploadProgress: (e) => {
                    if (!e.total) return;
                    setProgress(Math.round((e.loaded / e.total) * 40) + 30);
                },
            });
            setProgress(100);
            setResult(data);
            onUploadSuccess?.(data);
        } catch (err) {
            setError(describeApiError(err));
        } finally {
            setUploading(false);
        }
    };

    const detectedCount =
        result?.detected_count ??
        Object.values(result?.entity_counts || {}).reduce((a, b) => a + b, 0);
    const exemptCount = result?.exempt_count ?? Math.max(0, detectedCount - (result?.pii_count || 0));

    const reset = () => {
        setSelectedFile(null);
        setSensitiveColumn('');
        setResult(null);
        setError('');
        setProgress(0);
    };

    return (
        <div className="space-y-6">
            {!isApiKeyConfigured() && (
                <div className="bg-yellow-900/20 border border-yellow-700/50 text-yellow-300 text-sm px-4 py-3 rounded-lg">
                    No API key configured. Start the backend once to generate
                    <span className="font-mono"> frontend/.env.local</span>, then restart the
                    dev server.
                </div>
            )}

            {/* Upload Zone */}
            {!result && (
                <>
                    <div
                        className={`drop-zone ${dragActive ? 'active' : ''}`}
                        onDragEnter={handleDrag}
                        onDragLeave={handleDrag}
                        onDragOver={handleDrag}
                        onDrop={handleDrop}
                        onClick={() => inputRef.current?.click()}
                    >
                        <input
                            ref={inputRef}
                            type="file"
                            className="hidden"
                            accept={ACCEPTED}
                            onChange={handleChange}
                        />
                        <div className="flex flex-col items-center gap-3">
                            {selectedFile ? (
                                <>
                                    <div className="text-5xl">{getFileIcon(selectedFile.name)}</div>
                                    <div>
                                        <p className="text-white font-semibold">{selectedFile.name}</p>
                                        <p className="text-gray-500 text-sm">{formatSize(selectedFile.size)}</p>
                                    </div>
                                    <span className="badge-green">File selected</span>
                                </>
                            ) : (
                                <>
                                    <div className="w-16 h-16 rounded-2xl bg-cyber-accent/10 border border-cyber-accent/20 flex items-center justify-center">
                                        <svg className="w-7 h-7 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
                                        </svg>
                                    </div>
                                    <div>
                                        <p className="text-white font-semibold">Drop your file here</p>
                                        <p className="text-gray-500 text-sm">or click to browse</p>
                                    </div>
                                    <p className="text-xs text-gray-500 text-center">
                                        PDF · DOCX · CSV · SQL · TXT · JSON · XLSX
                                    </p>
                                </>
                            )}
                        </div>
                    </div>

                    {/* Recipient Type (Masking Purpose) selector */}
                    <div>
                        <label className="label-field">
                            <span className="text-sm normal-case tracking-normal text-gray-200">
                                🎯 Who is this data for?
                            </span>
                            <span className="block hint font-normal normal-case tracking-normal mt-1">
                                Each recipient keeps different fields readable and demands a different k-anonymity floor.
                            </span>
                        </label>
                        <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-6">
                            {MASKING_PURPOSES.map((p) => (
                                <button
                                    key={p.id}
                                    type="button"
                                    aria-pressed={maskingPurpose === p.id}
                                    onClick={() => setMaskingPurpose(p.id)}
                                    disabled={uploading}
                                    className={`option-card ${maskingPurpose === p.id ? 'option-card-selected' : ''} disabled:opacity-50`}
                                >
                                    {maskingPurpose === p.id && (
                                        <span className="option-check" aria-hidden="true">✓</span>
                                    )}
                                    <div className="flex items-center gap-2 mb-1 pr-5">
                                        <span className="text-lg leading-none">{p.icon}</span>
                                        <span className="font-semibold text-sm truncate">{p.label}</span>
                                    </div>
                                    <div className="text-xs text-gray-400 truncate">{p.desc}</div>
                                    <div className="text-[10px] font-mono text-gray-500 mt-1">
                                        needs k ≥ {MIN_K[p.id]}
                                    </div>
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Masking Mode selector */}
                    <div>
                        <label className="label-field">
                            <span className="text-sm normal-case tracking-normal text-gray-200">
                                🛡️ How should PII be replaced?
                            </span>
                        </label>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                            {MASKING_MODES.map((m) => (
                                <button
                                    key={m.value}
                                    type="button"
                                    aria-pressed={maskingMode === m.value}
                                    onClick={() => setMaskingMode(m.value)}
                                    disabled={uploading}
                                    className={`option-card ${maskingMode === m.value ? 'option-card-selected' : ''} disabled:opacity-50`}
                                >
                                    {maskingMode === m.value && (
                                        <span className="option-check" aria-hidden="true">✓</span>
                                    )}
                                    <div className="text-lg mb-1 leading-none">{m.icon}</div>
                                    <div className="font-semibold text-sm">{m.label}</div>
                                    <div className="text-xs text-gray-400">{m.desc}</div>
                                </button>
                            ))}
                        </div>
                    </div>

                    <SensitiveColumnPicker
                        file={selectedFile}
                        value={sensitiveColumn}
                        lTarget={lTarget}
                        onChange={setSensitiveColumn}
                        onLTargetChange={setLTarget}
                        disabled={uploading}
                    />

                    <InlineError message={error} />

                    {uploading && (
                        <div className="space-y-2">
                            <div className="flex justify-between text-sm text-gray-400">
                                <span>🔍 Detecting &amp; masking PII...</span>
                                <span>{progress}%</span>
                            </div>
                            <div className="progress-bar">
                                <div className="progress-fill" style={{ width: `${progress}%` }} />
                            </div>
                        </div>
                    )}

                    <button
                        onClick={handleUpload}
                        disabled={!selectedFile || uploading}
                        className="btn-primary w-full flex items-center justify-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                        {uploading ? (
                            <>
                                <svg className="animate-spin w-4 h-4" fill="none" viewBox="0 0 24 24">
                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                                </svg>
                                Processing...
                            </>
                        ) : (
                            <>
                                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                                </svg>
                                Scan &amp; Sanitize
                            </>
                        )}
                    </button>
                </>
            )}

            {/* Result Card */}
            {result && (
                <div className="animate-fade-in space-y-4">
                    <div className="bg-green-900/20 border border-green-700/50 rounded-xl p-5">
                        <div className="flex items-center gap-3 mb-4">
                            <div className="w-10 h-10 rounded-xl bg-green-500/20 flex items-center justify-center">
                                <svg className="w-5 h-5 text-cyber-green" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                                </svg>
                            </div>
                            <div>
                                <h3 className="h-section">Sanitization complete</h3>
                                <p className="hint">{selectedFile?.name || 'File'} processed and stored securely</p>
                            </div>
                        </div>

                        {/* Detected vs masked are different numbers: a purpose module
                            can deliberately leave types readable. Showing only one of
                            them made "0 found" sit next to "CRITICAL risk". */}
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
                            <div className="metric-tile">
                                <p className="stat-label">Detected</p>
                                <p className="stat-value text-cyber-red">{detectedCount}</p>
                                <p className="hint-dim">PII items found</p>
                            </div>
                            <div className="metric-tile">
                                <p className="stat-label">Masked</p>
                                <p className="stat-value text-cyber-green">{result.pii_count}</p>
                                <p className="hint-dim">
                                    {exemptCount > 0 ? `${exemptCount} kept for ${result.purpose}` : 'all occurrences'}
                                </p>
                            </div>
                            <div className="metric-tile">
                                <p className="stat-label">File type</p>
                                <p className="stat-value text-cyber-accent">{result.file_type}</p>
                                <p className="hint-dim">{result.mode} mode</p>
                            </div>
                            <div className="metric-tile">
                                <p className="stat-label">Risk</p>
                                <div className="pt-1">
                                    <RiskBadge level={result.risk?.level} score={result.risk?.score} />
                                </div>
                                <p className="hint-dim">from detected PII</p>
                            </div>
                        </div>

                        {exemptCount > 0 && (
                            <div className="flex items-start gap-2 bg-cyber-accent/5 border border-cyber-accent/30 rounded-lg px-3 py-2 mb-4">
                                <span aria-hidden="true">ℹ️</span>
                                <p className="hint">
                                    The <span className="font-semibold text-gray-200">{result.purpose}</span> module
                                    keeps {exemptCount} detected item{exemptCount === 1 ? '' : 's'} readable on purpose,
                                    which is why the risk score is higher than the masked count.
                                </p>
                            </div>
                        )}

                        {result.entity_counts && Object.keys(result.entity_counts).length > 0 && (
                            <div className="mb-4">
                                <p className="label-field">PII types detected</p>
                                <div className="flex flex-wrap gap-2">
                                    {Object.entries(result.entity_counts).map(([type, count]) => (
                                        <span key={type} className="badge-red">
                                            {type}: {count}
                                        </span>
                                    ))}
                                </div>
                            </div>
                        )}

                        <p className="hint-dim mb-1 font-mono break-all">
                            purpose={result.purpose} · mode={result.mode} · job={result.job_id}
                        </p>
                    </div>

                    {/* k-anonymity audit of the masked output */}
                    <ResidualRiskReport report={result.residual_risk} />

                    {!result.residual_risk && (
                        <p className="hint-dim text-center">
                            The residual-risk check applies to tabular files (CSV, XLSX, SQL).
                        </p>
                    )}

                    <button onClick={reset} className="btn-secondary w-full">
                        ↑ Upload Another File
                    </button>
                </div>
            )}
        </div>
    );
}
