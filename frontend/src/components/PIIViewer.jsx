import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { exemptTypesFor, loadPurposeModules } from '../api/purposeModules';
import {
    BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
    Cell, ResponsiveContainer,
} from 'recharts';

const API_BASE = 'http://localhost:8000';

const PII_COLORS = {
    NAME: '#ff3366',
    EMAIL: '#ff6b35',
    PHONE: '#ffd700',
    AADHAAR: '#ff4444',
    PAN: '#ff8c00',
    CREDIT_CARD: '#e91e63',
    BANK_ACCOUNT: '#9c27b0',
    IP_ADDRESS: '#00bcd4',
    DOB: '#f44336',
    CVV: '#ff1744',
    PIN_CODE: '#ff9800',
    ADDRESS: '#ff5722',
    VOTER_ID: '#8bc34a',
    DRIVING_LICENSE: '#4caf50',
    GSTIN: '#009688',
    VEHICLE_REG: '#00bcd4',
    CARD_EXPIRY: '#e91e63',
    SALARY: '#4caf50',
    MAC_ADDRESS: '#00bcd4',
    IMEI: '#3f51b5',
    GPS_COORDINATES: '#ffeb3b',
    BLOOD_GROUP: '#f44336',
    MEDICAL_RECORD: '#e91e63',
    PATIENT_ID: '#ff5722',
    PASSPORT: '#673ab7',
    UPI_ID: '#2196f3',
    IFSC: '#03a9f4',
    TRANSACTION_ID: '#607d8b',
    MOBILE_INTL: '#ffeb3b',
    TAN: '#ff9800',
    DEFAULT: '#ff3366',
};

// Vivid chart colours cycle (distinct from PII_COLORS above)
const CHART_COLORS = [
    '#06b6d4', '#f59e0b', '#ef4444', '#10b981',
    '#8b5cf6', '#f97316', '#ec4899', '#14b8a6',
];

/** Turn a failed preview request into something a user can act on. */
function describeError(err, which) {
    const status = err?.response?.status;
    if (status === 404) return `The ${which} file is no longer on disk.`;
    if (status === 401) return 'Your session expired — please log in again.';
    if (status === 403) return `You do not have permission to view the ${which} file.`;
    if (!err?.response) return 'Could not reach the server. Is the backend running?';
    return err.response?.data?.detail || `Could not load the ${which} preview.`;
}

/* Custom tooltip for bar chart */
function CustomBarTooltip({ active, payload }) {
    if (active && payload && payload.length) {
        const d = payload[0];
        return (
            <div className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-xs shadow-xl">
                <p style={{ color: d.fill }} className="font-bold">{d.payload.type}</p>
                <p className="text-gray-300">{d.value} found</p>
            </div>
        );
    }
    return null;
}

export default function PIIViewer({ fileId, piiTypes = {}, piiCount = 0, fileType = '', maskingPurpose = 'general', onClose }) {
    const [originalText, setOriginalText] = useState('');
    const [sanitizedText, setSanitizedText] = useState('');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [originalDenied, setOriginalDenied] = useState(false);
    // eslint-disable-next-line no-unused-vars
    const [modulesVersion, setModulesVersion] = useState(0);
    const [activeTab, setActiveTab] = useState('both'); // 'both' | 'original' | 'sanitized'

    const token = localStorage.getItem('token');
    const isAdmin = localStorage.getItem('role') === 'admin';
    const isImage = fileType?.toUpperCase() === 'IMAGE';

    useEffect(() => {
        if (!fileId) return;
        loadPreviews();
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [fileId]);

    // Purpose exemptions are defined by the backend; pull them rather than
    // keeping a second copy here that can drift.
    useEffect(() => {
        loadPurposeModules().then(() => setModulesVersion((v) => v + 1));
    }, []);

    const loadPreviews = async () => {
        setLoading(true);
        setError('');
        setOriginalDenied(false);

        const auth = { headers: { Authorization: `Bearer ${token}` } };

        // The original is admin-only, so don't even ask when we know the answer.
        const originalRequest = isAdmin
            ? axios.get(`${API_BASE}/files/preview/${fileId}`, auth)
            : Promise.reject({ response: { status: 403 } });

        const [orig, san] = await Promise.allSettled([
            originalRequest,
            axios.get(`${API_BASE}/files/sanitized-preview/${fileId}`, auth),
        ]);

        if (orig.status === 'fulfilled') {
            setOriginalText(orig.value.data.text || '');
        } else {
            setOriginalText('');
            // 403 is expected for non-admins — that's a permission state, not a
            // fault. Anything else is a genuine failure worth reporting.
            if (orig.reason?.response?.status === 403) {
                setOriginalDenied(true);
            } else {
                setError(describeError(orig.reason, 'original'));
            }
        }

        if (san.status === 'fulfilled') {
            setSanitizedText(san.value.data.text || '');
        } else {
            setSanitizedText('');
            setError(describeError(san.reason, 'sanitized'));
        }

        setLoading(false);
    };

    const piiEntries = Object.entries(piiTypes);
    const chartData = piiEntries.map(([type, count]) => ({ type, count }));

    const TABS = [
        { key: 'both', label: 'Side by Side' },
        { key: 'original', label: 'Original Only' },
        { key: 'sanitized', label: 'Sanitized Only' },
    ];

    const preservedTypes = exemptTypesFor(maskingPurpose);
    const preservedInFile = piiEntries.filter(([type]) => preservedTypes.includes(type));
    const isExempt = preservedInFile.length > 0;

    /* ── helpers ── */
    const originalLabel = isImage ? 'OCR Extracted Text (original)' : 'Original (contains PII)';
    const originalEmpty = isImage
        ? 'Original image file — text was extracted via OCR. Upload a scanned document for best results.'
        : originalDenied
            ? 'The unmasked original is restricted to admin accounts.'
            : 'No original preview available for this file.';

    const noOcrMessage = !originalText.trim() || originalText.trim() === '[No text extracted from image]';

    return (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
            <div
                className="bg-cyber-card border border-cyber-border rounded-2xl w-full max-w-6xl flex flex-col shadow-cyber-glow overflow-hidden"
                style={{ height: '90vh', maxHeight: '90vh' }}
            >
                {/* ── Header ──────────────────────────────────────────────── */}
                <div className="flex items-center justify-between px-6 py-4 border-b border-cyber-border flex-shrink-0">
                    <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded-lg bg-cyber-accent/10 flex items-center justify-center">
                            <svg className="w-4 h-4 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                            </svg>
                        </div>
                        <div>
                            <h2 className="text-lg font-bold text-white">PII Analysis Viewer</h2>
                            <p className="text-xs text-gray-500">
                                {isImage ? 'Image · OCR Text Extraction' : 'Original vs Sanitized Comparison'}
                            </p>
                        </div>
                    </div>
                    <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors p-2 rounded-lg hover:bg-white/5">
                        <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                        </svg>
                    </button>
                </div>

                {/* ── PII Badges ───────────────────────────────────────────── */}
                <div className="px-6 py-3 border-b border-cyber-border bg-black/20 flex-shrink-0">
                    {/* Purpose Badge Header */}
                    <div className="flex items-center gap-3 mb-3">
                        <span className="text-gray-400 text-sm font-semibold">Masking Purpose:</span>
                        <span className="px-3 py-1 bg-cyber-accent/20 text-cyber-accent border border-cyber-accent/30 rounded-full text-xs font-bold uppercase tracking-wider">
                            {maskingPurpose}
                        </span>
                    </div>

                    {isExempt && (
                        <div className="flex items-center gap-3 mb-4 p-3 bg-cyber-green/10 border border-cyber-green/30 rounded-lg">
                            <span className="text-lg">🛡️</span>
                            <div>
                                <p className="text-cyber-green text-sm font-semibold mb-1">Preserved PII for {maskingPurpose}</p>
                                <div className="flex flex-wrap gap-2">
                                    {preservedInFile.map(([type, count]) => (
                                        <span key={type} className="badge-green">{type} ({count})</span>
                                    ))}
                                </div>
                            </div>
                        </div>
                    )}

                    <div className="flex items-center gap-4 flex-wrap">
                        <div className="flex items-center gap-2">
                            <span className="text-sm text-gray-400">Total PII found:</span>
                            <span className="text-cyber-red font-bold text-lg">{piiCount}</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                            {piiEntries.length > 0 ? piiEntries.map(([type, count]) => (
                                <span
                                    key={type}
                                    className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium"
                                    style={{
                                        backgroundColor: `${PII_COLORS[type] || PII_COLORS.DEFAULT}20`,
                                        color: PII_COLORS[type] || PII_COLORS.DEFAULT,
                                        border: `1px solid ${PII_COLORS[type] || PII_COLORS.DEFAULT}40`,
                                    }}
                                >
                                    {type}: {count}
                                </span>
                            )) : (
                                <span className="badge-green">No PII detected</span>
                            )}
                        </div>
                    </div>
                </div>

                {/* ── Tab bar ──────────────────────────────────────────────── */}
                <div className="px-6 py-3 flex gap-2 border-b border-cyber-border flex-shrink-0">
                    {TABS.map((tab) => (
                        <button
                            key={tab.key}
                            onClick={() => setActiveTab(tab.key)}
                            className={`px-4 py-1.5 rounded-lg text-sm font-medium transition-all ${activeTab === tab.key
                                ? 'bg-cyber-accent text-cyber-bg'
                                : 'text-gray-400 hover:text-white hover:bg-white/5'
                                }`}
                        >
                            {tab.label}
                        </button>
                    ))}
                </div>

                {/* Scope scroll to Inner Content & Chart */}
                <div className="flex-1 overflow-y-auto min-h-0 flex flex-col">
                    {/* ── Content (Panels) ──────────────────────────────────────────────── */}
                    <div className="p-4 flex-shrink-0">
                        {loading ? (
                            <div className="flex items-center justify-center py-20 gap-3 text-gray-400">
                                <svg className="animate-spin w-5 h-5 text-cyber-accent" fill="none" viewBox="0 0 24 24">
                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                                </svg>
                                Loading file content...
                            </div>
                        ) : error && !sanitizedText && !originalText ? (
                            <div className="flex flex-col items-center justify-center py-16 gap-3 text-center">
                                <div className="w-12 h-12 rounded-full bg-red-500/10 border border-red-500/30 flex items-center justify-center">
                                    <svg className="w-6 h-6 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                                            d="M12 9v2m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                                    </svg>
                                </div>
                                <p className="text-sm font-semibold text-red-300">Preview unavailable</p>
                                <p className="text-xs text-gray-500 max-w-sm">{error}</p>
                                <button onClick={loadPreviews} className="btn-secondary mt-1 text-xs px-4 py-1.5">
                                    Try again
                                </button>
                            </div>
                        ) : (
                            <div className={activeTab === 'both' ? 'grid grid-cols-1 lg:grid-cols-2 gap-4' : 'flex flex-col'}>
                                {error && (
                                    <div className="lg:col-span-2 flex items-center gap-2 bg-red-900/20 border border-red-700/40 text-red-300 text-xs px-3 py-2 rounded-lg">
                                        <svg className="w-4 h-4 flex-shrink-0" fill="currentColor" viewBox="0 0 20 20">
                                            <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clipRule="evenodd" />
                                        </svg>
                                        {error}
                                    </div>
                                )}

                                {/* Original panel */}
                                {(activeTab === 'both' || activeTab === 'original') && (
                                    <div className="flex flex-col">
                                        <div className="flex items-center gap-2 mb-2 flex-shrink-0">
                                            <span className="w-2 h-2 rounded-full bg-cyber-red" />
                                            <h3 className="text-sm font-semibold text-cyber-red">{originalLabel}</h3>
                                        </div>
                                        <div
                                            className="bg-red-900/10 border border-red-700/30 rounded-xl p-4 overflow-y-auto h-[500px] min-h-[500px]"
                                        >
                                            {originalText && !noOcrMessage ? (
                                                <pre className="whitespace-pre-wrap text-sm text-gray-300 font-mono leading-relaxed">
                                                    {originalText}
                                                </pre>
                                            ) : isImage && noOcrMessage ? (
                                                <div className="flex flex-col items-center justify-center h-full gap-3 text-center">
                                                    <span className="text-4xl">🖼️</span>
                                                    <p className="text-yellow-400 font-semibold text-sm">No readable text found in this image.</p>
                                                    <p className="text-gray-500 text-xs max-w-xs">
                                                        Try uploading a clearer image or a document scan (e.g. Aadhaar card scan, PAN card screenshot).
                                                        PyMuPDF cannot OCR regular photos.
                                                    </p>
                                                </div>
                                            ) : (
                                                <p className="text-gray-500 italic text-sm">{originalEmpty}</p>
                                            )}
                                        </div>
                                    </div>
                                )}

                                {/* Sanitized panel */}
                                {(activeTab === 'both' || activeTab === 'sanitized') && (
                                    <div className="flex flex-col">
                                        <div className="flex items-center gap-2 mb-2 flex-shrink-0">
                                            <span className="w-2 h-2 rounded-full bg-cyber-green" />
                                            <h3 className="text-sm font-semibold text-cyber-green">
                                                {isImage ? 'OCR Text — Sanitized (PII removed)' : 'Sanitized (PII removed)'}
                                            </h3>
                                        </div>
                                        <div
                                            className="bg-green-900/10 border border-green-700/30 rounded-xl p-4 overflow-y-auto h-[500px] min-h-[500px]"
                                        >
                                            {sanitizedText ? (
                                                <pre className="whitespace-pre-wrap text-sm text-gray-300 font-mono leading-relaxed">
                                                    {sanitizedText}
                                                </pre>
                                            ) : (
                                                <p className="text-gray-500 italic text-sm">No sanitized preview available.</p>
                                            )}
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}
                    </div>

                    {/* ── Bar Chart (always visible when PII found) ────────────── */}
                    {piiCount > 0 && chartData.length > 0 && (
                        <div className="px-6 pt-6 pb-6 border-t border-cyber-border bg-black/10 flex-shrink-0 mt-2">
                            <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-4">
                                PII Type Distribution
                            </p>
                            <ResponsiveContainer width="100%" height={250}>
                                <BarChart
                                    data={chartData}
                                    margin={{ top: 20, right: 10, left: -20, bottom: 0 }}
                                    barCategoryGap="28%"
                                    style={{ background: '#0f172a', borderRadius: 8 }}
                                >
                                    <CartesianGrid strokeDasharray="3 3" stroke="#ffffff08" vertical={false} />
                                    <XAxis
                                        dataKey="type"
                                        tick={{ fill: '#9ca3af', fontSize: 10 }}
                                        axisLine={false}
                                        tickLine={false}
                                    />
                                    <YAxis
                                        allowDecimals={false}
                                        tick={{ fill: '#6b7280', fontSize: 10 }}
                                        axisLine={false}
                                        tickLine={false}
                                    />
                                    <Tooltip
                                        content={<CustomBarTooltip />}
                                        cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                                    />
                                    <Bar
                                        dataKey="count"
                                        radius={[4, 4, 0, 0]}
                                        label={{ position: 'top', fontSize: 11, fill: '#d1d5db' }}
                                    >
                                        {chartData.map((entry, idx) => (
                                            <Cell
                                                key={entry.type}
                                                fill={CHART_COLORS[idx % CHART_COLORS.length]}
                                                fillOpacity={0.85}
                                            />
                                        ))}
                                    </Bar>
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}
