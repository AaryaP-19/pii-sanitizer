import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import FileUpload from '../components/FileUpload';
import PIIViewer from '../components/PIIViewer';
import AuditLog from '../components/AuditLog';
import ChatBot from '../components/ChatBot';
import { LoadingState, EmptyState, ErrorState } from '../components/States';
import RiskBadge from '../components/RiskBadge';
import ResidualRiskAudit from '../components/ResidualRiskAudit';

const API_BASE = 'http://localhost:8000';

/** Explain a failed dashboard fetch in terms the user can act on. */
function describeFetchError(err, what) {
    const status = err?.response?.status;
    if (status === 401) return 'Your session expired. Please log in again.';
    if (status === 403) return `You do not have permission to view the ${what}.`;
    if (!err?.response) return `Could not reach the server — is the backend running?`;
    return err.response?.data?.detail || `Could not load the ${what}.`;
}

function Stat({ label, value, sub, color = 'text-cyber-accent' }) {
    return (
        <div className="card flex flex-col gap-1 p-4 md:p-5">
            <p className="stat-label">{label}</p>
            <p className={`text-3xl font-bold tabular-nums leading-tight ${color}`}>{value}</p>
            {sub && <p className="hint-dim">{sub}</p>}
        </div>
    );
}

export default function AdminDashboard() {
    const navigate = useNavigate();
    const username = localStorage.getItem('username') || 'Admin';
    const token = localStorage.getItem('token');

    const [activeTab, setActiveTab] = useState('upload');
    const [files, setFiles] = useState([]);
    const [auditLogs, setAuditLogs] = useState([]);
    const [loadingFiles, setLoadingFiles] = useState(false);
    const [loadingLogs, setLoadingLogs] = useState(false);
    const [viewerFileId, setViewerFileId] = useState(null);
    const [viewerPiiTypes, setViewerPiiTypes] = useState({});
    const [viewerPiiCount, setViewerPiiCount] = useState(0);
    const [viewerFileType, setViewerFileType] = useState('');
    const [viewerPurpose, setViewerPurpose] = useState('general');
    const [searchQuery, setSearchQuery] = useState('');
    const [filesError, setFilesError] = useState('');
    const [logsError, setLogsError] = useState('');

    const authHeaders = useMemo(
        () => ({ headers: { Authorization: `Bearer ${token}` } }),
        [token]
    );

    const fetchFiles = useCallback(async () => {
        setLoadingFiles(true);
        setFilesError('');
        try {
            const res = await axios.get(`${API_BASE}/files/list`, authHeaders);
            setFiles(res.data);
        } catch (err) {
            // Previously swallowed, which made a broken backend look like an
            // account with no files.
            setFilesError(describeFetchError(err, 'file list'));
        } finally { setLoadingFiles(false); }
    }, [authHeaders]);

    const fetchLogs = useCallback(async () => {
        setLoadingLogs(true);
        setLogsError('');
        try {
            const res = await axios.get(`${API_BASE}/audit/logs?limit=100`, authHeaders);
            setAuditLogs(res.data);
        } catch (err) {
            setLogsError(describeFetchError(err, 'audit log'));
        } finally { setLoadingLogs(false); }
    }, [authHeaders]);

    useEffect(() => {
        fetchFiles();
        fetchLogs();
    }, [fetchFiles, fetchLogs]);

    const handleUploadSuccess = () => {
        // Refresh the supporting views, but leave the user on the result card —
        // it holds the risk breakdown and the residual-risk report they just
        // generated. They move on when they choose to.
        fetchFiles();
        fetchLogs();
    };

    const handleDownload = async (fileId, filename) => {
        try {
            const res = await axios.get(`${API_BASE}/files/download/${fileId}`, {
                ...authHeaders,
                responseType: 'blob',
            });
            const url = window.URL.createObjectURL(new Blob([res.data]));
            const link = document.createElement('a');
            link.href = url;
            link.setAttribute('download', `sanitized_${filename}`);
            document.body.appendChild(link);
            link.click();
            link.remove();
            window.URL.revokeObjectURL(url);
            fetchLogs();
        } catch (e) {
            alert('Download failed: ' + (e.response?.data?.detail || e.message));
        }
    };

    const handleOriginalDownload = async (fileId, filename) => {
        try {
            const res = await axios.get(`${API_BASE}/files/original/${fileId}`, {
                ...authHeaders,
                responseType: 'blob',
            });
            const url = window.URL.createObjectURL(new Blob([res.data]));
            const link = document.createElement('a');
            link.href = url;
            link.setAttribute('download', `original_${filename}`);
            document.body.appendChild(link);
            link.click();
            link.remove();
            window.URL.revokeObjectURL(url);
        } catch (e) {
            alert('Original download failed: ' + (e.response?.data?.detail || e.message));
        }
    };

    const openViewer = (file) => {
        const piiTypesParsed = {};
        if (file.pii_types) {
            const parts = file.pii_types.split(',');
            parts.forEach((p) => {
                const m = p.trim().match(/^([A-Z_]+)\((\d+)\)$/);
                if (m) piiTypesParsed[m[1]] = parseInt(m[2]);
            });
        }
        setViewerFileId(file.id);
        setViewerPiiTypes(piiTypesParsed);
        setViewerPiiCount(file.pii_count || 0);
        setViewerFileType(file.file_type || '');
        setViewerPurpose(file.masking_purpose || 'general');
    };

    const logout = () => {
        localStorage.clear();
        navigate('/login');
    };

    const handleClearAll = async () => {
        if (window.confirm("Are you sure? This will permanently delete all uploaded files and audit logs.")) {
            try {
                await axios.delete(`${API_BASE}/admin/clear-all`, authHeaders);
                alert("All data cleared!");
                fetchFiles();
                fetchLogs();
            } catch (error) {
                alert("Failed to clear data: " + (error.response?.data?.detail || error.message));
            }
        }
    };

    const filteredFiles = files.filter((f) =>
        f.original_filename.toLowerCase().includes(searchQuery.toLowerCase())
    );

    const totalPii = files.reduce((acc, f) => acc + (f.pii_count || 0), 0);

    // Compute highest risk level for stats badge
    const criticalCount = files.filter(f => f.risk_level === 'CRITICAL').length;
    const highCount = files.filter(f => f.risk_level === 'HIGH').length;

    const TABS = [
        { key: 'upload', label: 'Upload & Scan', icon: '📤' },
        { key: 'files', label: `Files (${files.length})`, icon: '📁' },
        { key: 'residual', label: 'Residual Risk', icon: '🧮' },
        { key: 'audit', label: `Audit Log (${auditLogs.length})`, icon: '📋' },
    ];

    return (
        <div className="min-h-screen flex">
            {/* Sidebar */}
            <aside className="w-16 md:w-64 flex-shrink-0 bg-cyber-card border-r border-cyber-border flex flex-col transition-all">
                {/* Brand */}
                <div className="p-3 md:p-6 border-b border-cyber-border">
                    <div className="flex items-center justify-center md:justify-start gap-3">
                        <div className="w-9 h-9 rounded-xl bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center shadow-cyber-glow">
                            <svg className="w-5 h-5 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                            </svg>
                        </div>
                        <div className="hidden md:block">
                            <h1 className="text-sm font-bold glow-text">PII Sanitizer</h1>
                            <p className="hint-dim">HackaMined 2026</p>
                        </div>
                    </div>
                </div>

                {/* User info */}
                <div className="px-2 md:px-4 py-3 border-b border-cyber-border">
                    <div className="flex items-center justify-center md:justify-start gap-2">
                        <div className="w-8 h-8 rounded-lg bg-cyber-accent/10 flex items-center justify-center">
                            <svg className="w-4 h-4 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                            </svg>
                        </div>
                        <div className="hidden md:block">
                            <p className="text-sm font-semibold text-white">{username}</p>
                            <span className="badge-red text-xs">Admin</span>
                        </div>
                    </div>
                </div>

                {/* Nav */}
                <nav className="flex-1 px-2 md:px-3 py-4 space-y-1">
                    {TABS.map((tab) => (
                        <button
                            key={tab.key}
                            onClick={() => setActiveTab(tab.key)}
                            title={tab.label}
                            aria-current={activeTab === tab.key ? 'page' : undefined}
                            className={`nav-item w-full justify-center md:justify-start text-left px-2 md:px-4 ${activeTab === tab.key ? 'active' : ''}`}
                        >
                            <span className="text-base">{tab.icon}</span>
                            <span className="text-sm hidden md:inline">{tab.label}</span>
                        </button>
                    ))}
                </nav>

                {/* Logout */}
                <div className="p-2 md:p-4 border-t border-cyber-border">
                    <button onClick={logout} title="Logout" className="nav-item w-full justify-center md:justify-start text-left px-2 md:px-4 text-cyber-red hover:text-red-300 hover:bg-red-900/20">
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" />
                        </svg>
                        <span className="text-sm hidden md:inline">Logout</span>
                    </button>
                </div>
            </aside>

            {/* Main content */}
            <main className="flex-1 overflow-auto">
                <div className="p-8 max-w-6xl">
                    {/* Page header */}
                    <div className="mb-8 flex justify-between items-start">
                        <div>
                            {activeTab === 'upload' && (
                                <>
                                    <h2 className="text-2xl font-bold text-white">Upload &amp; Scan</h2>
                                    <p className="text-gray-500 text-sm mt-1">Upload files to detect and mask PII automatically</p>
                                </>
                            )}
                            {activeTab === 'files' && (
                                <>
                                    <h2 className="text-2xl font-bold text-white">File Management</h2>
                                    <p className="text-gray-500 text-sm mt-1">All uploaded files with PII detection results and risk scores</p>
                                </>
                            )}
                            {activeTab === 'residual' && (
                                <>
                                    <h2 className="text-2xl font-bold text-white">Residual Risk</h2>
                                    <p className="text-gray-500 text-sm mt-1">k-anonymity and optional l-diversity on an already-masked export</p>
                                </>
                            )}
                            {activeTab === 'audit' && (
                                <>
                                    <h2 className="text-2xl font-bold text-white">Audit Logs</h2>
                                    <p className="text-gray-500 text-sm mt-1">Complete activity trail for all users</p>
                                </>
                            )}
                        </div>
                        <button
                            onClick={handleClearAll}
                            className="bg-red-600 hover:bg-red-700 text-white px-4 py-2 rounded-lg text-sm font-semibold shadow-lg shadow-red-500/20 transition-all flex items-center gap-2"
                        >
                            Clear All Data 🗑️
                        </button>
                    </div>

                    {/* Stats row */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6 md:mb-8">
                        <Stat label="Total Files" value={files.length} color="text-cyber-accent" />
                        <Stat label="PII Found" value={totalPii} color="text-cyber-red" />
                        <Stat label="Sanitized" value={files.filter((f) => f.status === 'done').length} color="text-cyber-green" />
                        <Stat
                            label="Critical / High Risk"
                            value={`${criticalCount} / ${highCount}`}
                            color={criticalCount > 0 ? 'text-red-400 animate-pulse' : 'text-orange-400'}
                        />
                    </div>

                    {/* Tab: Upload */}
                    {activeTab === 'upload' && (
                        <div className="card max-w-2xl">
                            <h3 className="section-title">
                                <svg className="w-5 h-5 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
                                </svg>
                                Upload File for PII Scanning
                            </h3>
                            <FileUpload onUploadSuccess={handleUploadSuccess} />
                        </div>
                    )}

                    {/* Tab: Files */}
                    {activeTab === 'files' && (
                        <div className="space-y-4">
                            <div className="flex items-center gap-3 mb-4">
                                <input
                                    className="input max-w-xs"
                                    placeholder="🔍 Search files..."
                                    value={searchQuery}
                                    onChange={(e) => setSearchQuery(e.target.value)}
                                />
                                <button onClick={fetchFiles} className="btn-secondary btn-sm flex items-center gap-1.5">
                                    <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                                    </svg>
                                    Refresh
                                </button>
                            </div>

                            {loadingFiles ? (
                                <LoadingState label="Loading files…" />
                            ) : filesError ? (
                                <ErrorState
                                    title="Couldn't load your files"
                                    message={filesError}
                                    onRetry={fetchFiles}
                                />
                            ) : files.length === 0 ? (
                                <EmptyState
                                    icon="📁"
                                    title="No files scanned yet"
                                    hint="Upload a document on the Upload & Scan tab to detect and mask PII."
                                    action={
                                        <button onClick={() => setActiveTab('upload')} className="btn-primary text-xs px-4 py-2 mt-1">
                                            Upload a file
                                        </button>
                                    }
                                />
                            ) : filteredFiles.length === 0 ? (
                                <EmptyState
                                    icon="🔍"
                                    title={`No files match “${searchQuery}”`}
                                    hint="Try a different search term."
                                    action={
                                        <button onClick={() => setSearchQuery('')} className="btn-secondary text-xs px-4 py-1.5 mt-1">
                                            Clear search
                                        </button>
                                    }
                                />
                            ) : (
                                <div className="table-container">
                                    <table className="table">
                                        <thead>
                                            <tr>
                                                <th>File</th>
                                                <th>Type</th>
                                                <th>PII Found</th>
                                                <th>Risk</th>
                                                <th>PII Types</th>
                                                <th>Mode</th>
                                                <th>Purpose</th>
                                                <th>Uploaded By</th>
                                                <th>Status</th>
                                                <th>Actions</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredFiles.map((file) => (
                                                <tr key={file.id}>
                                                    <td>
                                                        <span className="font-medium text-white text-sm">{file.original_filename}</span>
                                                    </td>
                                                    <td>
                                                        <span className="badge-blue">{file.file_type}</span>
                                                    </td>
                                                    <td>
                                                        <span className={`font-bold ${file.pii_count > 0 ? 'text-cyber-red' : 'text-cyber-green'}`}>
                                                            {file.pii_count}
                                                        </span>
                                                    </td>
                                                    <td>
                                                        <RiskBadge
                                                            level={file.risk_level || 'LOW'}
                                                            score={file.risk_score || 0}
                                                        />
                                                    </td>
                                                    <td className="max-w-[160px]">
                                                        <span className="text-xs text-gray-500 truncate block" title={file.pii_types}>
                                                            {file.pii_types || '—'}
                                                        </span>
                                                    </td>
                                                    <td>
                                                        <span className={
                                                            file.masking_mode === 'redact' ? 'badge-red' :
                                                                file.masking_mode === 'mask' ? 'badge-yellow' : 'badge-blue'
                                                        }>{file.masking_mode}</span>
                                                    </td>
                                                    <td>
                                                        <span className={
                                                            file.masking_purpose === 'medical' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 px-2 py-0.5 rounded text-xs' :
                                                                file.masking_purpose === 'hr' ? 'bg-blue-500/20 text-blue-400 border border-blue-500/40 px-2 py-0.5 rounded text-xs' :
                                                                    file.masking_purpose === 'legal' ? 'bg-purple-500/20 text-purple-400 border border-purple-500/40 px-2 py-0.5 rounded text-xs' :
                                                                        file.masking_purpose === 'vendor' ? 'bg-orange-500/20 text-orange-400 border border-orange-500/40 px-2 py-0.5 rounded text-xs' :
                                                                            file.masking_purpose === 'research' ? 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/40 px-2 py-0.5 rounded text-xs' :
                                                                                'bg-gray-500/20 text-gray-400 border border-gray-500/40 px-2 py-0.5 rounded text-xs'
                                                        }>{file.masking_purpose || 'general'}</span>
                                                    </td>
                                                    <td className="text-gray-400 text-sm">{file.uploaded_by}</td>
                                                    <td>
                                                        <span className={file.status === 'done' ? 'badge-green' : 'badge-yellow'}>
                                                            {file.status}
                                                        </span>
                                                    </td>
                                                    <td>
                                                        <div className="flex items-center gap-2">
                                                            <button
                                                                onClick={() => openViewer(file)}
                                                                title="View PII comparison + heatmap"
                                                                className="p-1.5 rounded-lg hover:bg-white/10 text-cyber-accent transition-colors"
                                                            >
                                                                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                                                                </svg>
                                                            </button>
                                                            <button
                                                                onClick={() => handleDownload(file.id, file.original_filename)}
                                                                title="Download sanitized file"
                                                                className="p-1.5 rounded-lg hover:bg-white/10 text-cyber-green transition-colors"
                                                            >
                                                                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
                                                                </svg>
                                                            </button>
                                                            <button
                                                                onClick={() => handleOriginalDownload(file.id, file.original_filename)}
                                                                title="Download original (admin)"
                                                                className="p-1.5 rounded-lg hover:bg-white/10 text-cyber-red transition-colors"
                                                            >
                                                                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 19a2 2 0 01-2-2V7a2 2 0 012-2h4l2 2h4a2 2 0 012 2v1M5 19h14a2 2 0 002-2v-5a2 2 0 00-2-2H9a2 2 0 00-2 2v5a2 2 0 01-2 2z" />
                                                                </svg>
                                                            </button>
                                                        </div>
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </div>
                    )}

                    {/* Tab: Residual Risk */}
                    {activeTab === 'residual' && (
                        <div className="card">
                            <ResidualRiskAudit />
                        </div>
                    )}

                    {/* Tab: Audit */}
                    {activeTab === 'audit' && (
                        <div className="space-y-4">
                            <div className="flex justify-end">
                                <button onClick={fetchLogs} className="btn-secondary btn-sm flex items-center gap-1.5">
                                    <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                                    </svg>
                                    Refresh
                                </button>
                            </div>
                            {logsError ? (
                                <ErrorState
                                    title="Couldn't load the audit log"
                                    message={logsError}
                                    onRetry={fetchLogs}
                                />
                            ) : (
                                <AuditLog logs={auditLogs} loading={loadingLogs} />
                            )}
                        </div>
                    )}
                </div>
            </main>

            {/* PII Viewer modal */}
            {viewerFileId && (
                <PIIViewer
                    fileId={viewerFileId}
                    piiTypes={viewerPiiTypes}
                    piiCount={viewerPiiCount}
                    fileType={viewerFileType}
                    maskingPurpose={viewerPurpose}
                    onClose={() => setViewerFileId(null)}
                />
            )}
            <ChatBot />
        </div>
    );
}
