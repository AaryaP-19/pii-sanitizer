import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import PIIViewer from '../components/PIIViewer';
import ChatBot from '../components/ChatBot';
import { formatTimestamp as formatDate } from '../utils/formatDate';
import { LoadingState, EmptyState, ErrorState } from '../components/States';

const API_BASE = 'http://localhost:8000';



export default function UserDashboard() {
    const navigate = useNavigate();
    const username = localStorage.getItem('username') || 'User';
    const token = localStorage.getItem('token');

    const [files, setFiles] = useState([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [search, setSearch] = useState('');
    const [filterType, setFilterType] = useState('ALL');
    const [viewerFileId, setViewerFileId] = useState(null);
    const [viewerPiiCount, setViewerPiiCount] = useState(0);
    const [viewerPurpose, setViewerPurpose] = useState('general');

    const authHeaders = useMemo(
        () => ({ headers: { Authorization: `Bearer ${token}` } }),
        [token]
    );

    const fetchFiles = useCallback(async () => {
        setLoading(true);
        setError('');
        try {
            const res = await axios.get(`${API_BASE}/files/list`, authHeaders);
            setFiles(res.data);
        } catch (err) {
            // Was swallowed: a backend outage looked like "no files available".
            const status = err?.response?.status;
            setError(
                status === 401
                    ? 'Your session expired. Please log in again.'
                    : !err?.response
                        ? 'Could not reach the server — is the backend running?'
                        : err.response?.data?.detail || 'Could not load your files.'
            );
        } finally { setLoading(false); }
    }, [authHeaders]);

    useEffect(() => { fetchFiles(); }, [fetchFiles]);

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
        } catch (e) {
            alert('Download failed: ' + (e.response?.data?.detail || e.message));
        }
    };

    const logout = () => { localStorage.clear(); navigate('/login'); };

    const fileTypes = ['ALL', ...Array.from(new Set(files.map((f) => f.file_type).filter(Boolean)))];

    const filteredFiles = files.filter((f) => {
        const matchSearch = f.original_filename.toLowerCase().includes(search.toLowerCase());
        const matchType = filterType === 'ALL' || f.file_type === filterType;
        return matchSearch && matchType;
    });

    const totalPii = files.reduce((acc, f) => acc + (f.pii_count || 0), 0);

    return (
        <div className="min-h-screen">
            {/* Top nav */}
            <header className="bg-cyber-card border-b border-cyber-border px-8 py-4 flex items-center justify-between">
                <div className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-xl bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center shadow-cyber-glow">
                        <svg className="w-4 h-4 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                        </svg>
                    </div>
                    <div>
                        <span className="font-bold glow-text text-sm">PII Sanitizer</span>
                        <span className="text-gray-500 text-xs ml-2">/ Secure Viewer</span>
                    </div>
                </div>

                <div className="flex items-center gap-4">
                    <div className="flex items-center gap-2">
                        <div className="w-7 h-7 rounded-lg bg-cyber-green/10 flex items-center justify-center">
                            <svg className="w-3.5 h-3.5 text-cyber-green" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
                            </svg>
                        </div>
                        <span className="text-sm text-white font-medium">{username}</span>
                        <span className="badge-green text-xs">Standard</span>
                    </div>
                    <button onClick={logout} className="btn-secondary btn-sm flex items-center gap-1.5">
                        <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" />
                        </svg>
                        Logout
                    </button>
                </div>
            </header>

            <div className="p-8 max-w-6xl mx-auto">
                {/* Hero info */}
                <div className="mb-8 p-5 card bg-gradient-to-r from-cyber-card to-cyber-accent/5 border-cyber-accent/30">
                    <div className="flex items-start gap-4">
                        <div className="w-12 h-12 rounded-2xl bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center flex-shrink-0">
                            <svg className="w-6 h-6 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                            </svg>
                        </div>
                        <div>
                            <h2 className="text-lg font-bold text-white">Sanitized Files Portal</h2>
                            <p className="text-sm text-gray-400 mt-1">
                                You have access to <span className="text-cyber-green font-semibold">sanitized (PII-free)</span> files only.
                                All sensitive personal information has been removed before making files available to you.
                            </p>
                        </div>
                    </div>
                </div>

                {/* Stats */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-6 md:mb-8">
                    <div className="card">
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-1">Available Files</p>
                        <p className="text-3xl font-bold text-cyber-accent">{files.length}</p>
                    </div>
                    <div className="card">
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-1">PII Items Removed</p>
                        <p className="text-3xl font-bold text-cyber-green">{totalPii}</p>
                    </div>
                    <div className="card">
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-1">Protection Status</p>
                        <div className="flex items-center gap-2 mt-1">
                            <span className="status-dot bg-cyber-green" />
                            <span className="text-cyber-green font-bold">Active</span>
                        </div>
                    </div>
                </div>

                {/* Filters */}
                <div className="flex items-center gap-3 mb-5 flex-wrap">
                    <input
                        className="input max-w-xs"
                        placeholder="🔍 Search files..."
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                    />
                    <div className="flex gap-2 flex-wrap">
                        {fileTypes.map((t) => (
                            <button
                                key={t}
                                onClick={() => setFilterType(t)}
                                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${filterType === t
                                    ? 'bg-cyber-accent text-cyber-bg'
                                    : 'bg-cyber-card border border-cyber-border text-gray-400 hover:border-cyber-accent/50'
                                    }`}
                            >
                                {t}
                            </button>
                        ))}
                    </div>
                    <button onClick={fetchFiles} className="btn-secondary btn-sm ml-auto flex items-center gap-1.5">
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                        </svg>
                        Refresh
                    </button>
                </div>

                {/* Files grid */}
                {loading ? (
                    <LoadingState label="Loading files…" />
                ) : error ? (
                    <ErrorState
                        title="Couldn't load your files"
                        message={error}
                        onRetry={fetchFiles}
                    />
                ) : files.length === 0 ? (
                    <EmptyState
                        icon="🔒"
                        title="No files available"
                        hint="Files appear here once an admin uploads and processes them."
                    />
                ) : filteredFiles.length === 0 ? (
                    <EmptyState
                        icon="🔍"
                        title="No files match your filters"
                        hint="Try a different search term or file type."
                        action={
                            <button
                                onClick={() => { setSearch(''); setFilterType('ALL'); }}
                                className="btn-secondary text-xs px-4 py-1.5 mt-1"
                            >
                                Clear filters
                            </button>
                        }
                    />
                ) : (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                        {filteredFiles.map((file) => {
                            const extIcon = {
                                PDF: '📄', DOCX: '📝', CSV: '📊', SQL: '🗄️', TXT: '📃', JSON: '🔧',
                            };
                            return (
                                <div key={file.id} className="card hover:border-cyber-accent/30 transition-all group animate-fade-in">
                                    <div className="flex items-start justify-between mb-4">
                                        <div className="text-3xl">{extIcon[file.file_type] || '📁'}</div>
                                        <span className="badge-green">🔒 Sanitized</span>
                                    </div>

                                    <h3 className="font-semibold text-white text-sm mb-1 truncate" title={file.original_filename}>
                                        {file.original_filename}
                                    </h3>
                                    <p className="text-xs text-gray-500 mb-3">
                                        Uploaded by <span className="text-gray-400">{file.uploaded_by}</span>
                                        {' · '}{formatDate(file.upload_time)}
                                    </p>

                                    <div className="flex items-center gap-2 mb-4 text-xs text-gray-500">
                                        <span className="badge-blue">{file.file_type}</span>
                                        <span className={file.masking_mode === 'redact' ? 'badge-red' : file.masking_mode === 'mask' ? 'badge-yellow' : 'badge-blue'}>
                                            {file.masking_mode}
                                        </span>
                                        <span className="text-cyber-red font-semibold">{file.pii_count} PII removed</span>
                                    </div>

                                    <div className="flex gap-2">
                                        <button
                                            onClick={() => {
                                                setViewerFileId(file.id);
                                                setViewerPiiCount(file.pii_count || 0);
                                                setViewerPurpose(file.masking_purpose || 'general');
                                            }}
                                            className="btn-secondary btn-sm flex-1 flex items-center justify-center gap-1.5"
                                        >
                                            <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                                            </svg>
                                            Preview
                                        </button>
                                        <button
                                            onClick={() => handleDownload(file.id, file.original_filename)}
                                            className="btn-success btn-sm flex-1 flex items-center justify-center gap-1.5"
                                        >
                                            <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
                                            </svg>
                                            Download
                                        </button>
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                )}
            </div>

            {/* PII Viewer modal (sanitized only for users) */}
            {viewerFileId && (
                <PIIViewer
                    fileId={viewerFileId}
                    piiTypes={{}}
                    piiCount={viewerPiiCount}
                    maskingPurpose={viewerPurpose}
                    onClose={() => setViewerFileId(null)}
                />
            )}
            <ChatBot />
        </div>
    );
}
