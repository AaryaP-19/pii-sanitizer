import React from 'react';
import { formatTimestampWithSeconds as formatTimestamp } from '../utils/formatDate';

const ACTION_BADGES = {
    LOGIN: 'badge-green',
    UPLOAD: 'badge-blue',
    DOWNLOAD_SANITIZED: 'badge-purple',
    DOWNLOAD_ORIGINAL: 'badge-red',
    VIEW_FILE_LIST: 'badge-yellow',
    VIEW_SANITIZED: 'badge-yellow',
    DEFAULT: 'badge-blue',
};



export default function AuditLog({ logs = [], loading = false }) {
    if (loading) {
        return (
            <div className="flex items-center justify-center py-16 gap-3 text-gray-400">
                <svg className="animate-spin w-5 h-5 text-cyber-accent" fill="none" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                </svg>
                Loading audit logs...
            </div>
        );
    }

    if (!logs || logs.length === 0) {
        return (
            <div className="text-center py-16 text-gray-500">
                <div className="text-4xl mb-3">📋</div>
                <p>No audit events recorded yet.</p>
            </div>
        );
    }

    return (
        <div className="table-container">
            <table className="table">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Timestamp</th>
                        <th>User</th>
                        <th>Action</th>
                        <th>File</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    {logs.map((log, idx) => (
                        <tr key={log.id || idx} className="animate-fade-in">
                            <td className="text-gray-500 text-xs font-mono">{log.id}</td>
                            <td className="text-xs font-mono text-gray-400 whitespace-nowrap">
                                {formatTimestamp(log.timestamp)}
                            </td>
                            <td>
                                <span className="font-medium text-white">{log.username}</span>
                            </td>
                            <td>
                                <span className={ACTION_BADGES[log.action] || ACTION_BADGES.DEFAULT}>
                                    {log.action}
                                </span>
                            </td>
                            <td className="max-w-[150px]">
                                {log.filename ? (
                                    <span className="text-xs font-mono text-gray-400 truncate block" title={log.filename}>
                                        {log.filename}
                                    </span>
                                ) : (
                                    <span className="text-gray-500">-</span>
                                )}
                            </td>
                            <td className="max-w-[250px]">
                                <span className="text-xs text-gray-500 truncate block" title={log.details}>
                                    {log.details || '-'}
                                </span>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}
