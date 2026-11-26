import React from 'react';

/**
 * The three states every data view needs: loading, empty, and failed.
 *
 * These used to be ad-hoc per screen (or missing entirely — a failed fetch
 * rendered as a normal "nothing here yet" message), so they are centralised
 * here to keep spacing, type scale and tone identical everywhere.
 */

export function Spinner({ className = 'w-5 h-5' }) {
    return (
        <svg className={`animate-spin ${className}`} fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path
                className="opacity-75"
                fill="currentColor"
                d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"
            />
        </svg>
    );
}

export function LoadingState({ label = 'Loading…', hint }) {
    return (
        <div
            className="flex flex-col items-center justify-center gap-3 py-16 px-6 text-center"
            role="status"
            aria-live="polite"
        >
            <Spinner className="w-6 h-6 text-cyber-accent" />
            <p className="text-sm font-medium text-gray-300">{label}</p>
            {hint && <p className="text-xs text-gray-500 max-w-xs">{hint}</p>}
        </div>
    );
}

export function EmptyState({ icon = '📭', title, hint, action }) {
    return (
        <div className="flex flex-col items-center justify-center gap-3 py-16 px-6 text-center">
            <div
                className="w-14 h-14 rounded-2xl bg-white/5 border border-cyber-border flex items-center justify-center text-2xl"
                aria-hidden="true"
            >
                {icon}
            </div>
            <div className="space-y-1">
                <p className="text-sm font-semibold text-gray-200">{title}</p>
                {hint && <p className="text-xs text-gray-500 max-w-sm">{hint}</p>}
            </div>
            {action}
        </div>
    );
}

export function ErrorState({ title = 'Something went wrong', message, onRetry, retryLabel = 'Try again' }) {
    return (
        <div
            className="flex flex-col items-center justify-center gap-3 py-16 px-6 text-center"
            role="alert"
        >
            <div
                className="w-14 h-14 rounded-2xl bg-red-500/10 border border-red-500/30 flex items-center justify-center"
                aria-hidden="true"
            >
                <svg className="w-6 h-6 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        strokeWidth={2}
                        d="M12 9v2m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
                    />
                </svg>
            </div>
            <div className="space-y-1">
                <p className="text-sm font-semibold text-red-300">{title}</p>
                {message && <p className="text-xs text-gray-500 max-w-sm">{message}</p>}
            </div>
            {onRetry && (
                <button onClick={onRetry} className="btn-secondary text-xs px-4 py-1.5 mt-1">
                    {retryLabel}
                </button>
            )}
        </div>
    );
}

/** Compact inline banner for a non-blocking problem. */
export function InlineError({ message, className = '' }) {
    if (!message) return null;
    return (
        <div
            role="alert"
            className={`flex items-start gap-2 bg-red-900/25 border border-red-700/50 text-red-300 text-sm px-4 py-3 rounded-lg ${className}`}
        >
            <svg className="w-4 h-4 flex-shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20" aria-hidden="true">
                <path
                    fillRule="evenodd"
                    d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z"
                    clipRule="evenodd"
                />
            </svg>
            <span>{message}</span>
        </div>
    );
}
