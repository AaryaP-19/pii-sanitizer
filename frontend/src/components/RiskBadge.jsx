import React from 'react';

/**
 * The single definition of how a risk level looks.
 *
 * FileUpload, AdminDashboard and UserDashboard each had their own colour map,
 * so the same CRITICAL score rendered three different ways. This is now the
 * only place the mapping lives.
 *
 * Colour is not the only signal — the level name is always spelled out, so the
 * badge still reads correctly for colour-blind users and in greyscale.
 */

const LEVELS = {
    LOW: { className: 'risk-low', icon: '●', description: 'Little identifying data' },
    MEDIUM: { className: 'risk-medium', icon: '●●', description: 'Some identifying data' },
    HIGH: { className: 'risk-high', icon: '●●●', description: 'Strongly identifying data' },
    CRITICAL: { className: 'risk-critical', icon: '●●●●', description: 'Directly identifying data' },
};

export function riskLevelClass(level) {
    return (LEVELS[String(level || '').toUpperCase()] || LEVELS.LOW).className;
}

export default function RiskBadge({ level, score, showScore = true, className = '' }) {
    const key = String(level || 'LOW').toUpperCase();
    const meta = LEVELS[key] || LEVELS.LOW;

    return (
        <span
            className={`risk-badge ${meta.className} ${className}`}
            title={`${key} risk${score !== undefined ? ` — score ${score}/100` : ''}: ${meta.description}`}
        >
            <span aria-hidden="true" className="text-[8px] leading-none tracking-tighter">
                {meta.icon}
            </span>
            {key}
            {showScore && score !== undefined && score !== null && (
                <span className="opacity-70 font-semibold tabular-nums">{score}</span>
            )}
        </span>
    );
}
