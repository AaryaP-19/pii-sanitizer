import React from 'react';

/**
 * Shows the k-anonymity audit that runs after masking: how identifiable rows
 * still were, what generalization it took to fix that, and what it cost.
 */

function KStat({ label, value, tone = 'neutral', sub }) {
    const tones = {
        danger: 'text-cyber-red',
        warn: 'text-yellow-400',
        good: 'text-cyber-green',
        neutral: 'text-cyber-accent',
    };
    return (
        <div className="metric-tile">
            <p className="stat-label">{label}</p>
            <p className={`stat-value ${tones[tone] || tones.neutral}`}>{value}</p>
            {sub && <p className="hint-dim">{sub}</p>}
        </div>
    );
}

const kTone = (k, target) => {
    if (k === null || k === undefined) return 'neutral';
    if (k <= 1) return 'danger';
    if (k < target) return 'warn';
    return 'good';
};

export default function ResidualRiskReport({ report }) {
    if (!report) return null;

    const {
        before = {},
        after = {},
        k_target: kTarget = 5,
        module_min_k: moduleMinK,
        meets_module_threshold: meetsThreshold,
        quasi_identifiers: quasiIdentifiers = [],
        quasi_identifier_source: qiSource,
        generalization_steps: steps = [],
        columns_generalized: columnsGeneralized = [],
        columns_suppressed: columnsSuppressed = [],
        column_risk: columnRisk = [],
        values_changed: valuesChanged = 0,
        total_values: totalValues = 0,
        utility_loss: utilityLoss = 0,
        suppressed_rows: suppressedRows = 0,
        row_count: rowCount = 0,
        target_met: targetMet,
        privacy_level: privacyLevel,
        diversity,
        notes = [],
    } = report;

    // A table with no rows, or with no quasi-identifiers to group on, has
    // nothing to re-identify. Reporting that as "BELOW THRESHOLD" reads like a
    // safety failure when it is really "not applicable".
    const notApplicable = rowCount === 0 || quasiIdentifiers.length === 0;
    const passed = meetsThreshold !== undefined ? meetsThreshold : targetMet;

    const verdict = notApplicable
        ? { label: 'NOT ASSESSED', className: 'bg-gray-500/20 text-gray-300 border-gray-500/40' }
        : passed
            ? { label: 'MEETS THRESHOLD', className: 'bg-green-500/20 text-green-400 border-green-500/40' }
            : { label: 'BELOW THRESHOLD', className: 'bg-red-600/30 text-red-400 border-red-500/60' };

    return (
        <div className="bg-cyber-card/60 border border-cyber-border rounded-xl p-4 md:p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
                <div>
                    <h3 className="h-section flex items-center gap-2">
                        🧮 Residual re-identification risk
                    </h3>
                    <p className="hint mt-1">
                        Masking hides direct identifiers. This checks whether combinations of
                        the remaining columns still single people out.
                    </p>
                </div>
                <span
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-bold tracking-wide border whitespace-nowrap ${verdict.className}`}
                >
                    {verdict.label}
                </span>
            </div>

            {notApplicable && (
                <p className="text-sm text-gray-400 bg-white/5 border border-cyber-border rounded-lg px-4 py-3">
                    {rowCount === 0
                        ? 'This file has no data rows, so there is no re-identification risk to measure.'
                        : 'No quasi-identifier columns were found in this file, so there is no combination of values to group on.'}
                </p>
            )}

            <div className={`grid grid-cols-2 md:grid-cols-4 gap-3 ${notApplicable ? 'opacity-50' : ''}`}>
                <KStat
                    label="Original k"
                    value={before.k ?? '—'}
                    tone={kTone(before.k, kTarget)}
                    sub={before.k === 1 ? 'a row was unique' : `${before.unique_rows ?? 0} unique rows`}
                />
                <KStat
                    label="Final k"
                    value={after.k ?? '—'}
                    tone={kTone(after.k, kTarget)}
                    sub={`target k≥${kTarget}`}
                />
                <KStat
                    label="Rows flagged"
                    value={before.rows_below_target ?? 0}
                    tone={before.rows_below_target ? 'warn' : 'good'}
                    sub={`${after.rows_below_target ?? 0} still flagged`}
                />
                <KStat
                    label="Utility loss"
                    value={`${Math.round((utilityLoss || 0) * 100)}%`}
                    tone={utilityLoss > 0.5 ? 'warn' : 'neutral'}
                    sub={`${valuesChanged}/${totalValues} values changed`}
                />
            </div>

            {moduleMinK !== undefined && (
                <p className="hint">
                    This purpose module requires{' '}
                    <span className="text-cyber-accent font-mono">k ≥ {moduleMinK}</span>
                    {' · '}
                    {rowCount} rows audited
                    {suppressedRows > 0 && ` · ${suppressedRows} row(s) withheld as outliers`}
                </p>
            )}

            <div>
                <p className="label-field">
                    Quasi-identifiers {qiSource ? `(${qiSource})` : ''}
                </p>
                <div className="flex flex-wrap gap-2">
                    {quasiIdentifiers.length === 0 && (
                        <span className="text-xs text-gray-500">None detected</span>
                    )}
                    {quasiIdentifiers.map((col) => (
                        <span
                            key={col}
                            className={`px-2 py-0.5 rounded-md text-xs font-mono border ${
                                columnsGeneralized.includes(col)
                                    ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/40'
                                    : 'bg-gray-500/10 text-gray-400 border-gray-600/40'
                            }`}
                        >
                            {col}
                            {columnsGeneralized.includes(col) && ' ·generalized'}
                            {!columnsGeneralized.includes(col) &&
                                columnsSuppressed.includes(col) &&
                                ' ·suppressed'}
                        </span>
                    ))}
                </div>
            </div>

            {columnRisk.length > 0 && (
                <div>
                    <p className="label-field">Columns driving the risk</p>
                    <div className="space-y-1">
                        {columnRisk.slice(0, 4).map((col) => (
                            <div
                                key={col.column}
                                className="flex items-center justify-between text-xs bg-black/20 rounded px-2 py-1.5"
                            >
                                <span className="font-mono text-gray-300">{col.column}</span>
                                <span className="text-gray-500">
                                    {col.distinct_values} distinct ·{' '}
                                    {Math.round(col.cardinality_ratio * 100)}% unique
                                    {col.risk_contribution > 0 &&
                                        ` · k would rise to ${col.k_without_column} without it`}
                                </span>
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {steps.length > 0 && (
                <div>
                    <p className="label-field">Generalization applied</p>
                    <div className="space-y-1">
                        {steps.map((step, i) => (
                            <div
                                key={`${step.column}-${step.level}-${i}`}
                                className="flex items-center justify-between text-xs bg-black/20 rounded px-2 py-1.5"
                            >
                                <span className="font-mono text-gray-300">{step.column}</span>
                                <span className="text-gray-400">
                                    {step.detail}
                                    <span className="text-gray-500">
                                        {' '}· {step.values_changed} values
                                    </span>
                                </span>
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {diversity && (
                <div className="border-t border-cyber-border pt-3 space-y-3">
                    <div className="flex items-start justify-between gap-3">
                        <div>
                            <p className="h-card">
                                🧬 Sensitive-value diversity (l-diversity)
                            </p>
                            <p className="hint mt-0.5">
                                k hides <em>who</em> someone is. l-diversity checks that group
                                membership does not also reveal their{' '}
                                <span className="font-mono text-gray-300">
                                    {diversity.sensitive_column}
                                </span>
                                .
                            </p>
                        </div>
                        <span
                            className={`px-2.5 py-1 rounded-lg text-[11px] font-bold tracking-wide border whitespace-nowrap ${
                                diversity.achievable === false
                                    ? 'bg-gray-500/20 text-gray-300 border-gray-500/40'
                                    : diversity.l_diverse
                                        ? 'bg-green-500/20 text-green-400 border-green-500/40'
                                        : 'bg-red-600/30 text-red-400 border-red-500/60'
                            }`}
                        >
                            {diversity.achievable === false
                                ? 'NOT ACHIEVABLE'
                                : diversity.l_diverse
                                    ? 'L-DIVERSE'
                                    : 'NOT L-DIVERSE'}
                        </span>
                    </div>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                        <KStat
                            label="Original l"
                            value={diversity.before?.l ?? '—'}
                            tone={kTone(diversity.before?.l, diversity.l_target)}
                            sub={
                                diversity.before?.groups_homogeneous
                                    ? `${diversity.before.groups_homogeneous} group(s) fully homogeneous`
                                    : 'distinct values per group'
                            }
                        />
                        <KStat
                            label="Final l"
                            value={diversity.after?.l ?? '—'}
                            tone={kTone(diversity.after?.l, diversity.l_target)}
                            sub={`target l≥${diversity.l_target}`}
                        />
                        <KStat
                            label="Groups failing"
                            value={diversity.before?.groups_failing ?? 0}
                            tone={diversity.before?.groups_failing ? 'warn' : 'good'}
                            sub={`${diversity.after?.groups_failing ?? 0} still failing`}
                        />
                        <KStat
                            label="Suppressed for l"
                            value={diversity.rows_suppressed_for_diversity ?? 0}
                            tone={diversity.rows_suppressed_for_diversity ? 'warn' : 'neutral'}
                            sub="rows widening could not diversify"
                        />
                    </div>

                    {privacyLevel && (
                        <p className="hint">
                            Overall:{' '}
                            <span className="font-mono text-gray-200">{privacyLevel}</span>
                            {privacyLevel === 'k-anonymous-only' && (
                                <> — rows cannot be singled out, but a group&apos;s shared
                                sensitive value can still be inferred.</>
                            )}
                        </p>
                    )}
                </div>
            )}

            {notes.length > 0 && (
                <div className="space-y-1 border-t border-cyber-border pt-3">
                    {notes.map((note) => (
                        <p key={note} className="hint">• {note}</p>
                    ))}
                </div>
            )}

            <p className="hint-dim border-t border-cyber-border pt-3">
                Flagged rows are reported by position and group size only — no row contents
                are returned or logged.
            </p>
        </div>
    );
}
