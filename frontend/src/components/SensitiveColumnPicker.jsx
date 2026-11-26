import React, { useEffect, useState } from 'react';
import { readColumns, COLUMNS_UNSUPPORTED } from '../utils/readColumns';

/**
 * Chooses which column holds the sensitive attribute for an l-diversity check.
 *
 * Optional by design. Left unset, the audit runs k-anonymity only and the
 * caller sends no sensitive_column at all — identical to the behaviour before
 * l-diversity existed.
 *
 * The backend deliberately never guesses this column: which attribute is
 * "sensitive" is a judgement about the release, not a property of the data.
 * This picker is where that judgement gets made.
 */

const L_TARGETS = [2, 3, 4, 5];

export default function SensitiveColumnPicker({
    file,
    value = '',
    lTarget = 2,
    onChange,
    onLTargetChange,
    disabled = false,
}) {
    const [columns, setColumns] = useState([]);
    const [status, setStatus] = useState('empty');
    const [loading, setLoading] = useState(false);

    useEffect(() => {
        let cancelled = false;

        if (!file) {
            setColumns([]);
            setStatus('empty');
            return undefined;
        }

        setLoading(true);
        readColumns(file).then((result) => {
            if (cancelled) return;
            setColumns(result.columns);
            setStatus(result.status);
            setLoading(false);
            // A column chosen for a previous file may not exist in this one.
            if (value && result.status === 'ok' && !result.columns.includes(value)) {
                onChange?.('');
            }
        });

        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [file]);

    if (!file) return null;

    const manualEntry = status === COLUMNS_UNSUPPORTED || (status === 'empty' && !loading);

    return (
        <div className="space-y-2">
            <label className="label-field" htmlFor="sensitive-column">
                <span className="text-sm normal-case tracking-normal text-gray-200">
                    🧬 Sensitive attribute <span className="text-gray-400">(optional)</span>
                </span>
                <span className="block hint font-normal normal-case tracking-normal mt-1">
                    Masking hides who someone is. If one column holds something that must
                    not be inferred — a diagnosis, say — name it here and the audit also
                    checks that group membership does not reveal it.
                </span>
            </label>

            {loading && <p className="hint-dim">Reading columns…</p>}

            {!loading && !manualEntry && (
                <select
                    id="sensitive-column"
                    className="input"
                    value={value}
                    disabled={disabled}
                    onChange={(e) => onChange?.(e.target.value)}
                >
                    <option value="">None — run the k-anonymity check only</option>
                    {columns.map((column) => (
                        <option key={column} value={column}>{column}</option>
                    ))}
                </select>
            )}

            {!loading && manualEntry && (
                <>
                    <input
                        id="sensitive-column"
                        type="text"
                        className="input"
                        placeholder="Column name (leave blank to skip)"
                        value={value}
                        disabled={disabled}
                        onChange={(e) => onChange?.(e.target.value)}
                    />
                    <p className="hint-dim">
                        {status === COLUMNS_UNSUPPORTED
                            ? 'Column names cannot be read from a spreadsheet in the browser — type the column name exactly as it appears.'
                            : 'No header row could be read from this file — type the column name if you want the diversity check.'}
                    </p>
                </>
            )}

            {value && (
                <div className="flex items-center gap-2">
                    <label className="hint whitespace-nowrap" htmlFor="l-target">
                        Require at least
                    </label>
                    <select
                        id="l-target"
                        className="input w-auto py-1.5"
                        value={lTarget}
                        disabled={disabled}
                        onChange={(e) => onLTargetChange?.(Number(e.target.value))}
                    >
                        {L_TARGETS.map((l) => (
                            <option key={l} value={l}>{l}</option>
                        ))}
                    </select>
                    <span className="hint">
                        distinct <span className="font-mono text-gray-300">{value}</span> values
                        per group
                    </span>
                </div>
            )}
        </div>
    );
}
