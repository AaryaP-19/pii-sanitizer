import React, { useState } from 'react';
import { auditResidualRisk, describeApiError } from '../api/piiApi';
import ResidualRiskReport from './ResidualRiskReport';
import SensitiveColumnPicker from './SensitiveColumnPicker';
import { InlineError, LoadingState } from './States';

/**
 * Standalone residual-risk audit for an already-masked export.
 *
 * This is the only screen that calls POST /api/v1/audit/residual-risk, and so
 * the only place the sensitive-column choice can reach the backend: the
 * sanitize endpoint runs its inline k-anonymity check without one.
 */

const PURPOSES = [
    { id: 'general', label: 'General', minK: 10 },
    { id: 'medical', label: 'Medical Staff', minK: 5 },
    { id: 'hr', label: 'HR Department', minK: 5 },
    { id: 'legal', label: 'Legal Team', minK: 3 },
    { id: 'vendor', label: 'Vendor / Third Party', minK: 20 },
    { id: 'research', label: 'Research', minK: 5 },
];

const ACCEPTED = '.csv,.tsv,.xlsx,.xls,.sql';

export default function ResidualRiskAudit() {
    const [file, setFile] = useState(null);
    const [purpose, setPurpose] = useState('research');
    const [sensitiveColumn, setSensitiveColumn] = useState('');
    const [lTarget, setLTarget] = useState(2);
    const [running, setRunning] = useState(false);
    const [report, setReport] = useState(null);
    const [error, setError] = useState('');

    const chooseFile = (selected) => {
        setFile(selected || null);
        setSensitiveColumn('');
        setReport(null);
        setError('');
    };

    const run = async () => {
        if (!file) { setError('Choose an already-masked file first.'); return; }
        setRunning(true);
        setError('');
        setReport(null);

        try {
            const data = await auditResidualRisk({
                file,
                purpose,
                // Omitted entirely when blank, so the request is identical to
                // the pre-l-diversity shape.
                sensitiveColumn,
                lTarget,
            });
            setReport(data.report);
        } catch (err) {
            setError(describeApiError(err));
        } finally {
            setRunning(false);
        }
    };

    const selectedPurpose = PURPOSES.find((p) => p.id === purpose);

    return (
        <div className="space-y-6">
            <div>
                <h2 className="h-section">Residual-risk audit</h2>
                <p className="hint mt-1">
                    Checks an export that has <em>already</em> been masked. Masking removes
                    direct identifiers; this measures whether combinations of what is left
                    still single people out — and, optionally, whether a sensitive value can
                    still be inferred.
                </p>
            </div>

            <div>
                <label className="label-field" htmlFor="audit-file">
                    <span className="text-sm normal-case tracking-normal text-gray-200">
                        📄 Masked file
                    </span>
                </label>
                <input
                    id="audit-file"
                    type="file"
                    accept={ACCEPTED}
                    disabled={running}
                    onChange={(e) => chooseFile(e.target.files?.[0])}
                    className="input file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0
                               file:bg-cyber-accent/15 file:text-cyber-accent file:font-semibold
                               file:cursor-pointer cursor-pointer"
                />
                <p className="hint-dim mt-1">CSV · TSV · XLSX · SQL export</p>
            </div>

            <div>
                <label className="label-field" htmlFor="audit-purpose">
                    <span className="text-sm normal-case tracking-normal text-gray-200">
                        🎯 Releasing to
                    </span>
                </label>
                <select
                    id="audit-purpose"
                    className="input"
                    value={purpose}
                    disabled={running}
                    onChange={(e) => setPurpose(e.target.value)}
                >
                    {PURPOSES.map((p) => (
                        <option key={p.id} value={p.id}>
                            {p.label} — requires k ≥ {p.minK}
                        </option>
                    ))}
                </select>
                {selectedPurpose && (
                    <p className="hint-dim mt-1">
                        The audit is judged against this module&apos;s minimum k.
                    </p>
                )}
            </div>

            <SensitiveColumnPicker
                file={file}
                value={sensitiveColumn}
                lTarget={lTarget}
                onChange={setSensitiveColumn}
                onLTargetChange={setLTarget}
                disabled={running}
            />

            <InlineError message={error} />

            <button
                onClick={run}
                disabled={!file || running}
                className="btn-primary w-full flex items-center justify-center gap-2"
            >
                {running ? 'Auditing…' : 'Run residual-risk audit'}
            </button>

            {running && <LoadingState label="Grouping rows and generalizing…" />}

            {report && (
                <div className="animate-fade-in">
                    <ResidualRiskReport report={report} />
                </div>
            )}
        </div>
    );
}
