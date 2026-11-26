/**
 * Renders ResidualRiskReport against payloads captured from the live API.
 *
 * The fixtures are literal responses from POST /api/v1/audit/residual-risk —
 * one with a sensitive column selected, one without — so this checks the real
 * contract rather than a hand-written approximation of it.
 */
import React from 'react';
import { render, screen } from '@testing-library/react';

import ResidualRiskReport from '../components/ResidualRiskReport';
import withDiversity from './fixtures.residualRisk.json';
import kOnly from './fixtures.residualRiskKOnly.json';

let consoleErrors = [];

beforeEach(() => {
    consoleErrors = [];
    jest.spyOn(console, 'error').mockImplementation((...args) => consoleErrors.push(args.join(' ')));
});
afterEach(() => jest.restoreAllMocks());

const assertNoConsoleErrors = () => {
    if (consoleErrors.length) throw new Error('console.error:\n' + consoleErrors.join('\n'));
};

// ── With a sensitive column selected ─────────────────────────────────────────

describe('report with l-diversity', () => {
    test('the fixture really carries a diversity block', () => {
        expect(withDiversity.diversity).not.toBeNull();
        expect(withDiversity.diversity.sensitive_column).toBe('diagnosis');
    });

    test('renders the diversity panel', () => {
        render(<ResidualRiskReport report={withDiversity} />);

        expect(screen.getByText(/sensitive-value diversity/i)).toBeInTheDocument();
        expect(screen.getByText('Original l')).toBeInTheDocument();
        expect(screen.getByText('Final l')).toBeInTheDocument();
        expect(screen.getByText('Groups failing')).toBeInTheDocument();
        expect(screen.getByText('Suppressed for l')).toBeInTheDocument();
        assertNoConsoleErrors();
    });

    test('shows the before and after l values from the payload', () => {
        render(<ResidualRiskReport report={withDiversity} />);

        const { before, after } = withDiversity.diversity;
        expect(screen.getByText(String(before.l))).toBeInTheDocument();
        expect(screen.getAllByText(String(after.l)).length).toBeGreaterThan(0);
        expect(screen.getByText(`target l≥${withDiversity.diversity.l_target}`)).toBeInTheDocument();
    });

    test('names the sensitive column and the overall privacy level', () => {
        render(<ResidualRiskReport report={withDiversity} />);

        expect(screen.getAllByText('diagnosis').length).toBeGreaterThan(0);
        expect(screen.getByText(withDiversity.privacy_level)).toBeInTheDocument();
    });

    test('a compliant release is badged L-DIVERSE', () => {
        render(<ResidualRiskReport report={withDiversity} />);
        expect(screen.getByText('L-DIVERSE')).toBeInTheDocument();
    });

    test('the k half of the report still renders alongside it', () => {
        render(<ResidualRiskReport report={withDiversity} />);

        expect(screen.getByText('Original k')).toBeInTheDocument();
        expect(screen.getByText('Final k')).toBeInTheDocument();
        expect(screen.getByText(/residual re-identification risk/i)).toBeInTheDocument();
    });

    test('no sensitive value appears anywhere in the rendered output', () => {
        const { container } = render(<ResidualRiskReport report={withDiversity} />);
        expect(container.textContent).not.toMatch(/HIV|Flu/);
    });
});

// ── Without one: unchanged behaviour ─────────────────────────────────────────

describe('report without a sensitive column', () => {
    test('the fixture carries no diversity block', () => {
        expect(kOnly.diversity).toBeNull();
    });

    test('renders the k report with no diversity panel at all', () => {
        render(<ResidualRiskReport report={kOnly} />);

        expect(screen.getByText('Original k')).toBeInTheDocument();
        expect(screen.getByText('Final k')).toBeInTheDocument();
        expect(screen.queryByText(/sensitive-value diversity/i)).toBeNull();
        expect(screen.queryByText('Original l')).toBeNull();
        expect(screen.queryByText('L-DIVERSE')).toBeNull();
        expect(screen.queryByText('NOT L-DIVERSE')).toBeNull();
        assertNoConsoleErrors();
    });

    test('still reports the k verdict and generalization detail', () => {
        render(<ResidualRiskReport report={kOnly} />);

        expect(screen.getByText(/quasi-identifiers/i)).toBeInTheDocument();
        expect(screen.getByText(/utility loss/i)).toBeInTheDocument();
    });
});

// ── Unachievable diversity ───────────────────────────────────────────────────

describe('unachievable diversity', () => {
    test('is badged NOT ACHIEVABLE rather than as a failure', () => {
        const report = {
            ...withDiversity,
            privacy_level: 'k-anonymous-only',
            diversity: {
                ...withDiversity.diversity,
                achievable: false,
                l_diverse: false,
                before: { ...withDiversity.diversity.before, l: 1 },
                after: { l: 1, groups_failing: 2 },
            },
        };
        render(<ResidualRiskReport report={report} />);

        expect(screen.getByText('NOT ACHIEVABLE')).toBeInTheDocument();
        assertNoConsoleErrors();
    });

    test('a k-anonymous-only release explains what is still exposed', () => {
        const report = {
            ...withDiversity,
            privacy_level: 'k-anonymous-only',
            diversity: { ...withDiversity.diversity, achievable: true, l_diverse: false },
        };
        render(<ResidualRiskReport report={report} />);

        expect(screen.getByText('NOT L-DIVERSE')).toBeInTheDocument();
        expect(screen.getByText(/can still be inferred/i)).toBeInTheDocument();
    });
});
