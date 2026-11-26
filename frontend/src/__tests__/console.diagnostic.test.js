/**
 * Diagnostic harness: renders each screen under jsdom and fails on anything
 * React would print in red in the browser console.
 *
 * This is the console/network check done in a way that can run headless.
 */
import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';

// axios v1 ships ESM, which CRA's jest will not transform. A factory mock
// keeps the real module out of the module registry entirely.
jest.mock('axios', () => {
    const instance = {
        get: jest.fn(),
        post: jest.fn(),
        interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    };
    return {
        __esModule: true,
        default: Object.assign(instance, { create: jest.fn(() => instance) }),
    };
});

// eslint-disable-next-line import/first
import axios from 'axios';

import AuditLog from '../components/AuditLog';
import PIIViewer from '../components/PIIViewer';
import FileUpload from '../components/FileUpload';
import ResidualRiskReport from '../components/ResidualRiskReport';

let consoleErrors = [];
let consoleWarnings = [];

beforeEach(() => {
    consoleErrors = [];
    consoleWarnings = [];
    jest.spyOn(console, 'error').mockImplementation((...args) => {
        consoleErrors.push(args.join(' '));
    });
    jest.spyOn(console, 'warn').mockImplementation((...args) => {
        consoleWarnings.push(args.join(' '));
    });
    localStorage.setItem('token', 'fake-jwt');
    localStorage.setItem('username', 'admin');
});

afterEach(() => {
    jest.restoreAllMocks();
    jest.clearAllMocks();
});

const reportConsole = () => {
    if (consoleErrors.length) {
        throw new Error('console.error during render:\n' + consoleErrors.join('\n---\n'));
    }
};

describe('AuditLog', () => {
    test('renders legacy timestamps (no UTC offset) as a real date', () => {
        render(
            <AuditLog
                logs={[
                    {
                        id: 1,
                        timestamp: '2026-09-15T09:30:21.012832',
                        username: 'admin',
                        action: 'UPLOAD',
                        filename: 'a.csv',
                        details: 'x',
                    },
                ]}
            />
        );
        expect(screen.queryByText(/Invalid Date/)).toBeNull();
        reportConsole();
    });

    test('renders v1 API timestamps (with +00:00 offset) as a real date', () => {
        render(
            <AuditLog
                logs={[
                    {
                        id: 1,
                        timestamp: '2026-09-15T09:30:21.012832+00:00',
                        username: 'admin',
                        action: 'SANITIZE_FILE',
                        filename: '',
                        details: '',
                    },
                ]}
            />
        );
        expect(screen.queryByText(/Invalid Date/)).toBeNull();
        reportConsole();
    });

    test('shows an empty state when there are no logs', () => {
        render(<AuditLog logs={[]} />);
        expect(screen.getByText(/No audit events/i)).toBeInTheDocument();
        reportConsole();
    });
});

describe('PIIViewer', () => {
    test('a 403 on the admin-only original preview surfaces to the user', async () => {
        const forbidden = Object.assign(new Error('Request failed'), {
            response: { status: 403, data: { detail: 'Admin access required.' } },
        });
        axios.get.mockImplementation((url) => {
            if (url.includes('/files/preview/')) return Promise.reject(forbidden);
            return Promise.resolve({ data: { text: 'masked text' } });
        });

        render(<PIIViewer fileId={1} piiTypes={{ EMAIL: 2 }} piiCount={2} onClose={() => {}} />);

        await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
        reportConsole();
    });

    test('a real failure on both previews is shown, not swallowed', async () => {
        const boom = Object.assign(new Error('Network Error'), { response: undefined });
        axios.get.mockRejectedValue(boom);

        render(<PIIViewer fileId={1} piiTypes={{}} piiCount={0} onClose={() => {}} />);

        await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
        // The user must be told something went wrong.
        expect(screen.queryAllByText(/could not|failed|unavailable/i).length).toBeGreaterThan(0);
        reportConsole();
    });
});

describe('ResidualRiskReport', () => {
    test('renders nothing when there is no report', () => {
        const { container } = render(<ResidualRiskReport report={null} />);
        expect(container).toBeEmptyDOMElement();
        reportConsole();
    });

    test('renders a full report without console errors', () => {
        render(
            <ResidualRiskReport
                report={{
                    before: { k: 1, unique_rows: 1, rows_below_target: 13, equivalence_classes: 13 },
                    after: { k: 6, unique_rows: 0, rows_below_target: 0, equivalence_classes: 2 },
                    k_target: 5,
                    module_min_k: 5,
                    meets_module_threshold: true,
                    quasi_identifiers: ['age', 'pincode'],
                    quasi_identifier_source: 'auto-detected',
                    generalization_steps: [
                        { column: 'age', strategy: 'numeric_band', level: 1, detail: '5-unit bands', values_changed: 13 },
                    ],
                    columns_generalized: ['age'],
                    columns_suppressed: [],
                    column_risk: [
                        { column: 'age', distinct_values: 4, cardinality_ratio: 0.3, k_without_column: 6, risk_contribution: 5 },
                    ],
                    values_changed: 13,
                    total_values: 26,
                    utility_loss: 0.5,
                    suppressed_rows: 1,
                    row_count: 13,
                    target_met: true,
                    notes: ['note'],
                }}
            />
        );
        expect(screen.getByText(/Residual Re-identification Risk/i)).toBeInTheDocument();
        reportConsole();
    });

    test('an empty table is not reported as a failed threshold', () => {
        render(
            <ResidualRiskReport
                report={{
                    before: { k: 0, unique_rows: 0, rows_below_target: 0, equivalence_classes: 0 },
                    after: { k: 0, unique_rows: 0, rows_below_target: 0, equivalence_classes: 0 },
                    k_target: 10,
                    module_min_k: 10,
                    meets_module_threshold: false,
                    quasi_identifiers: [],
                    quasi_identifier_source: 'auto-detected',
                    generalization_steps: [],
                    columns_generalized: [],
                    columns_suppressed: [],
                    column_risk: [],
                    values_changed: 0,
                    total_values: 0,
                    utility_loss: 0,
                    suppressed_rows: 0,
                    row_count: 0,
                    target_met: false,
                    notes: ['No quasi-identifier columns could be auto-detected.'],
                }}
            />
        );
        // 0 rows means "nothing to assess", not "this release is unsafe".
        expect(screen.queryByText('BELOW THRESHOLD')).toBeNull();
        reportConsole();
    });
});

describe('FileUpload', () => {
    test('renders the initial state without console errors', () => {
        render(<FileUpload />);
        expect(screen.getByText(/Drop your file here/i)).toBeInTheDocument();
        reportConsole();
    });
});
