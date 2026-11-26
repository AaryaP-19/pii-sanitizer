/**
 * The sensitive-column picker and the request shape it produces.
 *
 * The contract that matters: leaving the picker unset must send no
 * sensitive_column at all, so the backend behaves exactly as it did before
 * l-diversity existed.
 */
import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';

jest.mock('axios', () => {
    const instance = {
        get: jest.fn(),
        post: jest.fn(() => Promise.resolve({ data: { report: {} } })),
        interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    };
    return { __esModule: true, default: Object.assign(instance, { create: jest.fn(() => instance) }) };
});

// eslint-disable-next-line import/first
import axios from 'axios';
// eslint-disable-next-line import/first
import SensitiveColumnPicker from '../components/SensitiveColumnPicker';
// eslint-disable-next-line import/first
import { auditResidualRisk, auditResidualRiskRows } from '../api/piiApi';
// eslint-disable-next-line import/first
import { parseDelimitedHeader, parseSqlColumns, readColumns } from '../utils/readColumns';

const csvFile = (name = 'masked.csv', body = 'age,pincode,gender,diagnosis\n30,380001,M,Flu\n') =>
    new File([body], name, { type: 'text/csv' });

// CRA's jest config sets resetMocks:true, which strips implementations set in
// the module factory — so the resolved value is re-established per test.
beforeEach(() => {
    jest.clearAllMocks();
    axios.post.mockResolvedValue({ data: { report: {} } });
    axios.get.mockResolvedValue({ data: {} });
});

// ── Header parsing ───────────────────────────────────────────────────────────

describe('column reading', () => {
    test('parses a plain CSV header', () => {
        expect(parseDelimitedHeader('age,pincode,gender')).toEqual(['age', 'pincode', 'gender']);
    });

    test('honours quoted headers containing commas', () => {
        expect(parseDelimitedHeader('age,"city, state",gender'))
            .toEqual(['age', 'city, state', 'gender']);
    });

    test('pulls columns out of a SQL INSERT', () => {
        expect(parseSqlColumns("INSERT INTO patients (age, pincode, diagnosis) VALUES ('30','380001','Flu');"))
            .toEqual(['age', 'pincode', 'diagnosis']);
    });

    test('reads columns from a CSV File object', async () => {
        const { columns, status } = await readColumns(csvFile());
        expect(status).toBe('ok');
        expect(columns).toEqual(['age', 'pincode', 'gender', 'diagnosis']);
    });

    test('reports a workbook as unreadable rather than guessing', async () => {
        const { columns, status } = await readColumns(new File(['PK'], 'book.xlsx'));
        expect(status).toBe('unsupported');
        expect(columns).toEqual([]);
    });
});

// ── The picker ───────────────────────────────────────────────────────────────

describe('SensitiveColumnPicker', () => {
    test('renders nothing until a file is chosen', () => {
        const { container } = render(<SensitiveColumnPicker file={null} />);
        expect(container).toBeEmptyDOMElement();
    });

    test('offers the file\'s real columns, defaulting to none', async () => {
        render(<SensitiveColumnPicker file={csvFile()} value="" onChange={() => {}} />);

        const select = await screen.findByLabelText(/sensitive attribute/i);
        expect(select).toHaveValue('');
        expect(screen.getByRole('option', { name: /k-anonymity check only/i })).toBeInTheDocument();
        for (const column of ['age', 'pincode', 'gender', 'diagnosis']) {
            expect(screen.getByRole('option', { name: column })).toBeInTheDocument();
        }
    });

    test('selecting a column reports it upward', async () => {
        const onChange = jest.fn();
        render(<SensitiveColumnPicker file={csvFile()} value="" onChange={onChange} />);

        const select = await screen.findByLabelText(/sensitive attribute/i);
        fireEvent.change(select, { target: { value: 'diagnosis' } });
        expect(onChange).toHaveBeenCalledWith('diagnosis');
    });

    test('the l target only appears once a column is chosen', async () => {
        const { rerender } = render(
            <SensitiveColumnPicker file={csvFile()} value="" onChange={() => {}} />
        );
        await screen.findByLabelText(/sensitive attribute/i);
        expect(screen.queryByLabelText(/require at least/i)).toBeNull();

        rerender(<SensitiveColumnPicker file={csvFile()} value="diagnosis" onChange={() => {}} />);
        expect(await screen.findByLabelText(/require at least/i)).toBeInTheDocument();
    });

    test('falls back to typing the name for a workbook', async () => {
        render(<SensitiveColumnPicker file={new File(['PK'], 'book.xlsx')} value="" onChange={() => {}} />);

        const input = await screen.findByPlaceholderText(/column name/i);
        expect(input).toBeInTheDocument();
        expect(screen.getByText(/cannot be read from a spreadsheet/i)).toBeInTheDocument();
    });
});

// ── Request shape ────────────────────────────────────────────────────────────

describe('residual-risk request shape', () => {
    const formEntries = () => {
        const [, body] = axios.post.mock.calls[0];
        return Object.fromEntries(body.entries());
    };

    test('no sensitive column means the field is not sent at all', async () => {
        await auditResidualRisk({ file: csvFile(), purpose: 'research' });
        const entries = formEntries();

        expect(entries).not.toHaveProperty('sensitive_column');
        expect(entries).not.toHaveProperty('l_target');
        expect(entries.purpose).toBe('research');
    });

    test('a chosen column is sent with its l target', async () => {
        await auditResidualRisk({
            file: csvFile(), purpose: 'research', sensitiveColumn: 'diagnosis', lTarget: 3,
        });
        const entries = formEntries();

        expect(entries.sensitive_column).toBe('diagnosis');
        expect(entries.l_target).toBe('3');
    });

    test('the JSON path follows the same optional contract', async () => {
        await auditResidualRiskRows({ rows: [{ age: '30' }], purpose: 'research' });
        expect(axios.post.mock.calls[0][1]).not.toHaveProperty('sensitive_column');

        axios.post.mockClear();
        await auditResidualRiskRows({
            rows: [{ age: '30' }], purpose: 'research', sensitiveColumn: 'diagnosis', lTarget: 2,
        });
        const payload = axios.post.mock.calls[0][1];
        expect(payload.sensitive_column).toBe('diagnosis');
        expect(payload.l_target).toBe(2);
    });

    test('an empty-string column is treated as unset', async () => {
        await auditResidualRisk({ file: csvFile(), sensitiveColumn: '' });
        expect(formEntries()).not.toHaveProperty('sensitive_column');
    });
});

// ── Both entry points send the same diversity fields ────────────────────────

describe('sanitizeFile carries the same diversity contract', () => {
    const formEntriesFor = (callIndex = 0) => {
        const [, body] = axios.post.mock.calls[callIndex];
        return Object.fromEntries(body.entries());
    };

    test('no sensitive column means the fields are not sent', async () => {
        const { sanitizeFile } = require('../api/piiApi');
        await sanitizeFile({ file: csvFile(), purpose: 'research' });
        const entries = formEntriesFor();

        expect(entries).not.toHaveProperty('sensitive_column');
        expect(entries).not.toHaveProperty('l_target');
        expect(entries.run_residual_risk).toBe('true');
    });

    test('a chosen column is sent with its l target', async () => {
        const { sanitizeFile } = require('../api/piiApi');
        await sanitizeFile({
            file: csvFile(), purpose: 'research',
            sensitiveColumn: 'diagnosis', lTarget: 3,
        });
        const entries = formEntriesFor();

        expect(entries.sensitive_column).toBe('diagnosis');
        expect(entries.l_target).toBe('3');
    });

    test('both entry points agree on the field names they send', async () => {
        const { sanitizeFile, auditResidualRisk } = require('../api/piiApi');

        await sanitizeFile({
            file: csvFile(), sensitiveColumn: 'diagnosis', lTarget: 2,
        });
        const inline = formEntriesFor(0);

        await auditResidualRisk({
            file: csvFile(), sensitiveColumn: 'diagnosis', lTarget: 2,
        });
        const direct = formEntriesFor(1);

        // The diversity half of the request must be identical in both calls.
        expect(inline.sensitive_column).toBe(direct.sensitive_column);
        expect(inline.l_target).toBe(direct.l_target);
    });
});
