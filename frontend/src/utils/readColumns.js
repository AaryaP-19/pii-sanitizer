/**
 * Read column names out of a tabular file in the browser.
 *
 * The sensitive-column picker needs the file's real columns, and the backend
 * has no "list the columns" endpoint — so the header is read client-side.
 *
 * CSV/TSV headers and the column list of a SQL INSERT are both plain text and
 * parse cleanly. XLSX is a binary zip and would need a spreadsheet library
 * that this project does not carry, so those files report no columns and the
 * picker falls back to typing the name.
 *
 * Only the first slice of the file is read; a 200 MB export does not need to
 * reach memory for its header to be known.
 */

const HEAD_BYTES = 64 * 1024;

export const COLUMNS_UNSUPPORTED = 'unsupported';

/** Split one CSV header line, honouring quoted fields containing commas. */
export function parseDelimitedHeader(line, delimiter = ',') {
    const columns = [];
    let current = '';
    let inQuotes = false;

    for (let i = 0; i < line.length; i += 1) {
        const char = line[i];

        if (inQuotes) {
            if (char === '"') {
                if (line[i + 1] === '"') { current += '"'; i += 1; }
                else inQuotes = false;
            } else current += char;
            continue;
        }

        if (char === '"') inQuotes = true;
        else if (char === delimiter) { columns.push(current); current = ''; }
        else current += char;
    }
    columns.push(current);

    return columns.map((c) => c.trim()).filter(Boolean);
}

/** Pull the column list out of the first INSERT INTO ... (a, b, c) found. */
export function parseSqlColumns(text) {
    const match = text.match(
        /INSERT\s+INTO\s+[`"[\]\w.]+\s*\(([^)]*)\)\s*VALUES/i
    );
    if (!match) return [];

    return match[1]
        .split(',')
        .map((c) => c.trim().replace(/^[`"[]|[`"\]]$/g, ''))
        .filter(Boolean);
}

function readHead(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ''));
        reader.onerror = () => reject(reader.error || new Error('Could not read the file.'));
        reader.readAsText(file.slice(0, HEAD_BYTES));
    });
}

/**
 * Column names for a tabular file.
 *
 * Resolves to `{ columns, status }` where status is 'ok', 'unsupported'
 * (binary workbook), or 'empty'. Never rejects for an unreadable file — the
 * picker degrades to manual entry rather than blocking the flow.
 */
export async function readColumns(file) {
    if (!file) return { columns: [], status: 'empty' };

    const extension = `.${(file.name.split('.').pop() || '').toLowerCase()}`;

    if (extension === '.xlsx' || extension === '.xls') {
        return { columns: [], status: COLUMNS_UNSUPPORTED };
    }

    let head;
    try {
        head = await readHead(file);
    } catch {
        return { columns: [], status: 'empty' };
    }

    if (extension === '.sql') {
        const columns = parseSqlColumns(head);
        return { columns, status: columns.length ? 'ok' : 'empty' };
    }

    const firstLine = head.split(/\r?\n/).find((line) => line.trim().length > 0);
    if (!firstLine) return { columns: [], status: 'empty' };

    const delimiter = extension === '.tsv' ? '\t' : ',';
    const columns = parseDelimitedHeader(firstLine, delimiter);
    return { columns, status: columns.length ? 'ok' : 'empty' };
}
