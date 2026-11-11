/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

'use strict';

function sortValue(row, field) {
    const value = row[field];

    if (value && typeof value === 'object') {
        return value.id ?? value.name ?? '';
    }

    return value ?? '';
}

/** One collator for every comparison; localeCompare with options builds a new one per call. */
const collator = new Intl.Collator(undefined, { sensitivity: 'base' });

function sortKey(value) {
    return { number: Number.parseFloat(value), text: String(value) };
}

function compare(a, b) {
    if (Number.isFinite(a.number) && Number.isFinite(b.number)) return a.number - b.number;

    return collator.compare(a.text, b.text);
}

function sortBy(rows, keyOf, descending) {
    const direction = descending ? -1 : 1;

    return rows
        .map(row => ({ row, key: sortKey(keyOf(row)) }))
        .sort((a, b) => direction * compare(a.key, b.key))
        .map(entry => entry.row);
}

/**
 * Sorts and paginates normalized rows the way Tenable.sc's analysis endpoint
 * does: sortField/sortDir at the top level win over query.sortColumn/sortDirection,
 * and startOffset/endOffset slice the sorted result. `sortValueOf(row, field)`
 * lets callers sort items that are not yet rows; keys are computed once per item.
 */
function applyQuery(rows, body = {}, { sortValueOf = sortValue } = {}) {
    const query = body.query || {};
    const sortField = body.sortField || query.sortColumn;
    const descending = String(body.sortDir || query.sortDirection || 'desc').toLowerCase() === 'desc';
    const sorted = sortField ? sortBy(rows, row => sortValueOf(row, sortField), descending) : rows;

    const start = Math.max(0, Number.parseInt(query.startOffset, 10) || 0);
    const end = Number.isFinite(Number.parseInt(query.endOffset, 10)) ? Number.parseInt(query.endOffset, 10) : sorted.length;
    const results = sorted.slice(start, end);

    return {
        totalRecords: String(sorted.length),
        returnedRecords: results.length,
        startOffset: String(start),
        endOffset: String(end),
        results,
    };
}

module.exports = { applyQuery, sortValue };
