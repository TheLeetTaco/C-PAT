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

/**
 * Helpers for loading POAM child records for many POAMs with one query per
 * child table (`WHERE poamId IN (?)`) instead of one query per POAM. Each
 * loader returns a Map from poamId to that POAM's rows, in query order, with
 * an empty array for POAMs that have none.
 */

function groupByPoam(poamIds, rows, mapRow = row => row) {
    const groups = new Map(poamIds.map(id => [Number(id), []]));

    for (const row of rows) {
        groups.get(Number(row.poamId))?.push(mapRow(row));
    }

    return groups;
}

/** Runs a batched loader for a single POAM, so single and list endpoints share one query and row shape. */
async function loadOne(connection, loader, poamId) {
    const groups = await loader(connection, [poamId]);

    return groups.get(Number(poamId)) ?? [];
}

module.exports = { groupByPoam, loadOne };
