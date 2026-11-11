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

const test = require('node:test');
const assert = require('node:assert/strict');

const dbUtils = require('../Services/utils');

const POAM_IDS = [30, 20, 10];

/** Answers each child-table query with one row per requested POAM, except POAM 20, which has none. */
function includesConnection() {
    const connection = {
        queries: [],
        connections: 0,
        release: () => {},
        query: async (sql, params) => {
            connection.queries.push({ sql, params });

            if (/FROM \S+\.poam T1/.test(sql)) return [POAM_IDS.map(poamId => ({ poamId, collectionId: 5, status: 'Draft' }))];

            // MySQL returns numeric ids even when the query was bound with strings from path params.
            const ids = (params?.[0] ?? []).map(Number).filter(id => id !== 20);

            if (sql.includes('poamapprovers')) return [ids.map(poamId => ({ poamId, userId: 7, approvedDate: null, fullName: 'Approver' }))];
            if (sql.includes('poamassets')) return [ids.map(poamId => ({ poamId, assetId: poamId + 1, assetName: `host${poamId}` }))];
            if (sql.includes('poamassignedteams'))
                return [ids.map(poamId => ({ poamId, assignedTeamId: 4, assignedTeamName: 'Team', automated: 0, status: 'Draft' }))];
            if (sql.includes('poamteammitigations') && sql.includes('mitigationText, isActive') && !sql.includes('ptm.')) {
                return [ids.map(poamId => ({ poamId, assignedTeamId: 4, mitigationText: 'Patched the host', isActive: 1 }))];
            }
            if (sql.includes('poammilestoneteams') && sql.includes('pm.milestoneComments')) return [[]];
            if (sql.includes('poamassociatedvulnerabilities')) return [ids.map(poamId => ({ poamId, associatedVulnerability: `V-${poamId}` }))];
            if (sql.includes('poamlabels')) return [ids.map(poamId => ({ poamId, labelId: 2, labelName: 'Label' }))];
            if (sql.includes('FROM') && sql.includes('poammilestones pm') && sql.includes('milestoneStatus'))
                return [ids.map(poamId => ({ poamId, milestoneId: poamId * 10 }))];
            if (sql.includes('poammilestoneteams')) return [ids.map(poamId => ({ milestoneId: poamId * 10, assignedTeamId: 4, assignedTeamName: 'Team' }))];
            if (sql.includes('ptm.mitigationId'))
                return [ids.map(poamId => ({ poamId, mitigationId: poamId, assignedTeamId: 4, mitigationText: 'x', isActive: 1 }))];

            return [[]];
        },
    };

    return connection;
}

async function withPool(connection, run) {
    const original = dbUtils.pool;

    dbUtils.pool = {
        getConnection: async () => {
            connection.connections += 1;

            return connection;
        },
    };

    try {
        return await run();
    } finally {
        dbUtils.pool = original;
    }
}

const ALL_INCLUDES = {
    approvers: true,
    assets: true,
    assignedTeams: true,
    associatedVulnerabilities: true,
    labels: true,
    milestones: true,
    teamMitigations: true,
};

test('POAM list includes cost one query per child table on one connection, however many POAMs there are', async () => {
    const poamService = require('../Services/poamService');
    const connection = includesConnection();
    const poams = await withPool(connection, () =>
        poamService.getPoamsByOwnership({ params: { userId: 7 }, query: ALL_INCLUDES, userObject: { userId: 7, isAdmin: false } })
    );

    const childQueries = connection.queries.filter(({ sql }) => sql.includes('IN (?)'));

    // assignedTeams reads three tables and milestones two; every other include reads one.
    assert.equal(childQueries.length, 10);
    assert.ok(childQueries.every(({ params }) => params.some(p => Array.isArray(p) && p.length === POAM_IDS.length)));
    assert.equal(connection.connections, 1, 'no extra pool connections per POAM');

    const byId = new Map(poams.map(poam => [poam.poamId, poam]));

    assert.deepEqual(byId.get(30).assets, [{ assetId: 31, assetName: 'host30', poamId: 30 }]);
    assert.deepEqual(byId.get(30).associatedVulnerabilities, ['V-30']);
    assert.equal(byId.get(30).assignedTeams[0].complete, 'partial', 'mitigation without a milestone');
    assert.deepEqual(byId.get(10).milestones[0].assignedTeams, [{ assignedTeamId: 4, assignedTeamName: 'Team' }]);

    for (const include of Object.keys(ALL_INCLUDES)) {
        assert.deepEqual(byId.get(20)[include], [], `POAM 20 has no ${include}`);
    }
});

test('single-POAM child endpoints return the same rows as the batched loaders', async () => {
    const poamAssetService = require('../Services/poamAssetService');
    const poamLabelService = require('../Services/poamLabelService');
    const connection = includesConnection();

    const assets = await withPool(connection, () => poamAssetService.getPoamAssetsByPoamId({ params: { poamId: '10' } }));
    const labels = await withPool(connection, () => poamLabelService.getPoamLabelsByPoam(20));

    assert.deepEqual(assets, [{ assetId: 11, assetName: 'host10', poamId: 10 }], 'string ids from path params still match');
    assert.deepEqual(labels, []);
});
