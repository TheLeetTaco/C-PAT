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

const SmError = require('../utils/error');
const dbUtils = require('../Services/utils');

/** A connection whose query results come from `respond(sql, params)`; every query is recorded. */
function scriptedConnection(respond = () => []) {
    const connection = {
        queries: [],
        committed: false,
        rolledBack: false,
        beginTransaction: async () => {},
        commit: async () => {
            connection.committed = true;
        },
        rollback: async () => {
            connection.rolledBack = true;
        },
        release: () => {},
        query: async (sql, params) => {
            connection.queries.push({ sql, params });

            return [respond(sql, params)];
        },
    };

    return connection;
}

async function withPool(connection, run) {
    const original = dbUtils.pool;

    dbUtils.pool = { getConnection: async () => connection };

    try {
        return await run();
    } finally {
        dbUtils.pool = original;
    }
}

test('attachment downloads encode non-Latin and quoted filenames instead of throwing', () => {
    const { contentDisposition } = require('../Controllers/PoamAttachments');
    const header = contentDisposition('報告 "final".pdf');

    assert.equal(header, `attachment; filename="__ _final_.pdf"; filename*=UTF-8''%E5%A0%B1%E5%91%8A%20%22final%22.pdf`);
    assert.doesNotThrow(() => {
        const http = require('node:http');
        const res = new http.ServerResponse(new http.IncomingMessage(null));

        res.setHeader('Content-Disposition', header);
    });
    assert.equal(contentDisposition("it's (1).txt"), `attachment; filename="it's (1).txt"; filename*=UTF-8''it%27s%20%281%29.txt`);
});

test('postAsset reads back the inserted row by id, not by a name another collection may share', async () => {
    const assetService = require('../Services/assetService');
    const connection = scriptedConnection(sql => {
        if (sql.includes('INSERT INTO') && sql.includes('.asset ')) return { insertId: 77 };
        if (sql.includes('SELECT * FROM') && sql.includes('.asset WHERE')) return [{ assetId: 77, assetName: 'web01', collectionId: 5 }];

        return { affectedRows: 1 };
    });

    const asset = await withPool(connection, () =>
        assetService.postAsset({ body: { assetName: 'web01', collectionId: 5, labels: [{ labelId: 3 }] }, userObject: { userId: 7 } })
    );

    const readBack = connection.queries.find(({ sql }) => sql.includes('SELECT * FROM') && sql.includes('.asset WHERE'));
    const labelInsert = connection.queries.find(({ sql }) => sql.includes('assetlabels'));

    assert.match(readBack.sql, /WHERE assetId = \?/);
    assert.deepEqual(readBack.params, [77]);
    assert.deepEqual(labelInsert.params, [77, 3]);
    assert.equal(asset.assetId, 77);
});

test('deleting a milestone without a request body logs a plain deletion instead of failing after the delete', async () => {
    const poamMilestoneService = require('../Services/poamMilestoneService');
    const connection = scriptedConnection(() => ({ affectedRows: 1 }));

    await withPool(connection, () => poamMilestoneService.deletePoamMilestone(512, 3, { userObject: { userId: 7 } }));

    const log = connection.queries.find(({ sql }) => sql.includes('poamlogs'));

    assert.deepEqual(log.params, [512, 'POAM milestone deleted.', 7]);
});

function purchaseConnection({ points, owned = false, deductedRows = 1 }) {
    return scriptedConnection(sql => {
        if (sql.includes('SELECT points')) return [{ points }];
        if (sql.includes('SELECT cost')) return [{ cost: 50 }];
        if (sql.includes('FROM') && sql.includes('.marketplace WHERE')) return owned ? [{ 1: 1 }] : [];
        if (sql.includes('SET points = points -')) return { affectedRows: deductedRows };

        return { affectedRows: 1 };
    });
}

test('theme purchases lock the user row and deduct points only while the balance covers the cost', async () => {
    const marketplaceService = require('../Services/marketplaceService');
    const connection = purchaseConnection({ points: 80 });

    await withPool(connection, () => marketplaceService.purchaseTheme(7, 2));

    assert.match(connection.queries[0].sql, /FOR UPDATE/);
    assert.match(connection.queries.find(({ sql }) => sql.includes('SET points')).sql, /AND points >= \?/);
    assert.equal(connection.committed, true);
});

test('a theme purchase that loses the balance race or is already owned rolls back', async () => {
    const marketplaceService = require('../Services/marketplaceService');
    const raced = purchaseConnection({ points: 80, deductedRows: 0 });

    await assert.rejects(
        () => withPool(raced, () => marketplaceService.purchaseTheme(7, 2)),
        error => error instanceof SmError.ClientError
    );
    assert.equal(raced.rolledBack, true);
    assert.equal(
        raced.queries.some(({ sql }) => sql.includes('INSERT INTO')),
        false
    );

    const owned = purchaseConnection({ points: 80, owned: true });

    await assert.rejects(
        () => withPool(owned, () => marketplaceService.purchaseTheme(7, 2)),
        error => /already purchased/.test(error.detail ?? error.message)
    );
    assert.equal(owned.rolledBack, true);
});

test('IAV lookups match string plugin IDs and keep the newest IAV per plugin', async () => {
    const iavService = require('../Services/iavService');
    const connection = scriptedConnection(() => [
        { pluginID: 100, iav: '2025-A-0002', navyComplyDate: new Date('2025-06-01'), taskOrder: null },
        { pluginID: 100, iav: '2024-A-0001', navyComplyDate: new Date('2024-06-01'), taskOrder: 'TO-7' },
        { pluginID: 200, iav: '2025-B-0003', navyComplyDate: new Date('2025-01-01'), taskOrder: null },
    ]);

    const results = await withPool(connection, () => iavService.getIAVInfoForPlugins(['100', '200', '300']));

    assert.deepEqual(
        results.map(r => [r.pluginID, r.iav, r.taskOrder]),
        [
            [100, '2025-A-0002', 'TO-7'],
            [200, '2025-B-0003', null],
        ]
    );
});

test('uploaded filenames are decoded as UTF-8, not the Latin-1 multer assumes', () => {
    const { decodeUploadedFilename } = require('../Services/poamAttachmentService');
    const asMulterSeesIt = name => Buffer.from(name, 'utf8').toString('latin1');

    assert.equal(decodeUploadedFilename(asMulterSeesIt('報告 "final".txt')), '報告 "final".txt');
    assert.equal(decodeUploadedFilename('plain-ascii.pdf'), 'plain-ascii.pdf');
    assert.equal(decodeUploadedFilename('café.txt'), 'café.txt', 'a name that is not valid UTF-8 bytes is kept');
});
