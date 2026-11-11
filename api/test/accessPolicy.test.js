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
const fs = require('node:fs');
const path = require('node:path');
const yaml = require('js-yaml');

const SmError = require('../utils/error');
const { POLICIES, DISABLED_ACCOUNT_OPERATIONS, enforce } = require('../utils/accessPolicy');

const spec = yaml.load(fs.readFileSync(path.join(__dirname, '..', 'specification', 'C-PAT.yaml'), 'utf8'));

function resolveRef(node) {
    return node?.$ref
        ? node.$ref
              .split('/')
              .slice(1)
              .reduce((obj, key) => obj[key], spec)
        : node;
}

function schemaProperties(schema) {
    const resolved = resolveRef(schema);

    if (!resolved) return [];
    if (resolved.allOf) return resolved.allOf.flatMap(schemaProperties);

    return Object.keys(resolved.properties || {});
}

/** operationId -> { path: [path params], body: [JSON or multipart body properties] } */
const operations = new Map();

for (const item of Object.values(spec.paths)) {
    for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
        const op = item[method];

        if (!op) continue;

        const params = [...(item.parameters || []), ...(op.parameters || [])].map(resolveRef);
        const content = op.requestBody?.content || {};
        const bodySchema = content['application/json']?.schema || content['multipart/form-data']?.schema;

        operations.set(op.operationId, {
            path: params.filter(p => p.in === 'path').map(p => p.name),
            body: schemaProperties(bodySchema),
        });
    }
}

function fakePool({ accessLevel } = {}) {
    const queries = [];
    let released = 0;

    return {
        queries,
        get released() {
            return released;
        },
        getConnection: async () => ({
            query: async (sql, params) => {
                queries.push({ sql, params });

                return [accessLevel === undefined ? [] : [{ accessLevel }]];
            },
            release: () => {
                released += 1;
            },
        }),
    };
}

function fakeReq({ isAdmin = false, accountStatus = 'ACTIVE', pathParams = {}, body = {} } = {}) {
    return { userObject: { userId: 7, isAdmin, accountStatus }, openapi: { pathParams }, params: pathParams, body };
}

async function rejectsWith(run, ErrorType, status) {
    await assert.rejects(run, error => error instanceof ErrorType && error.status === status);
}

test('every policy names a real operation and an id that operation actually receives', () => {
    for (const [operationId, policy] of Object.entries(POLICIES)) {
        const op = operations.get(operationId);

        assert.ok(op, `${operationId} is not an operationId in the spec`);
        assert.ok(op[policy.source].includes(policy.key), `${operationId} has no ${policy.source} ${policy.key}`);
    }

    for (const operationId of DISABLED_ACCOUNT_OPERATIONS) {
        assert.ok(operations.has(operationId), `${operationId} is not an operationId in the spec`);
    }
});

test('POAM-keyed reads deny callers without access to the owning collection', async () => {
    const pool = fakePool();

    await rejectsWith(() => enforce('downloadPoamAttachment', fakeReq({ pathParams: { poamId: 512 } }), pool), SmError.PrivilegeError, 403);

    assert.match(pool.queries[0].sql, /INNER JOIN .*poam p ON p.collectionId = cp.collectionId/s, 'the collection comes from the POAM, not the caller');
    assert.deepEqual(pool.queries[0].params, [7, 512]);
    assert.equal(pool.released, 1);
});

test('POAM-keyed writes require write access and reads accept read access', async () => {
    await rejectsWith(
        () => enforce('deletePoamMilestone', fakeReq({ pathParams: { poamId: 512 } }), fakePool({ accessLevel: 1 })),
        SmError.PrivilegeError,
        403
    );
    await enforce('getPoamMilestones', fakeReq({ pathParams: { poamId: 512 } }), fakePool({ accessLevel: 1 }));
    await enforce('deletePoamMilestone', fakeReq({ pathParams: { poamId: 512 } }), fakePool({ accessLevel: 2 }));
});

test('body-keyed policies read the id from the request body', async () => {
    const pool = fakePool({ accessLevel: 2 });

    await enforce('postPoamAttachment', fakeReq({ body: { poamId: '512' } }), pool);
    assert.deepEqual(pool.queries[0].params, [7, '512']);

    await rejectsWith(() => enforce('postPoamAsset', fakeReq({ body: {} }), fakePool({ accessLevel: 2 })), SmError.ClientError, 400);
});

test('collection-keyed policies check the named collection', async () => {
    const pool = fakePool({ accessLevel: 1 });

    await rejectsWith(() => enforce('postLabel', fakeReq({ pathParams: { collectionId: 9 } }), pool), SmError.PrivilegeError, 403);
    assert.deepEqual(pool.queries[0].params, [7, 9]);

    await enforce('getCollectionPoamStatus', fakeReq({ pathParams: { collectionId: 9 } }), fakePool({ accessLevel: 1 }));
});

test('admins bypass collection policies without a query', async () => {
    const pool = fakePool();

    await enforce('deletePoamAttachment', fakeReq({ isAdmin: true, pathParams: { poamId: 512 } }), pool);
    assert.equal(pool.queries.length, 0);
});

test('unlisted operations run without a database check', async () => {
    const pool = fakePool();

    await enforce('getCollectionBasicList', fakeReq(), pool);
    assert.equal(pool.queries.length, 0);
});

test('disabled accounts are refused everywhere except loading themselves and the app configuration', async () => {
    const disabled = fakeReq({ accountStatus: 'DISABLED', pathParams: { collectionId: 9 } });

    await rejectsWith(() => enforce('getCollectionBasicList', disabled, fakePool()), SmError.PrivilegeError, 403);
    await rejectsWith(() => enforce('getLabels', disabled, fakePool({ accessLevel: 4 })), SmError.PrivilegeError, 403);
    await enforce('getCurrentUser', disabled, fakePool());
    await enforce('getAppConfiguration', disabled, fakePool());
    await enforce('getCollectionBasicList', fakeReq({ isAdmin: true, accountStatus: 'DISABLED' }), fakePool());
});

test('the operation resolver runs the policy before the controller and stops it on denial', async () => {
    const { modulePathResolver } = require('../bootstrap/bootstrapUtils');
    const dbUtils = require('../Services/utils');
    const original = dbUtils.pool;
    const handler = modulePathResolver(
        path.join(__dirname, '..', 'Controllers'),
        { openApiRoute: '/api/poamMilestones/{poamId}', basePath: '/api', method: 'GET', expressRoute: '/api/poamMilestones/:poamId' },
        spec
    );
    const res = {
        headersSent: false,
        status(code) {
            this.statusCode = code;

            return this;
        },
        json(body) {
            this.body = body;
        },
    };

    dbUtils.pool = fakePool();

    try {
        await handler(fakeReq({ pathParams: { poamId: 512 } }), res, () => {});
    } finally {
        dbUtils.pool = original;
    }

    assert.equal(res.statusCode, 403);
    assert.match(res.body.detail, /collection that owns this POAM/);
});
