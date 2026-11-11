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
const SmError = require('./error');
const poamAccess = require('../Services/poamAccess');

const { READ_ACCESS_LEVEL: READ, WRITE_ACCESS_LEVEL: WRITE } = poamAccess;

const onPoam = (source, level) => ({ scope: 'poam', key: 'poamId', source, level });
const onCollection = (source, level) => ({ scope: 'collection', key: 'collectionId', source, level });

/**
 * Collection access required by operations whose services do not check it
 * themselves, keyed by operationId. `source` says where the id is read from
 * (path parameter or request body). POAM-keyed rules resolve the collection
 * from the POAM itself, so a caller cannot name a collection they belong to.
 * Operations whose services already enforce their own (often stricter)
 * checks, such as getPoam, putPoam or the approver writes, are not listed.
 */
const POLICIES = {
    // POAM attachments, milestones, chat and logs
    getPoamAttachmentsByPoamId: onPoam('path', READ),
    downloadPoamAttachment: onPoam('path', READ),
    postPoamAttachment: onPoam('body', WRITE),
    deletePoamAttachment: onPoam('path', WRITE),
    getPoamMilestones: onPoam('path', READ),
    postPoamMilestone: onPoam('path', WRITE),
    putPoamMilestone: onPoam('path', WRITE),
    deletePoamMilestone: onPoam('path', WRITE),
    // Any collection member may chat; deleteMessage also requires authorship in the service.
    getMessagesByPoamId: onPoam('path', READ),
    createMessage: onPoam('path', READ),
    deleteMessage: onPoam('path', READ),
    getPoamLogByPoamId: onPoam('path', READ),
    getPoamApprovers: onPoam('path', READ),
    getPoamExtension: onPoam('path', READ),

    // POAM assets, labels, teams and associated vulnerabilities
    getPoamAssetsByPoamId: onPoam('path', READ),
    postPoamAsset: onPoam('body', WRITE),
    deletePoamAsset: onPoam('path', WRITE),
    deletePoamAssetByPoamId: onPoam('path', WRITE),
    deleteAssetsByPoamId: onPoam('path', WRITE),
    getPoamLabelsByPoam: onPoam('path', READ),
    getPoamLabel: onPoam('path', READ),
    postPoamLabel: onPoam('body', WRITE),
    deletePoamLabel: onPoam('path', WRITE),
    getPoamAssignedTeamsByPoamId: onPoam('path', READ),
    postPoamAssignedTeam: onPoam('body', WRITE),
    deletePoamAssignedTeam: onPoam('path', WRITE),
    getPoamTeamMitigationsByPoamId: onPoam('path', READ),
    postPoamTeamMitigation: onPoam('body', WRITE),
    updatePoamTeamMitigation: onPoam('path', WRITE),
    updatePoamTeamMitigationStatus: onPoam('path', WRITE),
    deletePoamTeamMitigation: onPoam('path', WRITE),
    getPoamTeamResourcesByPoamId: onPoam('path', READ),
    postPoamTeamResource: onPoam('body', WRITE),
    updatePoamTeamResource: onPoam('path', WRITE),
    updatePoamTeamResourceStatus: onPoam('path', WRITE),
    deletePoamTeamResource: onPoam('path', WRITE),
    getPoamAssociatedVulnerabilitiesByPoam: onPoam('path', READ),
    postPoamAssociatedVulnerability: onPoam('body', WRITE),
    deletePoamAssociatedVulnerability: onPoam('path', WRITE),

    // Collection labels, assets and saved Tenable filters (the UI lets any member save filters)
    getLabels: onCollection('path', READ),
    getLabel: onCollection('path', READ),
    postLabel: onCollection('path', WRITE),
    putLabel: onCollection('path', WRITE),
    deleteLabel: onCollection('path', WRITE),
    getAssetsByCollection: onCollection('path', READ),
    getAssetDeltaListByCollection: onCollection('path', READ),
    postAsset: onCollection('body', WRITE),
    putAsset: onCollection('body', WRITE),
    postAssetLabel: onCollection('body', WRITE),
    getAssetLabels: onCollection('path', READ),
    importAssetListFile: onCollection('path', WRITE),
    getPoamAssetsByCollectionId: onCollection('path', READ),
    getPoamLabels: onCollection('path', READ),
    getTenableFilters: onCollection('path', READ),
    getTenableFilter: onCollection('path', READ),
    postTenableFilter: onCollection('path', READ),
    putTenableFilter: onCollection('path', READ),
    deleteTenableFilter: onCollection('path', READ),

    // Collection-scoped lookups and metrics
    getVulnerabilityIdsWithPoamByCollection: onCollection('path', READ),
    getVulnerabilityIdsWithTaskOrderByCollection: onCollection('path', READ),
    getPoamApproversByCollection: onCollection('path', READ),
    getCollectionPoamMTTR: onCollection('path', READ),
    getCollectionPoamLabel: onCollection('path', READ),
    getCollectionAssetLabel: onCollection('path', READ),
    getCollectionPoamStatus: onCollection('path', READ),
    getCollectionPoamSeverity: onCollection('path', READ),
    getCollectionPoamScheduledCompletion: onCollection('path', READ),
};

/**
 * A disabled account may still load itself and the app configuration, which
 * the client needs to show the "account disabled" notice instead of errors.
 */
const DISABLED_ACCOUNT_OPERATIONS = new Set(['getCurrentUser', 'getAppConfiguration']);

function assertAccountEnabled(operationId, req) {
    const user = req.userObject;

    if (user?.accountStatus === 'DISABLED' && user.isAdmin !== true && !DISABLED_ACCOUNT_OPERATIONS.has(operationId)) {
        throw new SmError.PrivilegeError('This account has been disabled.');
    }
}

function idFor(req, policy) {
    const raw = policy.source === 'path' ? (req.openapi?.pathParams?.[policy.key] ?? req.params?.[policy.key]) : req.body?.[policy.key];

    if (raw === undefined || raw === null || raw === '') {
        throw new SmError.ClientError(`${policy.key} is required`);
    }

    return raw;
}

/** Throws PrivilegeError unless the account is enabled and has the access the operation's policy requires. */
async function enforce(operationId, req, pool) {
    assertAccountEnabled(operationId, req);

    const policy = POLICIES[operationId];

    if (!policy || req.userObject?.isAdmin) return;

    const id = idFor(req, policy);
    const connection = await pool.getConnection();

    try {
        if (policy.scope === 'poam') {
            await poamAccess.assertPoamAccessLevel(connection, req, id, policy.level, 'Access to the collection that owns this POAM is required');
        } else {
            await poamAccess.assertCollectionAccessLevel(connection, req, id, policy.level, 'Access to this collection is required');
        }
    } finally {
        connection.release();
    }
}

module.exports = { POLICIES, DISABLED_ACCOUNT_OPERATIONS, enforce };
