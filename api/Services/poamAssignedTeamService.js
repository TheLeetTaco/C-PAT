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
const config = require('../utils/config');
const dbUtils = require('./utils');
const { groupByPoam, loadOne } = require('./poamBatch');
const SmError = require('../utils/error');

async function withConnection(callback) {
    const connection = await dbUtils.pool.getConnection();
    try {
        return await callback(connection);
    } finally {
        connection.release();
    }
}

module.exports.getPoamAssignedTeams = async function getPoamAssignedTeams() {
    return await withConnection(async connection => {
        let sql = `
            SELECT t1.assignedTeamId, t2.assignedTeamName, t1.automated, t1.poamId, t3.status
            FROM ${config.database.schema}.poamassignedteams t1
            INNER JOIN ${config.database.schema}.assignedteams t2 ON t1.assignedTeamId = t2.assignedTeamId
            INNER JOIN ${config.database.schema}.poam t3 ON t1.poamId = t3.poamId
            ORDER BY t2.assignedTeamName
        `;
        let [rowPoamAssignedTeams] = await connection.query(sql);
        const poamAssignedTeams = rowPoamAssignedTeams.map(row => ({
            assignedTeamId: row.assignedTeamId,
            assignedTeamName: row.assignedTeamName,
            automated: row.automated == null ? false : Boolean(row.automated),
            poamId: row.poamId,
            status: row.status,
        }));
        return { poamAssignedTeams };
    });
};

module.exports.getPoamAssignedTeamsByPoamId = async function getPoamAssignedTeamsByPoamId(poamId) {
    if (!poamId) {
        throw new Error('getPoamAssignedTeamsByPoamId: poamId is required');
    }
    return await withConnection(connection => loadOne(connection, loadPoamAssignedTeams, poamId));
};

/** Team keys (`poamId:assignedTeamId`) that satisfy `isComplete`, from rows carrying poamId and assignedTeamId. */
function teamKeys(rows, isComplete) {
    return new Set(rows.filter(isComplete).map(row => `${row.poamId}:${row.assignedTeamId}`));
}

async function loadPoamAssignedTeams(connection, poamIds) {
    if (poamIds.length === 0) return groupByPoam(poamIds, []);

    const sql = `
        SELECT t1.assignedTeamId, t1.automated, t1.poamId, t2.assignedTeamName, t3.status, t3.isGlobalFinding
        FROM ${config.database.schema}.poamassignedteams t1
        INNER JOIN ${config.database.schema}.assignedteams t2 ON t1.assignedTeamId = t2.assignedTeamId
        INNER JOIN ${config.database.schema}.poam t3 ON t1.poamId = t3.poamId
        WHERE t1.poamId IN (?)
        ORDER BY t2.assignedTeamName
    `;
    const [rowPoamAssignedTeams] = await connection.query(sql, [poamIds]);
    const mitigationSql = `
        SELECT poamId, assignedTeamId, mitigationText, isActive
        FROM ${config.database.schema}.poamteammitigations
        WHERE poamId IN (?)
    `;
    const [mitigations] = await connection.query(mitigationSql, [poamIds]);
    const milestoneSql = `
        SELECT pm.poamId, pmt.assignedTeamId, pm.milestoneComments
        FROM ${config.database.schema}.poammilestones pm
        INNER JOIN ${config.database.schema}.poammilestoneteams pmt ON pm.milestoneId = pmt.milestoneId
        WHERE pm.poamId IN (?)
    `;
    const [milestones] = await connection.query(milestoneSql, [poamIds]);

    const mitigated = teamKeys(mitigations, m => m.isActive && m.mitigationText && m.mitigationText.trim() !== '');
    const milestoned = teamKeys(milestones, m => m.milestoneComments && m.milestoneComments.length >= 15);

    return groupByPoam(poamIds, rowPoamAssignedTeams, row => {
        const key = `${row.poamId}:${row.assignedTeamId}`;
        let complete;

        if (row.isGlobalFinding) {
            complete = 'global';
        } else {
            const hasMitigation = mitigated.has(key);
            const hasMilestone = milestoned.has(key);

            if (hasMitigation && hasMilestone) {
                complete = 'true';
            } else if (hasMitigation || hasMilestone) {
                complete = 'partial';
            } else {
                complete = 'false';
            }
        }

        return {
            assignedTeamId: row.assignedTeamId,
            assignedTeamName: row.assignedTeamName,
            automated: row.automated == null ? false : Boolean(row.automated),
            poamId: row.poamId,
            status: row.status,
            complete: complete,
        };
    });
}

module.exports.loadPoamAssignedTeams = loadPoamAssignedTeams;

module.exports.postPoamAssignedTeam = async function postPoamAssignedTeam(req) {
    if (!req.body.assignedTeamId) {
        throw new SmError.ClientError('assignedTeamId is required');
    }

    if (!req.body.poamId) {
        throw new SmError.ClientError('poamId is required');
    }

    return await withConnection(async connection => {
        try {
            let fetchSql = `SELECT poamId, assignedTeamId, automated FROM ${config.database.schema}.poamassignedteams WHERE assignedTeamId = ? AND poamId = ?`;
            const [existingAssignedTeam] = await connection.query(fetchSql, [req.body.assignedTeamId, req.body.poamId]);

            if (existingAssignedTeam.length > 0) {
                return existingAssignedTeam[0];
            }

            let addSql = `INSERT INTO ${config.database.schema}.poamassignedteams (poamId, assignedTeamId, automated) VALUES (?, ?, ?)`;
            await connection.query(addSql, [req.body.poamId, req.body.assignedTeamId, req.body.automated ? req.body.automated : false]);

            let assignedTeamSql = `SELECT assignedTeamName FROM ${config.database.schema}.assignedteams WHERE assignedTeamId = ?`;
            const [team] = await connection.query(assignedTeamSql, [req.body.assignedTeamId]);
            const teamName = team[0] ? team[0].assignedTeamName : 'Unknown Team';

            let action = `${teamName} was added to the Assigned Team List.`;
            let logSql = `INSERT INTO ${config.database.schema}.poamlogs (poamId, action, userId) VALUES (?, ?, ?)`;
            await connection.query(logSql, [req.body.poamId, action, req.userObject.userId]);

            let fetchNewSql = `SELECT poamId, assignedTeamId, automated FROM ${config.database.schema}.poamassignedteams WHERE assignedTeamId = ? AND poamId = ?`;
            const [newAssignedTeam] = await connection.query(fetchNewSql, [req.body.assignedTeamId, req.body.poamId]);

            if (newAssignedTeam.length > 0) {
                const result = { ...newAssignedTeam[0] };
                result.automated = result.automated == null ? null : !!result.automated;
                return result;
            } else {
                throw new Error('Assigned Team not found after insertion');
            }
        } catch (error) {
            if (error.code === 'ER_DUP_ENTRY') {
                return await withConnection(async connection => {
                    let fetchSql = `SELECT poamId, assignedTeamId, automated FROM ${config.database.schema}.poamassignedteams WHERE assignedTeamId = ? AND poamId = ?`;
                    const [existingAssignedTeam] = await connection.query(fetchSql, [req.body.assignedTeamId, req.body.poamId]);

                    const result = { ...existingAssignedTeam[0] };
                    result.automated = result.automated == null ? null : !!result.automated;
                    return result;
                });
            } else {
                throw error;
            }
        }
    });
};

module.exports.deletePoamAssignedTeam = async function deletePoamAssignedTeam(req) {
    if (!req.params.assignedTeamId) {
        throw new SmError.ClientError('assignedTeamId is required');
    }
    if (!req.params.poamId) {
        throw new SmError.ClientError('poamId is required');
    }

    await withConnection(async connection => {
        let assignedTeamSql = `SELECT assignedTeamName FROM ${config.database.schema}.assignedteams WHERE assignedTeamId = ?`;
        const [team] = await connection.query(assignedTeamSql, [req.params.assignedTeamId]);
        const teamName = team[0] ? team[0].assignedTeamName : 'Unknown Team';

        let sql = `DELETE FROM ${config.database.schema}.poamassignedteams WHERE assignedTeamId = ? AND poamId = ?`;
        await connection.query(sql, [req.params.assignedTeamId, req.params.poamId]);

        let action = `${teamName} was removed from the Assigned Team List.`;
        let logSql = `INSERT INTO ${config.database.schema}.poamlogs (poamId, action, userId) VALUES (?, ?, ?)`;
        await connection.query(logSql, [req.params.poamId, action, req.userObject.userId]);
    });
};
