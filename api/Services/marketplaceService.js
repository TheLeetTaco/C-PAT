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
const SmError = require('../utils/error');

async function withConnection(callback) {
    const connection = await dbUtils.pool.getConnection();
    try {
        return await callback(connection);
    } finally {
        connection.release();
    }
}

module.exports.getAllThemes = async function getAllThemes() {
    return await withConnection(async connection => {
        const sql = `SELECT * FROM ${config.database.schema}.themes`;
        const [rows] = await connection.query(sql);
        return rows;
    });
};

module.exports.purchaseTheme = async function purchaseTheme(userId, themeId) {
    if (!themeId) {
        throw new SmError.ClientError('themeId is required');
    }

    // One transaction with the user row locked: concurrent purchases by the same user run one at a
    // time, and a failed insert no longer leaves the points already deducted.
    return await dbUtils.withTransaction(async connection => {
        const userQuery = `SELECT points FROM ${config.database.schema}.user WHERE userId = ? FOR UPDATE`;
        const [userRows] = await connection.query(userQuery, [userId]);
        if (userRows.length === 0) {
            throw new SmError.NotFoundError('User not found');
        }
        const userPoints = userRows[0].points;

        const themeQuery = `SELECT cost FROM ${config.database.schema}.themes WHERE themeId = ?`;
        const [themeRows] = await connection.query(themeQuery, [themeId]);
        if (themeRows.length === 0) {
            throw new SmError.NotFoundError('Theme not found');
        }
        const themeCost = themeRows[0].cost;

        const ownedQuery = `SELECT 1 FROM ${config.database.schema}.marketplace WHERE themeId = ? AND userId = ? LIMIT 1`;
        const [ownedRows] = await connection.query(ownedQuery, [themeId, userId]);
        if (ownedRows.length > 0) {
            throw new SmError.ClientError('Theme already purchased');
        }

        if (userPoints < themeCost) {
            throw new SmError.ClientError('Not enough points');
        }

        const deductPointsQuery = `UPDATE ${config.database.schema}.user SET points = points - ? WHERE userId = ? AND points >= ?`;
        const [deducted] = await connection.query(deductPointsQuery, [themeCost, userId, themeCost]);
        if (deducted.affectedRows === 0) {
            throw new SmError.ClientError('Not enough points');
        }

        const purchaseQuery = `INSERT INTO ${config.database.schema}.marketplace (themeId, userId) VALUES (?, ?)`;
        await connection.query(purchaseQuery, [themeId, userId]);

        return { success: true, message: 'Theme purchased successfully' };
    });
};

module.exports.getUserThemes = async function getUserThemes(userId) {
    return await withConnection(async connection => {
        const sql = `SELECT themes.* FROM ${config.database.schema}.themes
                     JOIN ${config.database.schema}.marketplace ON themes.themeId = marketplace.themeId
                     WHERE marketplace.userId = ?`;
        const [rows] = await connection.query(sql, [userId]);
        return rows;
    });
};

module.exports.getUserPoints = async function getUserPoints(userId) {
    return await withConnection(async connection => {
        const sql = `SELECT userId, points FROM ${config.database.schema}.user WHERE userId = ?`;
        const [row] = await connection.query(sql, [userId]);

        if (row.length === 0) {
            throw new SmError.NotFoundError('User not found');
        }

        return row[0];
    });
};
