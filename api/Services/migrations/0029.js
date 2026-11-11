/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

const MigrationHandler = require('./lib/MigrationHandler')

const upMigration = [
    // "My POAMs" filters on submitterId OR ownerId; ownerId had no index, so every load scanned the table.
    `ALTER TABLE \`cpat\`.\`poam\` ADD INDEX \`idx_poam_ownerId\` (\`ownerId\`)`,

    // Unread notifications are listed per user, newest first.
    `ALTER TABLE \`cpat\`.\`notification\` ADD INDEX \`idx_notification_user_read_time\` (\`userId\`, \`read\`, \`timestamp\`)`,
]

const downMigration = [
    `ALTER TABLE \`cpat\`.\`notification\` DROP INDEX \`idx_notification_user_read_time\``,
    `ALTER TABLE \`cpat\`.\`poam\` DROP INDEX \`idx_poam_ownerId\``,
]

const migrationHandler = new MigrationHandler(upMigration, downMigration)

module.exports = {
    up: async (pool) => {
        await migrationHandler.up(pool, __filename)
    },
    down: async (pool) => {
        await migrationHandler.down(pool, __filename)
    }
}
