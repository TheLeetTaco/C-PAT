/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

const path = require('node:path');
const logger = require('../utils/logger');
const packageJson = require('../package.json');
const accessPolicy = require('../utils/accessPolicy');
const { sendError } = require('../utils/respond');

/**
 * Runs the account status check and the operation's collection access policy
 * before its controller. The resolver runs after multipart parsing and request
 * validation, so policies can read ids from multipart bodies.
 */
function withAccessPolicy(operationId, handler) {
    return async function accessControlled(req, res, next) {
        try {
            await accessPolicy.enforce(operationId, req, require('../Services/utils').pool);
        } catch (error) {
            return sendError(res, error);
        }

        return handler(req, res, next);
    };
}

function modulePathResolver(handlersPath, route, apiDoc) {
    const pathKey = route.openApiRoute.substring(route.basePath.length);
    const schema = apiDoc.paths[pathKey][route.method.toLowerCase()];
    const controller = schema.tags[0];
    const method = schema['operationId'];
    const modulePath = path.join(handlersPath, controller);
    const handler = require(modulePath);
    if (handler[method] === undefined) {
        throw new Error(`Could not find a [${method}] function in ${modulePath} when trying to route [${route.method} ${route.expressRoute}].`);
    }
    return withAccessPolicy(method, handler[method]);
}

function buildResponseValidationConfig() {
    return {
        onError: (error, body, req) => {
            logger.writeError('rest', 'responseValidation', {
                error,
                request: logger.serializeRequest(req),
                body,
            });
        },
    };
}

function logAppConfig(config) {
    logger.writeInfo('bootstrapUtils', 'starting bootstrap', {
        version: packageJson.version,
        env: logger.serializeEnvironment(),
        dirname: __dirname,
        cwd: process.cwd(),
    });
    logger.writeInfo('bootstrapUtils', 'configuration', config);
}

module.exports = {
    modulePathResolver,
    buildResponseValidationConfig,
    logAppConfig,
};
