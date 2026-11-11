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
const { toUnixSeconds } = require('../Services/nessusSightingService');

test('firstSeen converts the UTC DATETIME the pool returns, independent of the MySQL session time zone', () => {
    assert.equal(toUnixSeconds(new Date(Date.UTC(2025, 9, 27, 10, 0, 0))), '1761559200');
    assert.equal(toUnixSeconds('2025-10-27 10:00:00'), '1761559200', 'string DATETIME values are read as UTC');
    assert.equal(toUnixSeconds('not a date'), null);
});
