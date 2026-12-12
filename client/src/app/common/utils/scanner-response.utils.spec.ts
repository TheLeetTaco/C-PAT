/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

import { scannerErrorOf, scannerRows } from './scanner-response.utils';

describe('scanner-response utils', () => {
  describe('scannerErrorOf', () => {
    it('is empty for a usable response', () => {
      expect(scannerErrorOf({ response: { results: [] }, error_code: 0, error_msg: '' })).toBe('');
    });

    it('returns the scanner message of an error envelope', () => {
      expect(scannerErrorOf({ response: '', error_code: 146, error_msg: ' Invalid repository. ' })).toBe('Invalid repository.');
    });

    it('names the error code when there is no message', () => {
      expect(scannerErrorOf({ response: '', error_code: 13 })).toBe('The scanner reported error 13.');
    });

    it('reports a missing body', () => {
      expect(scannerErrorOf(null)).toBe('The scanner returned no data.');
      expect(scannerErrorOf(undefined)).toBe('The scanner returned no data.');
    });
  });

  describe('scannerRows', () => {
    it('returns response.results by default', () => {
      expect(scannerRows({ response: { results: [{ pluginID: '1' }] } })).toEqual([{ pluginID: '1' }]);
    });

    it('returns response.usable and response itself on request', () => {
      expect(scannerRows({ response: { usable: [{ id: '2' }] } }, 'usable')).toEqual([{ id: '2' }]);
      expect(scannerRows({ response: [{ id: '3' }] }, null)).toEqual([{ id: '3' }]);
    });

    it('returns no rows for an error envelope, a missing list or a missing body', () => {
      expect(scannerRows({ response: '', error_msg: 'denied' })).toEqual([]);
      expect(scannerRows({ response: {} })).toEqual([]);
      expect(scannerRows({ response: { usable: null } }, 'usable')).toEqual([]);
      expect(scannerRows({ response: '' }, null)).toEqual([]);
      expect(scannerRows(undefined)).toEqual([]);
    });
  });
});
