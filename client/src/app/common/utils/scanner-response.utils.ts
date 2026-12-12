/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

/**
 * Tenable.sc and the Nessus adapter answer in one envelope: `{ response, error_code, error_msg }`.
 * A failed request can still arrive as a 200 with `error_msg` set and `response` empty, so a
 * list must never be read off `response` unchecked.
 */

/** What the scanner said went wrong, or `''` when the response can be used. */
export function scannerErrorOf(data: any): string {
  if (data === null || data === undefined) {
    return 'The scanner returned no data.';
  }

  if (typeof data.error_msg === 'string' && data.error_msg.trim()) {
    return data.error_msg.trim();
  }

  return Number(data.error_code) ? `The scanner reported error ${data.error_code}.` : '';
}

/**
 * The rows a scanner response carries: `response[key]`, or `response` itself when `key` is `null`.
 * Anything that is not a list (an error envelope's empty `response`, a missing property) is no rows.
 */
export function scannerRows(data: any, key: 'results' | 'usable' | null = 'results'): any[] {
  const rows = key === null ? data?.response : data?.response?.[key];

  return Array.isArray(rows) ? rows : [];
}
