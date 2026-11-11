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

const DAY_SECONDS = 24 * 60 * 60;
const PROTOCOL_NUMBERS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

/** Tenable filters that have no Nessus Professional equivalent. */
const UNSUPPORTED_FILTERS = new Set([
    'asset',
    'auditFile',
    'policy',
    'responsibleUser',
    'assetCriticalityRating',
    'assetExposureScore',
    'aesSeverity',
    'acceptRiskStatus',
    'recastRiskStatus',
    'dataFormat',
    'cgiScanEnabled',
    'paranoidScanEnabled',
    'thoroughScanEnabled',
    'wasVuln',
    'wasInputName',
    'wasInputType',
    'wasHttpMethod',
    'wasURL',
    'vulnUUID',
    'cvssV4ThreatScore',
    'cvssV4ThreatVector',
    'cvssV4Supplemental',
]);

function tokens(value) {
    if (Array.isArray(value)) return value.map(v => (v && typeof v === 'object' ? v.id : v)).map(String);

    return String(value ?? '')
        .split(',')
        .map(t => t.trim())
        .filter(Boolean);
}

function negate(operator, predicate) {
    return operator === '!=' ? f => !predicate(f) : predicate;
}

const MAX_PATTERN_LENGTH = 256;
/** Text beyond this many characters is not searched by pcre filters, which bounds the cost of a single test. */
const MAX_PCRE_INPUT = 16 * 1024;
/** Total time one request may spend in pcre tests before the remaining tests are skipped. */
const PCRE_BUDGET_MS = 1000;

/**
 * Rejects pattern shapes whose matching time grows faster than quadratically:
 * quantified groups, backreferences, and more than one unbounded quantifier
 * (each extra `*`, `+` or `{n,}` multiplies the backtracking by the input length).
 */
function isSafePattern(pattern) {
    let unbounded = 0;
    let inClass = false;

    for (let i = 0; i < pattern.length; i += 1) {
        const c = pattern[i];

        if (c === '\\') {
            if (!inClass && /[1-9k]/.test(pattern[i + 1] ?? '')) return false;
            i += 1;
            continue;
        }
        if (inClass) {
            if (c === ']') inClass = false;
            continue;
        }
        if (c === '[') {
            inClass = true;
            continue;
        }

        const quantifier = c === '*' || c === '+' || c === '{';

        if (quantifier && pattern[i - 1] === ')') return false;
        if (c === '*' || c === '+' || (c === '{' && /^\{\d*,\}/.test(pattern.slice(i)))) unbounded += 1;
        if (unbounded > 1) return false;
    }

    return true;
}

function compile(pattern, flags = 'i') {
    try {
        return new RegExp(pattern, flags);
    } catch {
        return null;
    }
}

/** Compiles a caller-supplied pattern, refusing ones that could stall the event loop. */
function regex(pattern, flags = 'i') {
    if (pattern.length > MAX_PATTERN_LENGTH || !isSafePattern(pattern)) return null;

    return compile(pattern, flags);
}

/** Wildcards come from escaped text joined by `.*` and are tested against short xref values, so they skip the pcre guard. */
function wildcardToRegex(pattern) {
    return compile(`^${pattern.split('*').map(escapeRegex).join('.*')}$`);
}

function escapeRegex(text) {
    return text.replaceAll(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`);
}

/** Shared by every pcre filter in one request, so many findings cannot add up to a long stall. */
function pcreBudget(warnings) {
    return { spentMs: 0, exhausted: false, warnings };
}

function runPcre(re, text, budget) {
    if (budget.exhausted) return false;

    const start = performance.now();
    const matched = re.test(String(text ?? '').slice(0, MAX_PCRE_INPUT));

    budget.spentMs += performance.now() - start;

    if (budget.spentMs > PCRE_BUDGET_MS) {
        budget.exhausted = true;
        budget.warnings.push('A pcre filter took too long to evaluate; remaining findings were treated as not matching. Use a more specific pattern.');
    }

    return matched;
}

function textMatcher(operator, value, getter, ctx) {
    if (operator === 'pcre') {
        const re = regex(String(value));

        if (!re) {
            ctx.warnings.push(`The pcre pattern "${String(value).slice(0, 64)}" was refused because it is too long or could backtrack excessively.`);

            return () => false;
        }

        return f => runPcre(re, getter(f), ctx.pcre);
    }

    const needles = tokens(value).map(t => t.toLowerCase());

    if (operator === '=' || operator === '!=') {
        const wanted = new Set(needles);

        return negate(operator, f => wanted.has(String(getter(f) || '').toLowerCase()));
    }

    return negate(operator, f => {
        const haystack = String(getter(f) || '').toLowerCase();

        return needles.some(n => haystack.includes(n));
    });
}

function containsMatcher(operator, value, getter) {
    const needles = tokens(value).map(t => t.toLowerCase());

    return negate(operator, f => {
        const haystack = String(getter(f) || '').toLowerCase();

        return needles.some(n => haystack.includes(n));
    });
}

function ipToInt(ip) {
    const parts = ip.split('.').map(Number);

    if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return null;

    return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function ipRange(token) {
    if (token.includes('/')) {
        const [base, bits] = token.split('/');
        const start = ipToInt(base);
        const prefix = Number(bits);

        if (start === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;

        const size = 2 ** (32 - prefix);
        const from = Math.floor(start / size) * size;

        return [from, from + size - 1];
    }

    if (token.includes('-')) {
        const [a, b] = token.split('-').map(ipToInt);

        return a === null || b === null ? null : [Math.min(a, b), Math.max(a, b)];
    }

    const single = ipToInt(token);

    return single === null ? null : [single, single];
}

function ipMatcher(operator, value) {
    const ranges = tokens(value).map(ipRange).filter(Boolean);

    return negate(operator, f => {
        const ip = ipToInt(f.host.ip);

        return ip !== null && ranges.some(([from, to]) => ip >= from && ip <= to);
    });
}

function numberMatcher(operator, value, getter) {
    const wanted = tokens(value).map(Number);

    switch (operator) {
        case '>=':
            return f => getter(f) >= wanted[0];
        case '<=':
            return f => getter(f) <= wanted[0];
        default:
            return negate(operator, f => wanted.includes(getter(f)));
    }
}

function rangeMatcher(value, getter) {
    if (String(value).toLowerCase() === 'none') {
        return f => getter(f) === '' || getter(f) === null || getter(f) === undefined;
    }

    const [min, max] = String(value).split('-').map(Number);

    return f => {
        const raw = getter(f);

        if (raw === '' || raw === null || raw === undefined) return false;

        const n = Number(raw);

        return n >= min && n <= max;
    };
}

function startOfMonth(d, offset = 0) {
    return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + offset, 1) / 1000;
}

function startOfQuarter(d, offset = 0) {
    const quarterMonth = Math.floor(d.getUTCMonth() / 3) * 3;

    return Date.UTC(d.getUTCFullYear(), quarterMonth + offset * 3, 1) / 1000;
}

function startOfYear(d, offset = 0) {
    return Date.UTC(d.getUTCFullYear() + offset, 0, 1) / 1000;
}

/**
 * Tenable date grammar: "a:b" is between a and b days ago ("all" for no upper
 * bound), named periods, "none" for absent dates, "All" for anything.
 */
function dateWindow(value, nowSeconds) {
    const text = String(value ?? '').trim();
    const now = new Date(nowSeconds * 1000);

    if (!text || text.toLowerCase() === 'all') return null;

    if (text.includes(':')) {
        const [fromDays, toDays] = text.split(':');
        const to = nowSeconds - (Number(fromDays) || 0) * DAY_SECONDS;
        const from = toDays === 'all' ? Number.NEGATIVE_INFINITY : nowSeconds - Number(toDays) * DAY_SECONDS;

        return [from, to];
    }

    switch (text) {
        case 'currentMonth':
            return [startOfMonth(now), nowSeconds];
        case 'lastMonth':
            return [startOfMonth(now, -1), startOfMonth(now)];
        case 'currentQuarter':
            return [startOfQuarter(now), nowSeconds];
        case 'lastQuarter':
            return [startOfQuarter(now, -1), startOfQuarter(now)];
        case 'currentYear':
            return [startOfYear(now), nowSeconds];
        case 'lastYear':
            return [startOfYear(now, -1), startOfYear(now)];
        default:
            return undefined;
    }
}

function dateMatcher(value, getter, nowSeconds) {
    if (String(value).toLowerCase() === 'none') {
        return f => !getter(f) || getter(f) === '-1';
    }

    const window = dateWindow(value, nowSeconds);

    if (window === null) return () => true;
    if (window === undefined) return null;

    const [from, to] = window;

    return f => {
        const ts = Number(getter(f));

        return ts > 0 && ts >= from && ts <= to;
    };
}

function xrefMatcher(operator, value, types) {
    const patterns = tokens(value).map(token => {
        const [type, pattern] = token.includes('|') ? token.split('|') : [null, token];

        // Case-insensitive, so xref values need no per-test upper-casing.
        return { type: type ? type.toUpperCase() : null, re: wildcardToRegex(pattern) };
    });

    return negate(operator, f =>
        f.plugin.xrefs.some(ref => {
            if (types && !types.includes(ref.type)) return false;

            return patterns.some(p => (!p.type || p.type === ref.type) && p.re?.test(ref.value));
        })
    );
}

function pluginTypeMatcher(value) {
    switch (String(value)) {
        case 'active':
            return f => f.plugin.family.type !== 'compliance';
        case 'compliance':
            return f => f.plugin.family.type === 'compliance';
        case 'all':
            return () => true;
        default:
            return () => false;
    }
}

function protocolMatcher(value) {
    const wanted = new Set(tokens(value).map(t => (PROTOCOL_NUMBERS[t] || t).toUpperCase()));

    return f => wanted.has(f.protocol);
}

/** Host name filters accept exact, contains (~ or ~=), pcre and negated matches. */
function nameMatcher(operator, value, getter, ctx) {
    if (operator === '~' || operator === '~=') return containsMatcher('=', value, getter);

    return textMatcher(operator, value, getter, ctx);
}

const PLUGIN_DATE_FIELDS = {
    patchPublished: 'patchPubDate',
    pluginPublished: 'pluginPubDate',
    pluginModified: 'pluginModDate',
    vulnPublished: 'vulnPubDate',
    seolDate: 'seolDate',
};

const PLUGIN_RANGE_FIELDS = {
    vprScore: 'vprScore',
    baseCVSSScore: 'baseScore',
    cvssV3BaseScore: 'cvssV3BaseScore',
    cvssV4BaseScore: 'cvssV4BaseScore',
    epssScore: 'epssScore',
};

const PLUGIN_TEXT_FIELDS = {
    cpe: 'cpe',
    cvssVector: 'cvssVector',
    cvssV3Vector: 'cvssV3Vector',
    cvssV4Vector: 'cvssV4Vector',
    exploitFrameworks: 'exploitFrameworks',
};

const XREF_FIELDS = {
    xref: null,
    cveID: ['CVE'],
    iavmID: ['IAVA', 'IAVB', 'IAVT'],
    msbulletinID: ['MSFT', 'MSKB'],
    cceID: ['CCE'],
};

/** Builders for filters that need their own matching rules; each receives (operator, value, ctx). */
const FILTER_BUILDERS = {
    pluginID: (operator, value) => {
        if (operator === '>=' || operator === '<=') return numberMatcher(operator, value, f => Number(f.pluginID));

        const ids = new Set(tokens(value));

        return negate(operator, f => ids.has(f.pluginID));
    },
    pluginName: (operator, value, ctx) =>
        operator === 'pcre' || operator === '!=' ? textMatcher(operator, value, f => f.plugin.name, ctx) : containsMatcher(operator, value, f => f.plugin.name),
    pluginText: (operator, value, ctx) =>
        operator === 'pcre' ? textMatcher(operator, value, f => f.pluginOutput, ctx) : containsMatcher(operator, value, f => f.pluginOutput),
    family: (operator, value) => {
        const wanted = new Set(tokens(value));

        return negate(operator, f => wanted.has(f.plugin.family.id) || wanted.has(f.plugin.family.name));
    },
    severity: (operator, value) => numberMatcher(operator, value, f => f.severity),
    exploitAvailable: (operator, value) => {
        const wanted = ['true', 'yes'].includes(String(value).toLowerCase());

        return negate(operator, f => (f.plugin.exploitAvailable === 'true') === wanted);
    },
    ip: ipMatcher,
    dnsName: (operator, value, ctx) => nameMatcher(operator, value, f => f.host.dnsName, ctx),
    netbiosName: (operator, value, ctx) => nameMatcher(operator, value, f => f.host.netbiosName, ctx),
    operatingSystem: (operator, value) => containsMatcher(operator, value, f => f.host.operatingSystem),
    hostUUID: (operator, value, ctx) => textMatcher(operator, value, f => f.host.hostUUID, ctx),
    uuid: (operator, value, ctx) => textMatcher(operator, value, f => f.host.uuid, ctx),
    port: (operator, value) => numberMatcher(operator, value, f => f.port),
    protocol: (operator, value) => negate(operator, protocolMatcher(value)),
    stigSeverity: (operator, value, ctx) => textMatcher(operator, value, f => f.plugin.stigSeverity, ctx),
    pluginType: (operator, value) => negate(operator, pluginTypeMatcher(value)),
    lastSeen: (_operator, value, ctx) => dateMatcher(value, f => f.lastSeen, ctx.nowSeconds),
    firstSeen: (_operator, value, ctx) => dateMatcher(value, f => f.firstSeen, ctx.nowSeconds),
    mitigatedStatus: (_operator, value) => (String(value) === 'previously' ? () => false : () => true),
};

/** Filters whose result depends only on the finding's host. */
const HOST_FILTERS = new Set(['ip', 'dnsName', 'netbiosName', 'operatingSystem', 'hostUUID', 'uuid']);
/** Filters whose result depends only on the finding's plugin. */
const PLUGIN_FILTERS = new Set(['pluginName', 'family', 'exploitAvailable', 'stigSeverity', 'pluginType']);

/**
 * Snapshots share one host object per host and one plugin object per plugin
 * across findings, so a filter that reads only one of them is evaluated once
 * per host or plugin instead of once per finding.
 */
function memoizeOn(select, predicate) {
    const results = new WeakMap();

    return f => {
        const key = select(f);
        let result = results.get(key);

        if (result === undefined) {
            result = predicate(f);
            results.set(key, result);
        }

        return result;
    };
}

function buildUnmemoized(filterName, operator, value, ctx) {
    if (Object.hasOwn(PLUGIN_DATE_FIELDS, filterName)) {
        return dateMatcher(value, f => f.plugin[PLUGIN_DATE_FIELDS[filterName]], ctx.nowSeconds);
    }
    if (Object.hasOwn(PLUGIN_RANGE_FIELDS, filterName)) {
        return rangeMatcher(value, f => f.plugin[PLUGIN_RANGE_FIELDS[filterName]]);
    }
    if (Object.hasOwn(PLUGIN_TEXT_FIELDS, filterName)) {
        return containsMatcher(operator, value, f => f.plugin[PLUGIN_TEXT_FIELDS[filterName]]);
    }
    if (Object.hasOwn(XREF_FIELDS, filterName)) {
        return xrefMatcher(operator, value, XREF_FIELDS[filterName]);
    }

    return Object.hasOwn(FILTER_BUILDERS, filterName) ? FILTER_BUILDERS[filterName](operator, value, ctx) : null;
}

function isPluginLevel(filterName) {
    return (
        PLUGIN_FILTERS.has(filterName) ||
        Object.hasOwn(PLUGIN_DATE_FIELDS, filterName) ||
        Object.hasOwn(PLUGIN_RANGE_FIELDS, filterName) ||
        Object.hasOwn(PLUGIN_TEXT_FIELDS, filterName) ||
        Object.hasOwn(XREF_FIELDS, filterName)
    );
}

function buildPredicate(filter, ctx) {
    const { filterName, operator = '=', value } = filter;
    const predicate = buildUnmemoized(filterName, operator, value, ctx);

    if (!predicate) return null;
    if (HOST_FILTERS.has(filterName)) return memoizeOn(f => f.host, predicate);
    if (isPluginLevel(filterName)) return memoizeOn(f => f.plugin, predicate);

    return predicate;
}

/**
 * Compiles Tenable-style analysis filters into a single predicate over
 * normalized findings. Unsupported filters are skipped and reported. The
 * returned warnings array can still grow while the predicate runs (pcre budget).
 */
function compileFilters(filters = [], { nowSeconds = Math.floor(Date.now() / 1000) } = {}) {
    const predicates = [];
    const warnings = [];
    const ctx = { nowSeconds, warnings, pcre: pcreBudget(warnings) };
    let scanIds = [];

    for (const filter of Array.isArray(filters) ? filters : []) {
        if (!filter?.filterName) continue;

        if (filter.filterName === 'repository') {
            scanIds = tokens(filter.value);
            continue;
        }

        if (UNSUPPORTED_FILTERS.has(filter.filterName)) {
            warnings.push(`The ${filter.filterName} filter is not supported for Nessus Professional and was ignored.`);
            continue;
        }

        const predicate = buildPredicate(filter, ctx);

        if (predicate) predicates.push(predicate);
        else warnings.push(`The ${filter.filterName} filter value was not understood and was ignored.`);
    }

    return {
        scanIds,
        warnings,
        predicate: finding => predicates.every(p => p(finding)),
    };
}

module.exports = { compileFilters, UNSUPPORTED_FILTERS, dateWindow, ipRange };
