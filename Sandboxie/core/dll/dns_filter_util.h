/*
 * Copyright 2025-2026 David Xanatos, xanasoft.com
 *
 * This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef DNS_FILTER_UTIL_H
#define DNS_FILTER_UTIL_H

#include <windows.h>
#include <windns.h>

#include "dns_filter.h"
#include "dnsapi_defs.h"
#include "dns_doh.h"   // DOH_RESULT
#include "dns_logging.h" // DNS_PASSTHROUGH_REASON

#ifdef __cplusplus
extern "C" {
#endif

// Internal helper for DnsQueryRaw passthrough (moved out of dns_filter.c)
int DNS_BuildSimpleQuery(
    const WCHAR* domain,
    USHORT qtype,
    BYTE* buffer,
    int bufferSize);

// Builds a DNS_RECORD linked list from IP_ENTRY list.
PDNSAPI_DNS_RECORD DNSAPI_BuildDnsRecordList(
    const WCHAR* domainName,
    WORD wType,
    LIST* pEntries,
    DNS_CHARSET CharSet,
    const DOH_RESULT* pDohResult);

// Extended type-filter decision helper (used internally by dns_filter.c)
BOOLEAN DNS_IsTypeInFilterListEx(
    const DNS_TYPE_FILTER* type_filter,
    USHORT query_type,
    DNS_PASSTHROUGH_REASON* pReason);

// Parses a named, numeric, or TYPE<number> DNS type with optional ! prefix.
BOOLEAN DNS_ParseTypeName(
    const WCHAR* name,
    USHORT* type_out,
    BOOLEAN* is_negated);

// Returns TRUE if domain is a single-label name (no dots, trailing dot ignored)
BOOLEAN DNS_IsSingleLabelDomain(const WCHAR* domain);

// Returns TRUE if domain is a DNS/NetBIOS-compatible hostname (ASCII, LDH/underscore)
// Trailing dots are allowed. IP literals should be handled separately.
BOOLEAN DNS_IsValidDnsName(const WCHAR* domain);

// Matches one compiled pattern against both dotted and non-dotted forms of a
// lowercased DNS name. The writable domain buffer must have two spare WCHARs.
struct _PATTERN;
int DNS_MatchDomainPattern(
    struct _PATTERN* pattern,
    WCHAR* domain_lwr,
    SIZE_T domain_len);

#ifdef __cplusplus
}
#endif

#endif // DNS_FILTER_UTIL_H
