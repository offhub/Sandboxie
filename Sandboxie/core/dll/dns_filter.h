/*
 * Copyright 2022-2026 David Xanatos, xanasoft.com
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

#ifndef DNS_FILTER_H
#define DNS_FILTER_H

#include <windows.h>
#include "common/list.h"
#include "common/netfw.h"
#include "common/my_wsa.h"  // For SOCKET type

#ifdef __cplusplus
extern "C" {
#endif

extern LIST    DNS_FilterList;
extern BOOLEAN DNS_FilterEnabled;
extern BOOLEAN DNS_DnsApiHookEnabled;  // FilterDnsApi setting (default: enabled)
extern BOOLEAN DNS_MapIpv4ToIpv6;  // DnsMapIpv4ToIpv6 setting (default: disabled)

// Exclusion resolver mode for NetworkDnsFilterExclude
// - SYS: excluded domains bypass filtering AND use system DNS (default)
// - ENC: excluded domains bypass filtering but still use encrypted DNS for passthrough
typedef enum _DNS_EXCLUDE_RESOLVE_MODE {
    DNS_EXCLUDE_RESOLVE_SYS = 0,
    DNS_EXCLUDE_RESOLVE_ENC = 1,
} DNS_EXCLUDE_RESOLVE_MODE;

typedef struct _IP_ENTRY
{
    LIST_ELEM list_elem;
    USHORT    Type;
    IP_ADDRESS IP;
} IP_ENTRY;

// DNS Type Filter - specifies which DNS record types to filter for a pattern
// If NULL, the matching base rule applies to all query types; only A/AAAA/ANY
// can be synthesized, while other types return NOERROR + NODATA.
// Supports wildcard '*' to filter all types
// Supports '!' prefix for negation (passthrough instead of block/intercept)
#define MAX_DNS_TYPE_FILTERS 32
typedef struct _DNS_TYPE_FILTER
{
    USHORT allowed_types[MAX_DNS_TYPE_FILTERS];  // Array of DNS types to filter (0-terminated)
    USHORT negated_types[MAX_DNS_TYPE_FILTERS];  // Array of negated types (! prefix - passthrough)
    USHORT type_count;                            // Number of types in allowed_types array
    USHORT negated_count;                         // Number of types in negated_types array
    BOOLEAN has_wildcard;                         // TRUE if '*' wildcard specified (filter all types)
    BOOLEAN wildcard_negated;                     // TRUE if '!*' specified (passthrough all types)
} DNS_TYPE_FILTER;

// Auxiliary data stored with each DNS filter pattern.
typedef struct _DNS_FILTER_AUX
{
    LIST* ip_entries;                    // List of IP_ENTRY (NULL for block mode)
} DNS_FILTER_AUX;

BOOLEAN WSA_InitNetDnsFilter(HMODULE module);
BOOLEAN DNSAPI_Init(HMODULE module);
BOOLEAN WINHTTP_Init(HMODULE module);
BOOLEAN DNS_IsExcluded(const WCHAR* domain);

// Extended exclusion query that also returns the configured resolver mode.
// Returns TRUE if excluded, FALSE if not excluded.
BOOLEAN DNS_IsExcludedWithMode(const WCHAR* domain, DNS_EXCLUDE_RESOLVE_MODE* pModeOut);
BOOLEAN DNS_CheckFilter(const WCHAR* pszName, WORD wType, LIST** ppEntries);

// Accessors for unhooked DNSAPI functions (used by rebind probes)
void* DNSAPI_GetSystemDnsQueryW(void);
void* DNSAPI_GetSystemDnsRecordListFree(void);

// Exact-match-only filter lookup.
// For IP literals this prevents wildcard rules (e.g. "*") from matching.
// Returns TRUE only if an exact NetworkDnsFilter entry exists for pszName.
// On success, *ppEntries is NULL for block-mode rules or points to the rule's IP_ENTRY list.
// *ppTypeFilter may be NULL if no NetworkDnsFilterType was configured for the entry.
BOOLEAN DNS_TryGetExactFilterMatch(const WCHAR* pszName, LIST** ppEntries, DNS_TYPE_FILTER** ppTypeFilter);

// Match a (lowercased) DNS domain against a pattern list.
// Returns best match length (>0) if matched, 0 otherwise.
// Note: domain buffer may be temporarily modified during matching.
struct _PATTERN;
int WINAPI DNS_DomainMatchPatternList(WCHAR* domain_lwr, SIZE_T domain_len, LIST* pat_list, struct _PATTERN** found_pat);

// Match a constant DNS domain without requiring a caller-owned writable buffer.
int WINAPI DNS_FindDomainPattern(const WCHAR* domain, LIST* pat_list, struct _PATTERN** found_pat);

// DNS Type Filter Helper Functions (used by socket_hooks.c)
BOOLEAN DNS_IsTypeInFilterList(const DNS_TYPE_FILTER* type_filter, USHORT query_type);
BOOLEAN DNS_IsTypeNegated(const DNS_TYPE_FILTER* type_filter, USHORT query_type);
BOOLEAN DNS_CanSynthesizeResponse(USHORT query_type);
const WCHAR* DNS_GetTypeName(WORD wType);
void DNS_GetFilterRuleData(
    PVOID* aux,
    const WCHAR* domain,
    LIST** pEntries,
    DNS_TYPE_FILTER** type_filter);

// DNS Raw Socket Logging Helpers (unified logging format)
void DNS_LogRawSocketIntercepted(const WCHAR* protocol, const WCHAR* domain, WORD wType, 
                                  LIST* pEntries, const WCHAR* func_suffix);
void DNS_LogRawSocketBlocked(const WCHAR* protocol, const WCHAR* domain, WORD wType, 
                             const WCHAR* reason, const WCHAR* func_suffix);
void DNS_LogRawSocketDebug(const WCHAR* protocol, const WCHAR* domain, WORD wType,
                           int query_len, int response_len, const WCHAR* func_suffix, 
                           SOCKET s);

#ifdef __cplusplus
}
#endif

#endif // DNS_FILTER_H
