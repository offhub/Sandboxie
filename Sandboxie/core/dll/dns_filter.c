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

//---------------------------------------------------------------------------
// DNS Filtering / Encrypted DNS
//
// This module applies domain-based DNS policy for sandboxed processes.
// Multiple interception layers feed a shared pattern engine (NetworkDnsFilter)
// and can optionally use encrypted DNS for passthrough resolution.
//
// Interception layers:
//   1) GetAddrInfo hooks (ws2_32.dll)
//      - getaddrinfo / GetAddrInfoW / GetAddrInfoExW
//
//   2) WSALookupService hooks (ws2_32.dll)
//      - WSALookupServiceBeginW/NextW/End
//      - Returns: WSAQUERYSETW with HOSTENT BLOB (HOSTENT uses relative pointers)
//
//   3) DnsApi hooks (dnsapi.dll)
//      - DnsQuery_A/W/UTF8, DnsQueryEx, DnsQueryRaw (+ free/cancel helpers)
//
//   4) Raw socket DNS filtering (ws2_32.dll)
//      - Implemented in socket_hooks.c: filters direct DNS packets (UDP/TCP port 53)
//      - Controlled by: FilterRawDns (hook enable), policy is still driven by
//        NetworkDnsFilter patterns.
//
// Core policy settings (Sandboxie.ini):
//   NetworkDnsFilter=[process,]domain[:ip1;ip2;...]
//     - If no IPs: block mode (NXDOMAIN)
//     - With IPs: synthesize answers from configured IP list.
//       Without a matching NetworkDnsFilterType rule, all query types are filtered:
//       only A/AAAA/ANY can be synthesized; other RR types return NOERROR+NODATA.
//
//   NetworkDnsFilterType=[process,]domain;Type=type[;Type=type]...
//     - Optional type gating for filter-mode (domain:ip). Supports negation '!'.
//     - If configured: unlisted types pass through to real DNS; listed but
//       unsupported types return NOERROR+NODATA.
//     - No effect in block-mode.
//
//   NetworkDnsFilterExclude=[process,]pattern[;Resolve=sys|enc]
//     - Higher priority allowlist. Excluded domains bypass NetworkDnsFilter.
//     - Optional resolution mode per pattern:
//         * sys: resolve via system DNS
//         * enc: resolve via EncryptedDnsServer (if configured)
//     - Special token: @nodot@ matches single-label names (no dots, trailing dot ignored)
//     - Special token: @ip@ matches IP literals (IPv4/IPv6)
//     - Special token: @pip@ matches private IP literals (RFC1918, ULA fc00::/7, loopback)
//     - Special token: @lrdns@ matches local reverse DNS names for private/loopback IPs
//     - With EncDns enabled, special-token defaults use system DNS unless overridden
//
// Hook enablement / behavior toggles:
//   FilterDnsApi=[process,]y|n     (default: y)
//   FilterRawDns=[process,]y|n[;Port=port]... (default: n)
//   FilterWinHttp=[process,]y|n    (default: n)
//   FilterMsQuic=[process,]y|n[;Mode=block|allow] (default: n)
//   DnsMapIpv4ToIpv6=[process,]y|n (default: n)
//   DnsTrace=y|n                   (logging)
//   DnsDebug=[process,]y|n         (verbose logging)
//   SuppressDnsLog=[process,]y|n   (default: y)
//
// Encrypted DNS:
//   EncryptedDnsServer=[process,]Server=url
//     - Encrypted resolver(s) for passthrough/excluded domains.
//     - Requires a valid supporter certificate (DNS_HasValidCertificate).
//     - Supports multiple config lines and per-process overrides.
//     - URL schemes and advanced options are parsed by dns_encrypted.c/dns_doh.c
//       (e.g. https:// / httpx://, QUIC/AUTO modes, and query-string options).
//
// Naming Convention:
//    WSA_*    - WSALookupService API specific functions
//    DNSAPI_* - DnsApi specific functions  
//    Socket_* - Raw socket interception functions (in socket_hooks.c)
//    DNS_*    - Shared infrastructure (filter lists, IP entries, config)
//
// Modular File Organization:
//    dns_filter.c/h     - Shared infrastructure + DNSAPI/WSA hooks (this file)
//    winhttp_filter.c/h - WinHTTP connection filtering (FilterWinHttp)
//    winhttp_defs.h     - WinHTTP function pointer types and constants
//    dns_doh.c/h        - DNS-over-HTTPS (DoH) client implementation
//    dns_doq.c/h        - DNS-over-QUIC (DoQ) client implementation
//    dns_encrypted.c/h  - Shared encrypted DNS infrastructure
//    dns_logging.c/h    - Centralized DNS logging
//    dns_wire.h         - DNS wire format parsing utilities
//    msquic_filter.c/h  - MsQuic (QUIC/HTTP3) connection filtering
//    socket_hooks.c/h   - Raw socket DNS interception (FilterRawDns)
//    dnsapi_defs.h      - DnsApi type definitions
//    wsa_defs.h         - WSA type definitions
//
// IMPORTANT: HOSTENT structures in BLOB format use RELATIVE POINTERS (offsets)
//            not absolute pointers. All pointer-typed fields in HOSTENT contain
//            offset values from the HOSTENT base address. Consumer code must
//            convert these offsets to absolute pointers using ABS_PTR before
//            dereferencing. This is required by Windows BLOB specification for
//            relocatable data structures.
//---------------------------------------------------------------------------

#define NOGDI
#include "dll.h"

#include <windows.h>
#include <wchar.h>
#include <oleauto.h>
#include <SvcGuid.h>
#include <windns.h>
#include <winhttp.h>
#include "common/my_wsa.h"
#include "common/netfw.h"
#include "common/map.h"
#include "wsa_defs.h"
#include "dnsapi_defs.h"
#include "dns_rebind.h"
#include "obj.h"

// Additional getaddrinfo structures not defined in wsa_defs.h
// (wsa_defs.h already defines ADDRINFOW, PADDRINFOW, P_GetAddrInfoW, P_FreeAddrInfoW)

#ifndef WSAAPI
#define WSAAPI WINAPI
#endif

#ifndef AI_CANONNAME
#define AI_CANONNAME 0x0002
#endif

#ifndef AI_NUMERICHOST
#define AI_NUMERICHOST 0x0004
#endif

#ifndef AI_NUMERICSERV
#define AI_NUMERICSERV 0x0008
#endif

#ifndef AI_ALL
#define AI_ALL 0x0100
#endif

#ifndef AI_V4MAPPED
#define AI_V4MAPPED 0x0800
#endif

// NOTE: AI_SBIE_MARKER (0x80000000) was previously used to tag our ADDRINFOW 
// allocations in ai_flags, but setting bit 31 made ai_flags negative (signed int),
// which could confuse applications like ping.exe that check ai_flags.
// Allocation ownership is now detected via HeapValidate on the private heap.
// #define AI_SBIE_MARKER  0x80000000  // REMOVED - no longer used

// ANSI version of addrinfo is defined in dns_rebind.h (ADDRINFOA/PADDRINFOA)

// Extended addrinfo for GetAddrInfoExW (not in wsa_defs.h)
// Use ADDRINFOEX2W layout for Windows Vista+ compatibility with webio.dll.
// Windows webio expects ai_version and ai_fqdn fields when processing DNS results.
// Without these fields, webio reads garbage memory causing access violations.
typedef struct addrinfoexW {
    int                 ai_flags;
    int                 ai_family;
    int                 ai_socktype;
    int                 ai_protocol;
    size_t              ai_addrlen;
    PWSTR               ai_canonname;
    struct sockaddr*    ai_addr;
    void*               ai_blob;
    size_t              ai_bloblen;
    LPGUID              ai_provider;
    struct addrinfoexW* ai_next;
    int                 ai_version;     // ADDRINFOEX2W: structure version (set to 2)
    PWSTR               ai_fqdn;        // ADDRINFOEX2W: fully qualified domain name
} ADDRINFOEXW, *PADDRINFOEXW, *LPADDRINFOEXW;

// Structure version constant for ADDRINFOEX2W
#define SBIE_ADDRINFOEX_VERSION 2

// Completion routine for async GetAddrInfoExW
typedef void (CALLBACK *LPLOOKUPSERVICE_COMPLETION_ROUTINE)(
    DWORD    dwError,
    DWORD    dwBytes,
    LPOVERLAPPED lpOverlapped);

// WSA error codes
#ifndef WSAHOST_NOT_FOUND
#define WSAHOST_NOT_FOUND    11001
#endif
#ifndef WSANO_DATA
#define WSANO_DATA           11004
#endif
#ifndef WSA_NOT_ENOUGH_MEMORY
#define WSA_NOT_ENOUGH_MEMORY 8
#endif
#ifndef WSA_INVALID_HANDLE
#define WSA_INVALID_HANDLE ERROR_INVALID_HANDLE
#endif

#include "socket_hooks.h"
#include "dns_filter.h"
#include "dns_filter_util.h"
#include "dns_logging.h"
#include "dns_doh.h"  // Includes dns_encrypted.h for EncryptedDns_* and ENCRYPTED_DNS_* types
#include "dns_wire.h" // For DNS_FlipHeaderToHost
#include "winhttp_filter.h"  // For WinHttp_Init
#include "common/pattern.h"
#include "common/str_util.h"
#include "core/drv/api_defs.h"
#include "core/drv/verify.h"


//---------------------------------------------------------------------------
// Functions
//---------------------------------------------------------------------------

// WSALookupService API hooks (ws2_32.dll)
static int WSA_WSALookupServiceBeginW(
    LPWSAQUERYSETW  lpqsRestrictions,
    DWORD           dwControlFlags,
    LPHANDLE        lphLookup);

static int WSA_WSALookupServiceNextW(
    HANDLE          hLookup,
    DWORD           dwControlFlags,
    LPDWORD         lpdwBufferLength,
    LPWSAQUERYSETW  lpqsResults);

// DNS rebind sanitizers are implemented in dns_rebind.c

static int WSA_WSALookupServiceEnd(HANDLE hLookup);

// DnsApi hooks (dnsapi.dll)
static DNS_STATUS DNSAPI_DnsQuery_A(
    PCSTR           pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved);

static DNS_STATUS DNSAPI_DnsQuery_W(
    PCWSTR          pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved);

static DNS_STATUS DNSAPI_DnsQuery_UTF8(
    PCSTR           pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved);

static DNS_STATUS DNSAPI_DnsQueryEx(
    PDNS_QUERY_REQUEST  pQueryRequest,
    PDNS_QUERY_RESULT   pQueryResults,
    PDNS_QUERY_CANCEL   pCancelHandle);

static VOID DNSAPI_DnsRecordListFree(
    PVOID           pRecordList,
    INT             FreeType);

static DNS_STATUS DNSAPI_DnsQueryRaw(
    PDNS_QUERY_RAW_REQUEST  pQueryRequest,
    PDNS_QUERY_RAW_CANCEL   pCancelHandle);

static VOID DNSAPI_DnsQueryRawResultFree(
    PDNS_QUERY_RAW_RESULT   pQueryResults);

static DNS_STATUS DNSAPI_DnsCancelQuery(
    PDNS_QUERY_CANCEL       pCancelHandle);

// Rebind helper for IP entry lists
static void DNS_Rebind_FilterIpEntryList(const WCHAR* domain, LIST* pList);

// getaddrinfo API hooks (ws2_32.dll)
static INT WSAAPI WSA_getaddrinfo(
    PCSTR           pNodeName,
    PCSTR           pServiceName,
    const ADDRINFOA* pHints,
    PADDRINFOA*     ppResult);

static INT WSAAPI WSA_GetAddrInfoW(
    PCWSTR          pNodeName,
    PCWSTR          pServiceName,
    const ADDRINFOW* pHints,
    PADDRINFOW*     ppResult);

static INT WSAAPI WSA_GetAddrInfoExW(
    PCWSTR          pName,
    PCWSTR          pServiceName,
    DWORD           dwNameSpace,
    LPGUID          lpNspId,
    const ADDRINFOEXW* hints,
    PADDRINFOEXW*   ppResult,
    struct timeval* timeout,
    LPOVERLAPPED    lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE        lpHandle);

static INT WSAAPI WSA_GetAddrInfoExOverlappedResult(LPOVERLAPPED lpOverlapped);
static INT WSAAPI WSA_GetAddrInfoExCancel(LPHANDLE lpHandle);

static VOID WSAAPI WSA_freeaddrinfo(
    PADDRINFOA      pAddrInfo);

static VOID WSAAPI WSA_FreeAddrInfoW(
    PADDRINFOW      pAddrInfo);

static VOID WSAAPI WSA_FreeAddrInfoExW(
    PADDRINFOEXW    pAddrInfoEx);

// Helper function to check if an ADDRINFO allocation is ours
// Returns TRUE if the pointer belongs to our private DNS filter heap
static BOOLEAN DNS_IsOurAddrInfo(PVOID pAddrInfo);
static DNS_TYPE_FILTER* DNS_GetTypeFilterForDomain(const WCHAR* domain);

// EncDns helper functions (forward declarations)
static BOOLEAN DNS_TryDoHQuery(const WCHAR* domain, USHORT qtype, LIST* pListOut, DOH_RESULT* pFullResult);
static void DNS_FreeIPEntryList(LIST* pList);
static BOOLEAN DNS_DoHQueryForFamily(const WCHAR* domain, int family, LIST* pListOut, ENCRYPTED_DNS_MODE* protocolUsedOut, WCHAR* cnameOut, SIZE_T cnameOutCch);
static int DNS_DoHBuildWSALookup(LPWSAQUERYSETW lpqsRestrictions, LPHANDLE lphLookup);
static BOOLEAN WSA_ConvertAddrInfoWToEx(PADDRINFOW pResultW, PADDRINFOEXW* ppResultEx);
static BOOLEAN DNS_DoHQueryForGetAddrInfoExW(PCWSTR pName, int family, const ADDRINFOEXW* hints, PCWSTR pServiceName, PADDRINFOEXW* ppResult, ENCRYPTED_DNS_MODE* protocolUsedOut, INT* serviceErrorOut);

// Shared utility functions (implemented in net.c)
BOOLEAN WSA_GetIP(const short* addr, int addrlen, IP_ADDRESS* pIP);
void WSA_DumpIP(ADDRESS_FAMILY af, IP_ADDRESS* pIP, wchar_t* pStr);

// DNS logging functions (implemented in dns_logging.c)
BOOLEAN DNS_IsIPv4Mapped(const IP_ADDRESS* pIP);

// Socket hooks functions (implemented in socket_hooks.c)
BOOLEAN Socket_ParseDnsQuery(
    const BYTE*    packet,
    int            len,
    WCHAR*         domainOut,
    int            domainOutSize,
    USHORT*        qtype);

int Socket_BuildDnsResponse(
    const BYTE*    query,
    int            query_len,
    struct _LIST*  pEntries,
    BOOLEAN        block,
    BYTE*          response,
    int            response_size,
    USHORT         qtype,
    struct _DNS_TYPE_FILTER* type_filter,
    const WCHAR*   domain,
    const BYTE*    edns_record,
    int            edns_record_len,
    const WCHAR*   cname_owner,
    const WCHAR*   cname_target,
    ULONG          ttl);

// Initialization functions
BOOLEAN DNSAPI_Init(HMODULE module);
static void DNS_InitFilterRules(void);

// External function declarations
ULONGLONG GetTickCount64();  // Windows Vista+ timing function

//---------------------------------------------------------------------------

// WSALookupService system function pointers
static P_WSALookupServiceBeginW __sys_WSALookupServiceBeginW = NULL;
static P_WSALookupServiceNextW __sys_WSALookupServiceNextW = NULL;
static P_WSALookupServiceEnd __sys_WSALookupServiceEnd = NULL;

// DnsApi system function pointers
static P_DnsQuery_A               __sys_DnsQuery_A               = NULL;
static P_DnsQuery_W               __sys_DnsQuery_W               = NULL;
static P_DnsQuery_UTF8            __sys_DnsQuery_UTF8            = NULL;

static P_DnsQueryEx               __sys_DnsQueryEx               = NULL;

static P_DnsRecordListFree        __sys_DnsRecordListFree        = NULL;
static P_DnsQueryRaw              __sys_DnsQueryRaw              = NULL;
static P_DnsQueryRawResultFree    __sys_DnsQueryRawResultFree    = NULL;
static P_DnsCancelQuery           __sys_DnsCancelQuery           = NULL;
static P_DnsExtractRecordsFromMessage_W __sys_DnsExtractRecordsFromMessage_W = NULL;

_FX void* DNSAPI_GetSystemDnsQueryW(void)
{
    return (void*)__sys_DnsQuery_W;
}

_FX void* DNSAPI_GetSystemDnsRecordListFree(void)
{
    return (void*)__sys_DnsRecordListFree;
}

// Common function pointer type for narrow (ANSI/UTF-8) DnsQuery_* system calls.
typedef DNS_STATUS (WINAPI *DNSAPI_P_DnsQuery_NarrowSys)(
    PCSTR               pszName,
    WORD                wType,
    DWORD               Options,
    PVOID               pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*              pReserved);

// getaddrinfo API function pointer types (ws2_32.dll)
// Note: P_GetAddrInfoW and P_FreeAddrInfoW are already defined in wsa_defs.h

typedef INT (WSAAPI *P_getaddrinfo)(
    PCSTR           pNodeName,
    PCSTR           pServiceName,
    const ADDRINFOA* pHints,
    PADDRINFOA*     ppResult);

typedef INT (WSAAPI *P_GetAddrInfoExW)(
    PCWSTR          pName,
    PCWSTR          pServiceName,
    DWORD           dwNameSpace,
    LPGUID          lpNspId,
    const ADDRINFOEXW* hints,
    PADDRINFOEXW*   ppResult,
    struct timeval* timeout,
    LPOVERLAPPED    lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE        lpHandle);

typedef VOID (WSAAPI *P_freeaddrinfo)(PADDRINFOA pAddrInfo);
typedef VOID (WSAAPI *P_FreeAddrInfoExW)(PADDRINFOEXW pAddrInfoEx);
typedef INT (WSAAPI *P_GetAddrInfoExOverlappedResult)(LPOVERLAPPED lpOverlapped);
typedef INT (WSAAPI *P_GetAddrInfoExCancel)(LPHANDLE lpHandle);

static P_getaddrinfo              __sys_getaddrinfo              = NULL;
static P_GetAddrInfoW             __sys_GetAddrInfoW             = NULL;
static P_GetAddrInfoExW           __sys_GetAddrInfoExW           = NULL;
static P_freeaddrinfo             __sys_freeaddrinfo             = NULL;
static P_FreeAddrInfoW            __sys_FreeAddrInfoW            = NULL;
static P_FreeAddrInfoExW          __sys_FreeAddrInfoExW          = NULL;
static P_GetAddrInfoExOverlappedResult __sys_GetAddrInfoExOverlappedResult = NULL;
static P_GetAddrInfoExCancel       __sys_GetAddrInfoExCancel       = NULL;
static P_WSASetLastError          __sys_WSASetLastError          = NULL;

// Only our result hook interprets this private OVERLAPPED status representation.
// Completed status lives in the caller's OVERLAPPED, not a retained request map.
static const BYTE GAI_MixedExStatusTag = 0;

static void GAI_ClearMixedExStatus(LPOVERLAPPED overlapped)
{
    if (overlapped && overlapped->Internal == (ULONG_PTR)&GAI_MixedExStatusTag) {
        overlapped->Internal = 0;
        overlapped->InternalHigh = 0;
    }
}

// Share the existing TLS byte, preserving both flags across nested calls.
#define WSA_IN_SYSTEM_EX   0x01
#define WSA_IN_SYSTEM_ANSI 0x02

static BOOLEAN WSA_GetResolverFlags(void)
{
    THREAD_DATA* data = Dll_GetTlsData(NULL);
    return data ? data->dns_in_getaddrinfoex : 0;
}

static INT WSA_CallSysGetAddrInfoExW_WithReentrancyFlag(
    PCWSTR          pName,
    PCWSTR          pServiceName,
    DWORD           dwNameSpace,
    LPGUID          lpNspId,
    const ADDRINFOEXW* hints,
    PADDRINFOEXW*   ppResult,
    struct timeval* timeout,
    LPOVERLAPPED    lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE        lpHandle)
{
    THREAD_DATA* data = Dll_GetTlsData(NULL);
    BOOLEAN previous = data ? data->dns_in_getaddrinfoex : 0;
    if (data)
        data->dns_in_getaddrinfoex |= WSA_IN_SYSTEM_EX;
    INT result = __sys_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId,
                                      hints, ppResult, timeout, lpOverlapped,
                                      lpCompletionRoutine, lpHandle);
    if (data)
        data->dns_in_getaddrinfoex = previous;
    return result;
}

typedef struct _DNSAPI_EX_FILTER_RESULT {
    DNS_STATUS Status;
    BOOLEAN    IsAsync;
    BOOLEAN    PassthroughLogged;        // TRUE if passthrough was already logged (negated type)
    DNS_PASSTHROUGH_REASON PassthroughReason;  // Reason for passthrough (for logging)
} DNSAPI_EX_FILTER_RESULT;

// Context structure for async DnsQueryEx callback wrapper
typedef struct _DNSAPI_ASYNC_CONTEXT {
    volatile LONG                    RefCount;
    PDNS_QUERY_COMPLETION_ROUTINE    OriginalCallback;
    PVOID                            OriginalContext;
    WCHAR                            Domain[256];
    WORD                             QueryType;
} DNSAPI_ASYNC_CONTEXT;

// Context structure for DnsQueryRaw passthrough callback wrapper
typedef struct _DNSAPI_RAW_PASSTHROUGH_CONTEXT {
    volatile LONG                    RefCount;
    DNS_QUERY_RAW_COMPLETION_ROUTINE  OriginalCallback;
    PVOID                             OriginalContext;
    WCHAR                             Domain[256];
    WORD                              QueryType;
    DNS_PASSTHROUGH_REASON            PassthroughReason;  // Reason for passthrough (for logging)
} DNSAPI_RAW_PASSTHROUGH_CONTEXT;

// Callback wrapper signature with SAL annotations
static VOID WINAPI DNSAPI_RawPassthroughCallbackWrapper(
    _In_ PVOID                            pQueryContext,
    _In_ PDNS_QUERY_RAW_RESULT            pQueryResults);

static VOID WINAPI DNSAPI_AsyncCallbackWrapper(
    PVOID                            pQueryContext,
    PDNS_QUERY_RESULT                pQueryResults);


//---------------------------------------------------------------------------
// DNSSEC Request Helpers
//---------------------------------------------------------------------------

static __inline BOOLEAN DNS_RequestWantsDnssec(DWORD options)
{
    return (options & DNS_QUERY_DNSSEC_OK) != 0;
}

static __inline BOOLEAN DNS_RequestWantsDnssec64(ULONG64 options)
{
    return (options & DNS_QUERY_DNSSEC_OK) != 0;
}

// Attempt to parse raw encrypted DNS responses when the caller requested DNSSEC.
// Returns extracted records (with rebind protection applied) or NULL.
static PDNS_RECORD DNSAPI_TryExtractRawIfRequested(
    const WCHAR* domain,
    BOOLEAN dnssec_requested,
    BYTE* rawResponse,
    DWORD rawResponseLen)
{
    if (!dnssec_requested || rawResponseLen == 0 || !__sys_DnsExtractRecordsFromMessage_W)
        return NULL;

    DNS_FlipHeaderToHost(rawResponse, rawResponseLen);

    PDNS_RECORD pRecords = NULL;
    DNS_STATUS st = __sys_DnsExtractRecordsFromMessage_W(
        (PDNS_MESSAGE_BUFFER)rawResponse,
        (WORD)rawResponseLen,
        &pRecords);

    if (st != 0 || !pRecords)
        return NULL;

    DNS_Rebind_SanitizeDnsRecordList(domain, &pRecords);
    return pRecords;
}



static BOOLEAN DNSAPI_FilterDnsQueryExForName(
    const WCHAR*                     pszName,
    WORD                             wType,
    ULONG64                          queryOptions,
    PDNS_QUERY_RESULT                pQueryResults,
    PDNS_QUERY_CANCEL                pCancelHandle,
    PDNS_QUERY_COMPLETION_ROUTINE    pCompletionCallback,
    PVOID                            pCompletionContext,
    const WCHAR*                     sourceTag,
    DNS_CHARSET                      CharSet,
    DNSAPI_EX_FILTER_RESULT*         pOutcome);

//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------

extern POOL* Dll_Pool;

// Shared DNS filter infrastructure (exported for socket_hooks.c)
LIST       DNS_FilterList;      // Shared by WSA, DNSAPI, and raw socket implementations
static LIST DNS_TypeFilterList;
static volatile LONG DNS_FilterRulesInitState = 0; // 0=uninitialized, 1=initializing, 2=initialized
BOOLEAN    DNS_FilterEnabled = FALSE;
BOOLEAN    DNS_DnsApiHookEnabled = TRUE;  // FilterDnsApi setting (default: enabled)
BOOLEAN    DNS_MapIpv4ToIpv6 = FALSE;         // DnsMapIpv4ToIpv6 setting (default: disabled)
BOOLEAN    DNS_HasValidCertificate = FALSE;  // Certificate validity for NetworkDnsFilter/FilterRawDns (exported)


// One-based slots preserve list order. Bucket zero holds every non-literal.
// The original list owns the patterns and remains the fallback for small lists.
typedef struct _DNS_PATTERN_SLOT {
    PATTERN* pattern;
    ULONG head;
    ULONG next;
} DNS_PATTERN_SLOT;

static DNS_PATTERN_SLOT* DNS_FilterIndex;
static DNS_PATTERN_SLOT* DNS_TypeFilterIndex;

static DNS_PATTERN_SLOT* DNS_BuildPatternIndex(LIST* list)
{
    // Avoid index storage for small lists or lists dominated by wildcards.
    ULONG count = List_Count(list);
    if (count < 32 || count >= 0xFFFFFFFFu / sizeof(DNS_PATTERN_SLOT))
        return NULL;

    ULONG literals = 0;
    for (PATTERN* pat = List_Head(list); pat; pat = List_Next(pat)) {
        if (Pattern_Literal(pat))
            ++literals;
    }
    if (literals < count - literals)
        return NULL;

    ULONG bytes = (ULONG)((count + 1) * sizeof(DNS_PATTERN_SLOT));
    DNS_PATTERN_SLOT* slots = Pool_Alloc(Dll_Pool, bytes);
    if (!slots)
        return NULL;
    memset(slots, 0, bytes);

    ULONG i = count;
    for (PATTERN* pat = List_Tail(list); pat; pat = List_Prev(pat), --i) {
        const WCHAR* literal = Pattern_Literal(pat);
        ULONG bucket = literal ? 1 + str_map_hash(&literal, sizeof(literal)) % count : 0;
        slots[i].pattern = pat;
        slots[i].next = slots[bucket].head;
        slots[bucket].head = i;
    }
    return slots;
}

#define MAX_DNS_FILTER_EX 32
typedef struct _DNS_EXCLUSION_LIST {
    WCHAR* image_name; // NULL for global
    LIST   patterns;
    DNS_PATTERN_SLOT* index;
    ULONG  count;
    PATTERN* nodot_token;
    PATTERN* ip_token;
    PATTERN* pip_token;
    PATTERN* lrdns_token;
} DNS_EXCLUSION_LIST;

// One writable copy per lookup, with room for the optional trailing dot and NUL.
#define DNS_MATCH_NAME_MAX 512
typedef struct _DNS_EXCLUSION_QUERY {
    WCHAR lower[DNS_MATCH_NAME_MAX + 2];
    SIZE_T length;
    BOOLEAN is_ip;
} DNS_EXCLUSION_QUERY;

static PATTERN* DNS_FindExclusionToken(const DNS_EXCLUSION_LIST* excl, const WCHAR* token);
static DNS_EXCLUSION_LIST DNS_ExclusionLists[MAX_DNS_FILTER_EX];
static ULONG DNS_ExclusionListCount = 0;
static volatile LONG DNS_ExclusionsInitState = 0; // 0=uninitialized, 1=initializing, 2=initialized
static BOOLEAN DNS_DebugOptionsLoaded = FALSE;
static BOOLEAN DNS_DebugExclusionLogs = FALSE;
static BOOLEAN DNS_DefaultExclusionLogged = FALSE;

static void DNS_EnsureDebugOptionsLoaded(void);
static void DNS_LoadExclusionRules(void);
static DNS_EXCLUSION_LIST* DNS_GetOrCreateExclusionList(const WCHAR* image_name, size_t img_len);
static void DNS_ParseExclusionPatterns(DNS_EXCLUSION_LIST* excl, const WCHAR* value, ULONG level);
static BOOLEAN DNS_ListMatchesDomain(const DNS_EXCLUSION_LIST* excl, const WCHAR* domain,
    DNS_EXCLUSION_QUERY* query, DNS_EXCLUDE_RESOLVE_MODE* pModeOut);
static PATTERN* DNS_FindPatternInFilterList(const WCHAR* domain);
static BOOLEAN DNS_DomainMatchesFilter(const WCHAR* domain);
static BOOLEAN DNS_LoadFilterEntries(void);
static BOOLEAN DNS_ParseStrictIpLiteral(const WCHAR* str, IP_ADDRESS* ip_out, USHORT* af_out);
static BOOLEAN DNS_IsIPAddress(const WCHAR* str);
static BOOLEAN DNS_IsValidQueryName(const WCHAR* name);
static BOOLEAN DNS_IsPrivateIpLiteral(const WCHAR* domain);
static BOOLEAN DNS_IsLocalReverseDnsName(const WCHAR* domain);

static BOOLEAN DNS_IsExcludedEx(const WCHAR* domain, DNS_EXCLUDE_RESOLVE_MODE* pModeOut);

static void DNS_FormatEncDnsSourceTag(WCHAR* outTag, size_t outTagCch, const WCHAR* apiName, ENCRYPTED_DNS_MODE protocolUsed);

// WSALookupService specific state tracking
typedef struct _WSA_LOOKUP {
    LIST* pEntries;          // THREAD SAFETY: Read-only after initialization; safe for concurrent reads
    BOOLEAN NoMore;
    WCHAR* DomainName;       // Request Domain
    GUID* ServiceClassId;    // Request Class ID
    DWORD Namespace;         // Request Namespace
    BOOLEAN Filtered;        // Filter flag
    WORD QueryType;          // Detected DNS query type (DNS_TYPE_A or DNS_TYPE_AAAA)
    ULONGLONG CreateTime;    // Handle creation time (GetTickCount64) for timeout tracking
} WSA_LOOKUP;

static HASH_MAP   WSA_LookupMap;
static CRITICAL_SECTION WSA_LookupMap_CritSec;
static BOOLEAN WSA_LookupMap_Initialized = FALSE;
static volatile LONG WSA_LookupMap_InitState = 0; // 0=uninitialized, 1=initializing, 2=initialized

static BOOLEAN WSA_EnsureLookupMapInitialized(void)
{
    LONG state = InterlockedCompareExchange(&WSA_LookupMap_InitState, 0, 0);
    if (state == 2)
        return TRUE;

    if (InterlockedCompareExchange(&WSA_LookupMap_InitState, 1, 0) == 0) {
        InitializeCriticalSection(&WSA_LookupMap_CritSec);
        map_init(&WSA_LookupMap, Dll_Pool);
        WSA_LookupMap_Initialized = TRUE;
        InterlockedExchange(&WSA_LookupMap_InitState, 2);
        return TRUE;
    }

    while ((state = InterlockedCompareExchange(&WSA_LookupMap_InitState, 0, 0)) == 1) {
        Sleep(0);
    }

    return (InterlockedCompareExchange(&WSA_LookupMap_InitState, 0, 0) == 2) && WSA_LookupMap_Initialized;
}

// Tracing and response-only rebind checks leave input validation to Windows,
// including scoped IPv6 literals and Unicode hostnames.
static BOOLEAN DNS_HasResolverRules(void)
{
    return DNS_FilterList.count != 0 || EncryptedDns_IsEnabled();
}

// Private heap for DNS filter allocations
// Using a private heap allows us to distinguish OUR allocations from system allocations
// HeapSize on this heap returns -1 for system allocations (which use process heap)
static HANDLE g_DnsFilterHeap = NULL;

static HANDLE DNS_GetFilterHeap(void)
{
    HANDLE hHeap = g_DnsFilterHeap;
    if (hHeap != NULL)
        return hHeap;
    
    // Create new heap - thread-safe lazy initialization
    hHeap = HeapCreate(0, 0, 0);
    if (hHeap) {
        // Use InterlockedCompareExchangePointer for 64-bit pointer safety
        // InterlockedCompareExchange((LONG*)) truncates 64-bit handles!
        HANDLE hExisting = InterlockedCompareExchangePointer(&g_DnsFilterHeap, hHeap, NULL);
        if (hExisting != NULL) {
            // Another thread already created the heap
            HeapDestroy(hHeap);
            hHeap = hExisting;
        }
    }
    return hHeap;
}


//---------------------------------------------------------------------------
// DNS_GetFilterRuleData
//
// Extract the primary rule data and resolve the independent runtime type rule.
// Exported for use by socket and WinHTTP hooks.
//---------------------------------------------------------------------------

_FX void DNS_GetFilterRuleData(
    PVOID* aux,
    const WCHAR* domain,
    LIST** pEntries,
    DNS_TYPE_FILTER** type_filter)
{
    if (pEntries)
        *pEntries = NULL;
    if (type_filter)
        *type_filter = DNS_GetTypeFilterForDomain(domain);

    if (!aux || !*aux)
        return;

    DNS_FILTER_AUX* filter_aux = (DNS_FILTER_AUX*)(*aux);
    if (pEntries)
        *pEntries = filter_aux->ip_entries;
}

//---------------------------------------------------------------------------
// WSA_CleanupStaleHandles
//
// Periodically removes abandoned WSA_LOOKUP handles from the map.
// Handles older than 5 minutes are considered stale (app crashed/leaked handle).
// This prevents memory exhaustion from long-running sandboxed processes.
//---------------------------------------------------------------------------

_FX void WSA_CleanupStaleHandles(void)
{
    static ULONGLONG lastCleanup = 0;
    ULONGLONG now = GetTickCount64();
    ULONGLONG cleanupInterval = 60 * 1000;  // Run cleanup every 1 minute
    ULONGLONG handleTimeout = 5 * 60 * 1000;  // 5 minutes
    
    // Only run cleanup periodically to avoid overhead
    if (now - lastCleanup < cleanupInterval)
        return;
    
    lastCleanup = now;
    
    if (!WSA_LookupMap_Initialized)
        return;
    
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    
    // Iterate through all handles and remove stale ones
    map_iter_t iter = map_iter();
    while (map_next(&WSA_LookupMap, &iter)) {
        WSA_LOOKUP* pLookup = (WSA_LOOKUP*)iter.value;
        if (!pLookup)
            continue;
        
        // Check if handle is older than timeout
        ULONGLONG age = now - pLookup->CreateTime;
        if (age > handleTimeout) {
            // Cleanup memory before removing from map
            if (pLookup->DomainName)
                Dll_Free(pLookup->DomainName);
            if (pLookup->ServiceClassId)
                Dll_Free(pLookup->ServiceClassId);
            
            // For filtered entries, we allocated a fake handle with Dll_Alloc.
            // iter.key points to the key storage inside the map node (which stores the handle VALUE).
            // We need to extract the actual handle value BEFORE map_erase invalidates the node.
            HANDLE fakeHandle = NULL;
            if (pLookup->Filtered && iter.key) {
                // The key is stored as sizeof(void*) bytes at iter.key
                // Dereference to get the actual handle value that was allocated
                fakeHandle = *(HANDLE*)iter.key;
            }
            
            // Erase from map iterator (this frees the node, invalidating iter.key)
            map_erase(&WSA_LookupMap, &iter);
            
            // Now free the fake handle AFTER map_erase (handle value was saved above)
            if (fakeHandle) {
                Dll_Free(fakeHandle);
            }
            
            // Debug log
            DNS_LogDebugCleanupStaleHandle(age);
        }
    }
    
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
}

//---------------------------------------------------------------------------
// WSA_GetLookup
//
// Thread Safety: Uses map_get/map_insert pattern. While map_insert is not
//                fully atomic, the hash map implementation handles concurrent
//                inserts safely by returning the existing entry if another
//                thread inserted first. All fields are initialized after
//                successful insertion.
//---------------------------------------------------------------------------


_FX WSA_LOOKUP* WSA_GetLookup(HANDLE h, BOOLEAN bCanAdd)
{
    if (!WSA_LookupMap_Initialized)
        return NULL;
    
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    
    WSA_LOOKUP* pLookup = (WSA_LOOKUP*)map_get(&WSA_LookupMap, h);
    if (pLookup == NULL && bCanAdd) {
        // Note: Critical section protects against concurrent insert/resize
        pLookup = (WSA_LOOKUP*)map_insert(&WSA_LookupMap, h, NULL, sizeof(WSA_LOOKUP));
        if (pLookup) {
            // Initialize fields - safe because map_insert zeroes new entries
            pLookup->pEntries = NULL;
            pLookup->NoMore = FALSE;
            pLookup->DomainName = NULL;
            pLookup->ServiceClassId = NULL;
            pLookup->Filtered = FALSE;
            pLookup->QueryType = DNS_TYPE_A;  // Default to A
            pLookup->CreateTime = GetTickCount64();  // Track creation time for timeout cleanup
        }
    }
    
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
    return pLookup;
}

//---------------------------------------------------------------------------
// Helper macros for alignment and relative pointers
//---------------------------------------------------------------------------

static __forceinline BOOLEAN DNS_EntryMatchesQueryFamily(const IP_ENTRY* entry, BOOLEAN isIPv6Query)
{
    return entry && ((isIPv6Query && entry->Type == AF_INET6) || (!isIPv6Query && entry->Type == AF_INET));
}

static const GUID kSvcidInetHostaddrByName = SVCID_INET_HOSTADDRBYNAME;
static const GUID kSvcidInetHostaddrByInetString = SVCID_INET_HOSTADDRBYINETSTRING;

static __forceinline BOOLEAN WSA_IsHostentClass(const GUID* serviceClassId)
{
    if (!serviceClassId)
        return TRUE;

    if (IsEqualGUID(serviceClassId, &kSvcidInetHostaddrByName))
        return TRUE;

    if (IsEqualGUID(serviceClassId, &kSvcidInetHostaddrByInetString))
        return TRUE;

    if (IS_SVCID_DNS(serviceClassId))
        return TRUE;

    return FALSE;
}

static __forceinline BOOLEAN WSA_IsDnsNamespace(DWORD nameSpace)
{
    return (nameSpace == NS_DNS || nameSpace == NS_ALL);
}

static __forceinline BOOLEAN WSA_ShouldValidateHostQuery(const WSAQUERYSETW* query)
{
    if (!query)
        return FALSE;

    if (!WSA_IsHostentClass(query->lpServiceClassId))
        return FALSE;

    if (!WSA_IsDnsNamespace(query->dwNameSpace))
        return FALSE;

    return TRUE;
}

// Static assertion to ensure pointer size matches uintptr_t (required for offset storage)
// This validates our assumption that offsets can be safely stored in pointer-typed fields
#if defined(_WIN64)
static_assert(sizeof(void*) == sizeof(uintptr_t) && sizeof(void*) == 8, "64-bit pointer size mismatch");
#else
static_assert(sizeof(void*) == sizeof(uintptr_t) && sizeof(void*) == 4, "32-bit pointer size mismatch");
#endif

// Align pointer up to specified boundary (must be power of 2)
#define ALIGN_UP(ptr, align) (BYTE*)((((UINT_PTR)(ptr)) + ((align)-1)) & ~((UINT_PTR)((align)-1)))

// Relative pointer helpers for HOSTENT blob
// Windows BLOB format uses offsets (not absolute pointers) from the base address
// This is required for the HOSTENT structure to be relocatable in memory
#define REL_OFFSET(base, ptr) ((uintptr_t)((BYTE*)(ptr) - (BYTE*)(base)))
#define ABS_PTR(base, rel)    ((void*)(((BYTE*)(base)) + (uintptr_t)(rel)))

// Extract offset value from a pointer-typed field that actually contains a relative offset
// Use this when reading HOSTENT blob relative pointers stored in pointer-typed fields
// NOTE: This extracts the stored offset value, not a pointer - do not dereference the result
static inline uintptr_t GET_REL_FROM_PTR(void* p) {
    return (uintptr_t)(p);
}

// Buffer bounds checking for HOSTENT blob construction (Always-on,
// not just debug builds, to prevent out-of-bounds writes from malformed data)
#define CHECK_BUFFER_SPACE(ptr, size, end) \
    do { if ((BYTE*)(ptr) + (size) > (BYTE*)(end)) { \
        SetLastError(WSAEFAULT); \
        return FALSE; \
    } } while(0)

//---------------------------------------------------------------------------
// WSA_FillResponseStructure
//
// Builds a complete WSAQUERYSETW structure with DNS results in a single buffer.
// Memory layout: WSAQUERYSETW | ServiceInstanceName | QueryString | CSADDR_INFO[] | 
//                SOCKADDR[] | BLOB | HOSTENT | h_name | h_aliases | h_addr_list | IPs
//
// IMPORTANT: The HOSTENT structure uses RELATIVE pointers (offsets from hostentBase)
//            as per Windows BLOB specification for relocatable data structures.
//
// Encoding: Domain names are converted from WCHAR to ANSI (CP_ACP) for HOSTENT
//           compatibility with Windows host resolution APIs.
//
// Thread Safety: This function reads from shared pLookup->pEntries list but does
//                not modify it. Concurrent calls are safe if the list is immutable
//                after initialization. Each call writes to caller-provided buffer.
//---------------------------------------------------------------------------

_FX BOOLEAN WSA_FillResponseStructure(
    WSA_LOOKUP* pLookup,
    LPWSAQUERYSETW lpqsResults,
    LPDWORD lpdwBufferLength)
{
    // Validate input parameters
    if (!pLookup || !pLookup->pEntries || !lpqsResults || !lpdwBufferLength)
        return FALSE;

    if (!pLookup->DomainName)
        return FALSE;

    BOOLEAN isIPv6Query = WSA_IsIPv6Query(pLookup->ServiceClassId);
    BOOLEAN rebindEnabled = DNS_Rebind_IsEnabledForDomain(pLookup->DomainName);

    // Cache string length to avoid repeated wcslen calls
    SIZE_T domainChars = wcslen(pLookup->DomainName);
    
    // Convert domain name to narrow string (ANSI - CP_ACP) for HOSTENT
    // NOTE: Using CP_ACP encoding as Windows HOSTENT APIs expect ANSI strings
    // Pre-compute converted length for accurate size calculation
    int hostNameBytesNeeded = WideCharToMultiByte(CP_ACP, 0, pLookup->DomainName, (int)(domainChars + 1), NULL, 0, NULL, NULL);
    if (hostNameBytesNeeded <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    // Calc buffer size needed
    SIZE_T neededSize = sizeof(WSAQUERYSETW);
    SIZE_T domainNameLen = (domainChars + 1) * sizeof(WCHAR);
    neededSize += domainNameLen;  // for lpszServiceInstanceName
    neededSize += domainNameLen;  // for lpszQueryString

    // Calc IP size and sockaddr footprint in a single pass
    // Apply DNS rebind protection by OMITTING filtered IPs (not replacing them with 0.0.0.0/::).
    SIZE_T ipCount = 0;
    SIZE_T sockaddrSize = 0;
    IP_ENTRY* entry;

    WCHAR filtered_msg[512];
    filtered_msg[0] = L'\0';

    for (entry = (IP_ENTRY*)List_Head(pLookup->pEntries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
        if (!DNS_EntryMatchesQueryFamily(entry, isIPv6Query))
            continue;
        if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(pLookup->DomainName, &entry->IP, entry->Type)) {
            DNS_Rebind_AppendFilteredIpMsg(
                filtered_msg,
                (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                entry->Type,
                &entry->IP);
            continue;
        }
        ipCount++;
        sockaddrSize += (entry->Type == AF_INET) ? (sizeof(SOCKADDR_IN) * 2) : (sizeof(SOCKADDR_IN6_LH) * 2);
    }

    DNS_LogRebindFilteredIps(pLookup->DomainName, filtered_msg);
    
    // Debug: Log IP count and list contents
    DNS_LogWSAFillStart(isIPv6Query, ipCount, List_Head(pLookup->pEntries));
    
    // Log each entry in the list
    if (DNS_DebugFlag) {
        for (entry = (IP_ENTRY*)List_Head(pLookup->pEntries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
            DNS_LogIPEntry(entry);
        }
    }

    if (ipCount == 0) {
        // No matching IPs for this query type
        // This is NOERROR + NODATA (domain exists, no records of this type)
        // Don't return FALSE here - let caller handle NODATA case
        // Note: Caller will check ipCount == 0 and return WSA_E_NO_MORE appropriately
        SetLastError(WSA_E_NO_MORE);
        return FALSE;
    }

    // Defensive: ensure ipCount is reasonable and won't cause overflow in size calculations
    // On 32-bit, SIZE_T is 32-bit so ipCount * sizeof(CSADDR_INFO) could overflow for huge counts
    if (ipCount > 0xFFFFFFFFUL || ipCount > (SIZE_T)0xFFFFFFFF / sizeof(CSADDR_INFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SIZE_T csaddrSize = (SIZE_T)ipCount * sizeof(CSADDR_INFO);
    neededSize += csaddrSize;

    neededSize += sockaddrSize;

    // Add BLOB size for HOSTENT structure
    // NOTE: Windows BLOB format requires relative offsets (not absolute pointers) for relocatable data
    // HOSTENT structure + converted domain name + h_aliases NULL + h_addr_list entries + final NULL + IP addresses
    SIZE_T addrSize = isIPv6Query ? 16 : 4;  // IPv6 or IPv4 address size
    SIZE_T blobSize = sizeof(HOSTENT) + 
                      (SIZE_T)hostNameBytesNeeded +                    // Narrow string (ANSI)
                      (sizeof(void*) - 1) +                             // Worst-case padding before h_aliases
                      sizeof(PCHAR) +                                   // h_aliases NULL terminator
                      (sizeof(void*) - 1) +                             // Worst-case padding before h_addr_list
                      (ipCount * sizeof(PCHAR)) + sizeof(PCHAR) +       // h_addr_list array + NULL terminator
                      (ipCount * addrSize);                             // actual IP addresses
    
    // Account for alignment padding before BLOB structure
    neededSize = (neededSize + (sizeof(void*) - 1)) & ~(sizeof(void*) - 1);
    neededSize += sizeof(BLOB) + blobSize;

    // Check for overflow (DWORD is 32-bit unsigned)
    if (neededSize > 0xFFFFFFFF) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    // Buffer not enough, return error
    if (*lpdwBufferLength < (DWORD)neededSize) {
        DNS_LogWSAFillResponseBufferTooSmall(*lpdwBufferLength, neededSize,
            pLookup->DomainName, ipCount, pLookup->ServiceClassId);
        *lpdwBufferLength = (DWORD)neededSize;
        SetLastError(WSAEFAULT);
        return FALSE;
    }

    memset(lpqsResults, 0, sizeof(WSAQUERYSETW));

    lpqsResults->dwSize = sizeof(WSAQUERYSETW);
    lpqsResults->dwNameSpace = pLookup->Namespace;
    lpqsResults->dwOutputFlags = 0;  // No special flags needed
    
    // Copy Service Class ID if available
    if (pLookup->ServiceClassId) {
        lpqsResults->lpServiceClassId = pLookup->ServiceClassId;
    }

    BYTE* currentPtr = (BYTE*)lpqsResults + sizeof(WSAQUERYSETW);
    
    // Buffer end for CHECK_BUFFER_SPACE bounds checking
    BYTE* bufferEnd = (BYTE*)lpqsResults + *lpdwBufferLength;

    // Copy ServiceInstanceName (wide string)
    CHECK_BUFFER_SPACE(currentPtr, domainNameLen, bufferEnd);
    lpqsResults->lpszServiceInstanceName = (LPWSTR)currentPtr;
    wcscpy(lpqsResults->lpszServiceInstanceName, pLookup->DomainName);
    currentPtr += domainNameLen;

    // Copy QueryString (wide string)
    CHECK_BUFFER_SPACE(currentPtr, domainNameLen, bufferEnd);
    lpqsResults->lpszQueryString = (LPWSTR)currentPtr;
    wcscpy(lpqsResults->lpszQueryString, pLookup->DomainName);
    currentPtr += domainNameLen;

    // CSADDR_INFO array
    CHECK_BUFFER_SPACE(currentPtr, csaddrSize, bufferEnd);
    lpqsResults->dwNumberOfCsAddrs = (DWORD)ipCount;  // Safe: already verified ipCount fits in buffer
    lpqsResults->lpcsaBuffer = (PCSADDR_INFO)currentPtr;
    currentPtr += csaddrSize;

    // Cache the selected entries so we don't traverse the LIST multiple times.
    // This keeps behavior identical but avoids repeated list walks when building CSADDR_INFO and HOSTENT.
    if (ipCount > (SIZE_MAX / sizeof(IP_ENTRY*))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    IP_ENTRY** selectedEntries = (IP_ENTRY**)Dll_AllocTemp((ULONG)(ipCount * sizeof(IP_ENTRY*)));
    if (!selectedEntries) {
        SetLastError(WSA_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    SIZE_T i = 0;
    for (entry = (IP_ENTRY*)List_Head(pLookup->pEntries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
        if (!DNS_EntryMatchesQueryFamily(entry, isIPv6Query))
            continue;
        if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(pLookup->DomainName, &entry->IP, entry->Type)) {
            continue;
        }

        selectedEntries[i] = entry;
        PCSADDR_INFO csaInfo = &lpqsResults->lpcsaBuffer[i++];

        if (entry->Type == AF_INET) {
            CHECK_BUFFER_SPACE(currentPtr, sizeof(SOCKADDR_IN) * 2, bufferEnd);
            SOCKADDR_IN* remoteAddr = (SOCKADDR_IN*)currentPtr;
            currentPtr += sizeof(SOCKADDR_IN);
            memset(remoteAddr, 0, sizeof(SOCKADDR_IN));

            remoteAddr->sin_family = AF_INET;
            remoteAddr->sin_port = 0x3500;  // DNS port 53 in network byte order (big-endian)
            remoteAddr->sin_addr.S_un.S_addr = entry->IP.Data32[3];

            csaInfo->RemoteAddr.lpSockaddr = (LPSOCKADDR)remoteAddr;
            csaInfo->RemoteAddr.iSockaddrLength = sizeof(SOCKADDR_IN);

            SOCKADDR_IN* localAddr = (SOCKADDR_IN*)currentPtr;
            currentPtr += sizeof(SOCKADDR_IN);
            memset(localAddr, 0, sizeof(SOCKADDR_IN));

            localAddr->sin_family = AF_INET;
            localAddr->sin_port = 0;
            localAddr->sin_addr.S_un.S_addr = 0;

            csaInfo->LocalAddr.lpSockaddr = (LPSOCKADDR)localAddr;
            csaInfo->LocalAddr.iSockaddrLength = sizeof(SOCKADDR_IN);


            csaInfo->iSocketType = SOCK_DGRAM;
            csaInfo->iProtocol = IPPROTO_UDP;
        }
        else if (entry->Type == AF_INET6) {
            CHECK_BUFFER_SPACE(currentPtr, sizeof(SOCKADDR_IN6_LH) * 2, bufferEnd);
            SOCKADDR_IN6_LH* remoteAddr = (SOCKADDR_IN6_LH*)currentPtr;
            currentPtr += sizeof(SOCKADDR_IN6_LH);
            memset(remoteAddr, 0, sizeof(SOCKADDR_IN6_LH));

            remoteAddr->sin6_family = AF_INET6;
            remoteAddr->sin6_port = 0x3500;  // DNS port 53 in network byte order (big-endian)
            memcpy(remoteAddr->sin6_addr.u.Byte, entry->IP.Data, 16);

            csaInfo->RemoteAddr.lpSockaddr = (LPSOCKADDR)remoteAddr;
            csaInfo->RemoteAddr.iSockaddrLength = sizeof(SOCKADDR_IN6_LH);

            SOCKADDR_IN6_LH* localAddr = (SOCKADDR_IN6_LH*)currentPtr;
            currentPtr += sizeof(SOCKADDR_IN6_LH);
            memset(localAddr, 0, sizeof(SOCKADDR_IN6_LH));

            localAddr->sin6_family = AF_INET6;
            localAddr->sin6_port = 0;
            memset(localAddr->sin6_addr.u.Byte, 0, 16);

            csaInfo->LocalAddr.lpSockaddr = (LPSOCKADDR)localAddr;
            csaInfo->LocalAddr.iSockaddrLength = sizeof(SOCKADDR_IN6_LH);


            csaInfo->iSocketType = SOCK_RAW;
            // magic number returned by Windows
            csaInfo->iProtocol = 23;
        }
    }

    // Create BLOB with HOSTENT structure
    // Align currentPtr to pointer boundary before BLOB
    currentPtr = ALIGN_UP(currentPtr, sizeof(void*));
    
    CHECK_BUFFER_SPACE(currentPtr, sizeof(BLOB) + blobSize, bufferEnd);
    lpqsResults->lpBlob = (LPBLOB)currentPtr;
    memset(lpqsResults->lpBlob, 0, sizeof(BLOB));  // Zero BLOB structure
    currentPtr += sizeof(BLOB);

    lpqsResults->lpBlob->cbSize = (DWORD)blobSize;
    lpqsResults->lpBlob->pBlobData = currentPtr;

    HOSTENT* hostent = (HOSTENT*)currentPtr;
    memset(hostent, 0, sizeof(HOSTENT));  // Zero HOSTENT structure
    BYTE* hostentBase = currentPtr;
    currentPtr += sizeof(HOSTENT);

    // Set address type and length
    hostent->h_addrtype = isIPv6Query ? AF_INET6 : AF_INET;
    hostent->h_length = isIPv6Query ? 16 : 4;

    // Set h_name (relative offset - stored as pointer type but contains offset from base)
    // IMPORTANT: This is a RELATIVE OFFSET, not an absolute pointer
    hostent->h_name = (char*)(uintptr_t)REL_OFFSET(hostentBase, currentPtr);
    
    // Convert WCHAR domain name to narrow ANSI string for HOSTENT
    int converted = WideCharToMultiByte(CP_ACP, 0, pLookup->DomainName, (int)(domainChars + 1), 
                                        (LPSTR)currentPtr, hostNameBytesNeeded, NULL, NULL);
    if (converted <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    currentPtr += converted;

    // Align for h_aliases pointer array
    currentPtr = ALIGN_UP(currentPtr, sizeof(void*));
    
    // Set h_aliases (relative offset to NULL-terminated pointer array)
    hostent->h_aliases = (char**)(uintptr_t)REL_OFFSET(hostentBase, currentPtr);
    *(PCHAR*)currentPtr = 0;  // NULL terminator
    currentPtr += sizeof(PCHAR);

    // Align for h_addr_list pointer array
    currentPtr = ALIGN_UP(currentPtr, sizeof(void*));
    
    // Set h_addr_list (relative offset to pointer array)
    hostent->h_addr_list = (char**)(uintptr_t)REL_OFFSET(hostentBase, currentPtr);
    PCHAR* addrList = (PCHAR*)currentPtr;
    currentPtr += (ipCount + 1) * sizeof(PCHAR);  // Array of pointers + NULL terminator

    // Fill IP addresses
    SIZE_T addrIdx = 0;
    for (SIZE_T j = 0; j < ipCount; j++) {
        entry = selectedEntries[j];
        if (!entry)
            continue;

        // Set address pointer (relative offset from hostentBase - stored as pointer but contains offset)
        addrList[addrIdx] = (char*)(uintptr_t)REL_OFFSET(hostentBase, currentPtr);

        // Copy IP address
        if (isIPv6Query) {
            memcpy(currentPtr, entry->IP.Data, 16);
            currentPtr += 16;
        } else {
            *(DWORD*)currentPtr = entry->IP.Data32[3];
            currentPtr += 4;
        }
        addrIdx++;
    }
    addrList[addrIdx] = 0;  // NULL terminator

    Dll_Free(selectedEntries);

    // Final sanity check: ensure we didn't overrun the buffer (even in release builds)
    // This is a lightweight failsafe in case size calculations were wrong
    if ((BYTE*)currentPtr > ((BYTE*)lpqsResults + *lpdwBufferLength)) {
        SetLastError(WSAEFAULT);
        return FALSE;
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// DNS_InitFilterRules
//
// Initializes shared DNS filter rules (called once, from whichever DLL loads first)
//---------------------------------------------------------------------------

static void DNS_EnsureDebugOptionsLoaded(void)
{
    if (DNS_DebugOptionsLoaded)
        return;

    DNS_DebugOptionsLoaded = TRUE;

    // Load DnsDebug setting with per-process support (like FilterDnsApi, DnsMapIpv4ToIpv6)
    DNS_DebugFlag = Config_GetSettingsForImageName_bool(L"DnsDebug", FALSE);
    DNS_DebugExclusionLogs = DNS_DebugFlag;  // Enable exclusion logs when debug is on
    
    // Load SuppressDnsLog setting (default: enabled for cleaner logs)
    extern BOOLEAN DNS_LoadSuppressLogSetting(void);
    DNS_LoadSuppressLogSetting();
}



static DNS_EXCLUSION_LIST* DNS_GetOrCreateExclusionList(const WCHAR* image_name, size_t img_len)
{
    if (image_name) {
        for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
            if (DNS_ExclusionLists[i].image_name && _wcsicmp(DNS_ExclusionLists[i].image_name, image_name) == 0)
                return &DNS_ExclusionLists[i];
        }
    } else {
        for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
            if (!DNS_ExclusionLists[i].image_name)
                return &DNS_ExclusionLists[i];
        }
    }

    if (DNS_ExclusionListCount >= MAX_DNS_FILTER_EX)
        return NULL;

    DNS_EXCLUSION_LIST* entry = &DNS_ExclusionLists[DNS_ExclusionListCount++];
    entry->count = 0;
    List_Init(&entry->patterns);

    if (image_name && img_len > 0) {
        entry->image_name = (WCHAR*)Dll_Alloc((img_len + 1) * sizeof(WCHAR));
        if (!entry->image_name) {
            --DNS_ExclusionListCount;
            return NULL;
        }
        wcsncpy(entry->image_name, image_name, img_len);
        entry->image_name[img_len] = 0;
    } else {
        entry->image_name = NULL;
    }

    return entry;
}

// Logging for exclusion initialization moved to dns_logging.c

static void DNS_FormatEncDnsSourceTag(WCHAR* outTag, size_t outTagCch, const WCHAR* apiName, ENCRYPTED_DNS_MODE protocolUsed)
{
    if (!outTag || outTagCch == 0 || !apiName) {
        return;
    }

    if (protocolUsed != ENCRYPTED_DNS_MODE_AUTO) {
        Sbie_snwprintf(outTag, outTagCch, L"%s EncDns(%s)", apiName, EncryptedDns_GetModeName(protocolUsed));
    } else {
        Sbie_snwprintf(outTag, outTagCch, L"%s EncDns", apiName);
    }
}

static void DNS_ParseExclusionPatterns(DNS_EXCLUSION_LIST* excl, const WCHAR* value, ULONG level)
{
    if (!excl || !value || !*value)
        return;

    const WCHAR* pattern_value = NULL;
    ULONG pattern_len = 0;
    const WCHAR* options = SbieDll_GetTagValue(value, NULL, &pattern_value, &pattern_len, L';');
    if (!pattern_value || pattern_len == 0)
        return;

    DNS_EXCLUDE_RESOLVE_MODE mode = DNS_EXCLUDE_RESOLVE_SYS;
    const WCHAR* mode_value = NULL;
    ULONG mode_len = 0;
    if (options && SbieDll_FindTagValuePtr(options, L"Resolve", &mode_value, &mode_len, L'=', L';')) {
        if (mode_len == 3 && _wcsnicmp(mode_value, L"enc", 3) == 0)
            mode = DNS_EXCLUDE_RESOLVE_ENC;
        else if (mode_len != 3 || _wcsnicmp(mode_value, L"sys", 3) != 0)
            return;
    }

    WCHAR* pattern_buf = (WCHAR*)Dll_AllocTemp((pattern_len + 1) * sizeof(WCHAR));
    if (!pattern_buf)
        return;
    wmemcpy(pattern_buf, pattern_value, pattern_len);
    pattern_buf[pattern_len] = L'\0';

    PATTERN* pattern = Pattern_Create(Dll_Pool, pattern_buf, TRUE, level);
    Dll_Free(pattern_buf);
    if (!pattern)
        return;

    *Pattern_Aux(pattern) = (PVOID)(ULONG_PTR)(mode + 1);
    List_Insert_After(&excl->patterns, NULL, pattern);
    excl->count++;
}
static BOOLEAN DNS_ExclusionListHasToken(const DNS_EXCLUSION_LIST* excl, const WCHAR* token)
{
    if (!excl || !token)
        return FALSE;

    PATTERN* pattern = (PATTERN*)List_Head(&excl->patterns);
    while (pattern) {
        if (_wcsicmp(Pattern_Source(pattern), token) == 0)
            return TRUE;
        pattern = (PATTERN*)List_Next(pattern);
    }

    return FALSE;
}

static BOOLEAN DNS_TokenOverriddenForImage(const WCHAR* token)
{
    if (!token)
        return FALSE;

    const WCHAR* image = Dll_ImageName;
    for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
        const DNS_EXCLUSION_LIST* excl = &DNS_ExclusionLists[i];
        if (excl->image_name) {
            if (!image || _wcsicmp(excl->image_name, image) != 0)
                continue;
        }

        if (DNS_ExclusionListHasToken(excl, token))
            return TRUE;
    }

    return FALSE;
}

static void DNS_AppendDefaultExclusionToken(WCHAR* buf, size_t buf_cch, const WCHAR* token)
{
    if (!buf || !token || buf_cch == 0)
        return;

    size_t len = wcslen(buf);
    if (len > 0) {
        wcsncat(buf, L";", buf_cch - len - 1);
        len = wcslen(buf);
    }

    wcsncat(buf, token, buf_cch - len - 1);
}

typedef struct _DNS_RULE_BUFFER {
    WCHAR local[256];
    WCHAR* large;
} DNS_RULE_BUFFER;

// Reuse the larger buffer for the rest of this list. The returned row is
// borrowed until the next query. Keep 16 WCHARs spare in either buffer.
static WCHAR* DNS_ReadRule(const WCHAR* setting, ULONG* index, DNS_RULE_BUFFER* buffer)
{
    for (;;) {
        WCHAR* row = buffer->large ? buffer->large : buffer->local;
        ULONG capacity = buffer->large ? CONF_LINE_LEN : ARRAYSIZE(buffer->local) - 16;
        NTSTATUS status = SbieApi_QueryConf(NULL, setting, *index, row, capacity * sizeof(WCHAR));
        if (NT_SUCCESS(status))
            return row;

        if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) {
            if (status != STATUS_RESOURCE_NAME_NOT_FOUND)
                DNS_LogRuleError(setting, *index, status);
            return NULL;
        }

        if (!buffer->large) {
            buffer->large = Dll_AllocTempEx((CONF_LINE_LEN + 16) * sizeof(WCHAR), TRUE);
            if (buffer->large)
                continue;
            status = STATUS_NO_MEMORY;
        }

        DNS_LogRuleError(setting, *index, status);
        ++(*index);
    }
}

static void DNS_LoadExclusionRules(void)
{
    DNS_EnsureDebugOptionsLoaded();

    LONG state = InterlockedCompareExchange(&DNS_ExclusionsInitState, 0, 0);
    if (state == 2)
        return;

    if (InterlockedCompareExchange(&DNS_ExclusionsInitState, 1, 0) != 0) {
        while (InterlockedCompareExchange(&DNS_ExclusionsInitState, 0, 0) == 1)
            Sleep(0);
        return;
    }

    DNS_RULE_BUFFER buffer = { 0 };
    for (ULONG index = 0; ; ++index) {
        WCHAR* conf_buf = DNS_ReadRule(L"NetworkDnsFilterExclude", &index, &buffer);
        if (!conf_buf)
            break;

        ULONG level = (ULONG)-1;
        const WCHAR* value = Config_MatchImageAndGetValueTagged(conf_buf, Dll_ImageName, &level);
        if (!value)
            continue;

        const WCHAR* match_name = NULL;
        size_t match_len = 0;

        if (level != 2 && Dll_ImageName) {
            match_name = Dll_ImageName;
            match_len = wcslen(Dll_ImageName);
        }

        DNS_EXCLUSION_LIST* excl = DNS_GetOrCreateExclusionList(match_name, match_len);
        if (!excl)
            continue;

        DNS_LogExclusionInit(excl->image_name, value);
        DNS_ParseExclusionPatterns(excl, value, level);
    }
    if (buffer.large)
        Dll_Free(buffer.large);

    // Resolve tokens once before publishing the immutable lists.
    for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
        DNS_EXCLUSION_LIST* excl = &DNS_ExclusionLists[i];
        excl->index = DNS_BuildPatternIndex(&excl->patterns);
        excl->nodot_token = DNS_FindExclusionToken(excl, L"@nodot@");
        excl->ip_token = DNS_FindExclusionToken(excl, L"@ip@");
        excl->pip_token = DNS_FindExclusionToken(excl, L"@pip@");
        excl->lrdns_token = DNS_FindExclusionToken(excl, L"@lrdns@");
    }

    if (EncryptedDns_IsEnabled() && !DNS_DefaultExclusionLogged) {
        WCHAR defaults[128];
        defaults[0] = L'\0';

        if (!DNS_TokenOverriddenForImage(L"@ip@"))
            DNS_AppendDefaultExclusionToken(defaults, ARRAYSIZE(defaults), L"@ip@(sys)");
        if (!DNS_TokenOverriddenForImage(L"@nodot@"))
            DNS_AppendDefaultExclusionToken(defaults, ARRAYSIZE(defaults), L"@nodot@(sys)");
        if (!DNS_TokenOverriddenForImage(L"@pip@"))
            DNS_AppendDefaultExclusionToken(defaults, ARRAYSIZE(defaults), L"@pip@(sys)");
        if (!DNS_TokenOverriddenForImage(L"@lrdns@"))
            DNS_AppendDefaultExclusionToken(defaults, ARRAYSIZE(defaults), L"@lrdns@(sys)");

        if (defaults[0] != L'\0') {
            DNS_LogExclusionInitDefault(L"Global - EncDns (default)", defaults);
        }

        DNS_DefaultExclusionLogged = TRUE;
    }

    InterlockedExchange(&DNS_ExclusionsInitState, 2);
}

static BOOLEAN DNS_LoadFilterEntries(void)
{
    BOOLEAN loaded = FALSE;
    DNS_RULE_BUFFER buffer = { 0 };
    for (ULONG index = 0; ; ++index) {
        WCHAR* conf_buf = DNS_ReadRule(L"NetworkDnsFilter", &index, &buffer);
        if (!conf_buf)
            break;

        ULONG level = (ULONG)-1;
        const WCHAR* value = Config_MatchImageAndGetValue(conf_buf, Dll_ImageName, &level);
        if (!value)
            continue;

        size_t vlen = wcslen(value);
        WCHAR* mutable_value = (WCHAR*)Dll_Alloc((vlen + 1) * sizeof(WCHAR));
        if (!mutable_value)
            continue;

        wcscpy(mutable_value, value);

        WCHAR* domain_ip = wcschr(mutable_value, L':');
        if (domain_ip)
            *domain_ip++ = L'\0';

        if (!mutable_value[0]) {
            Dll_Free(mutable_value);
            continue;
        }

        PATTERN* pat = Pattern_Create(Dll_Pool, mutable_value, TRUE, level);
        if (!pat) {
            Dll_Free(mutable_value);
            continue;
        }

        if (domain_ip) {
            LIST* entries = (LIST*)Dll_Alloc(sizeof(LIST));
            if (!entries) {
                Pattern_Free(pat);
                Dll_Free(mutable_value);
                continue;
            }

            List_Init(entries);

            BOOLEAN HasV6 = FALSE;
            BOOLEAN invalid_address = FALSE;

            const WCHAR* ip_value = domain_ip;
            ULONG ip_len = wcslen(domain_ip);
            IP_ENTRY* last_entry = NULL;  // Track last entry for ordered insertion
            
            for (const WCHAR* ip_end = ip_value + ip_len; ip_value < ip_end;) {
                const WCHAR* ip_str1;
                ULONG ip_len1;
                ip_value = SbieDll_GetTagValue(ip_value, ip_end, &ip_str1, &ip_len1, L';');

                // Skip empty IP strings
                if (ip_len1 == 0)
                    continue;

                IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                if (entry && NetFw_ParseIpLiteralN(ip_str1, ip_len1, &entry->IP, &entry->Type)) {
                    // Validate that we actually got a non-zero IP (reject 0.0.0.0 unless explicitly specified)
                    BOOLEAN is_valid = FALSE;
                    if (entry->Type == AF_INET) {
                        is_valid = TRUE;  // Accept any IPv4, including 0.0.0.0 if user specified it
                    } else if (entry->Type == AF_INET6) {
                        is_valid = TRUE;  // Accept any IPv6
                        HasV6 = TRUE;
                    }
                    
                    if (is_valid) {
                        // Insert after last_entry to maintain order
                        List_Insert_After(entries, last_entry, entry);
                        last_entry = entry;
                    } else {
                        Dll_Free(entry);
                    }
                } else if (entry) {
                    invalid_address = TRUE;
                    Dll_Free(entry);
                }
            }

            if (invalid_address)
                DNS_LogRuleError(L"NetworkDnsFilter", index, STATUS_SUCCESS);

            if (!HasV6 && DNS_MapIpv4ToIpv6) {

                //
                // When DnsMapIpv4ToIpv6=y and no IPv6 entries exist, create IPv4-mapped IPv6 addresses
                // Format: ::ffff:a.b.c.d (RFC 4291 section 2.5.5.2)
                // This ensures IPv6 queries can resolve IPv4-only domains
                //

                for (IP_ENTRY* entry = (IP_ENTRY*)List_Head(entries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
                    if (entry->Type != AF_INET)
                        continue;

                    IP_ENTRY* entry6 = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                    if (!entry6)
                        continue;

                    entry6->Type = AF_INET6;

                    // IPv4-mapped IPv6 address: ::FFFF:a.b.c.d (RFC 4291 section 2.5.5.2)
                    // Data layout: [0-9]=0x00, [10-11]=0xFF, [12-15]=IPv4
                    // Data32 layout: Data32[0]=0, Data32[1]=0, Data32[2]=0xFFFF0000, Data32[3]=IPv4
                    entry6->IP.Data32[0] = 0;
                    entry6->IP.Data32[1] = 0;
                    entry6->IP.Data32[2] = 0xFFFF0000;
                    entry6->IP.Data32[3] = entry->IP.Data32[3];  // Copy IPv4 address from Data32[3]

                    List_Insert_After(entries, NULL, entry6);
                }
            }

            // Create wrapper structure for auxiliary data
            DNS_FILTER_AUX* filter_aux = (DNS_FILTER_AUX*)Dll_Alloc(sizeof(DNS_FILTER_AUX));
            if (!filter_aux) {
                // Free entries if aux allocation fails
                IP_ENTRY* entry = (IP_ENTRY*)List_Head(entries);
                while (entry) {
                    IP_ENTRY* next = (IP_ENTRY*)List_Next(entry);
                    Dll_Free(entry);
                    entry = next;
                }
                Dll_Free(entries);
                Pattern_Free(pat);
                Dll_Free(mutable_value);
                continue;
            }

            filter_aux->ip_entries = entries;

            PVOID* aux = Pattern_Aux(pat);
            *aux = filter_aux;
        } else {
            // Block mode (no IPs) - create aux with NULL ip_entries
            DNS_FILTER_AUX* filter_aux = (DNS_FILTER_AUX*)Dll_Alloc(sizeof(DNS_FILTER_AUX));
            if (!filter_aux) {
                Pattern_Free(pat);
                Dll_Free(mutable_value);
                continue;
            }

            filter_aux->ip_entries = NULL;

            PVOID* aux = Pattern_Aux(pat);
            *aux = filter_aux;
        }

        List_Insert_After(&DNS_FilterList, NULL, pat);
        Dll_Free(mutable_value);
        loaded = TRUE;
    }
    if (buffer.large)
        Dll_Free(buffer.large);

    return loaded;
}

//---------------------------------------------------------------------------
// DNS_LoadTypeFilterEntries
//
// Loads independent NetworkDnsFilterType domain patterns for runtime matching.
//---------------------------------------------------------------------------

typedef struct _DNS_TYPE_PARSE_CONTEXT {
    DNS_TYPE_FILTER* filter;
    const WCHAR* domain;
    BOOLEAN truncated;
} DNS_TYPE_PARSE_CONTEXT;

static BOOLEAN DNS_ParseTypeFilterTag(
    const WCHAR* name, ULONG name_len, const WCHAR* value, ULONG value_len, void* param)
{
    DNS_TYPE_PARSE_CONTEXT* context = (DNS_TYPE_PARSE_CONTEXT*)param;
    if (name_len != 4 || _wcsnicmp(name, L"Type", 4) != 0 || value_len == 0 || value_len >= 64)
        return TRUE;

    WCHAR type_buf[64];
    wmemcpy(type_buf, value, value_len);
    type_buf[value_len] = L'\0';

    if (wcscmp(type_buf, L"*") == 0) {
        context->filter->has_wildcard = TRUE;
        DNS_LogConfigWildcardFound(context->domain);
        return TRUE;
    }
    if (wcscmp(type_buf, L"!*") == 0) {
        context->filter->wildcard_negated = TRUE;
        DNS_LogConfigNegatedWildcard(context->domain);
        return TRUE;
    }

    USHORT parsed_type = 0;
    BOOLEAN negated = FALSE;
    if (!DNS_ParseTypeName(type_buf, &parsed_type, &negated)) {
        DNS_LogConfigInvalidType(type_buf, context->domain);
        return TRUE;
    }

    if (negated) {
        if (context->filter->negated_count < MAX_DNS_TYPE_FILTERS - 1) {
            context->filter->negated_types[context->filter->negated_count++] = parsed_type;
            DNS_LogConfigNegatedType(type_buf, context->domain);
        } else
            context->truncated = TRUE;
    } else if (context->filter->type_count < MAX_DNS_TYPE_FILTERS - 1) {
        context->filter->allowed_types[context->filter->type_count++] = parsed_type;
    } else
        context->truncated = TRUE;

    return TRUE;
}

static void DNS_LoadTypeFilterEntries(void)
{
    DNS_RULE_BUFFER buffer = { 0 };
    for (ULONG index = 0; ; ++index) {
        WCHAR* conf_buf = DNS_ReadRule(L"NetworkDnsFilterType", &index, &buffer);
        if (!conf_buf)
            break;

        ULONG level = (ULONG)-1;
        const WCHAR* value = Config_MatchImageAndGetValueTagged(conf_buf, Dll_ImageName, &level);
        if (!value)
            continue;

        const WCHAR* domain = NULL;
        ULONG domain_len = 0;
        const WCHAR* options = SbieDll_GetTagValue(value, NULL, &domain, &domain_len, L';');
        if (domain_len >= 256) {
            DNS_LogRuleError(L"NetworkDnsFilterType", index, STATUS_NAME_TOO_LONG);
            continue;
        }
        if (!domain || domain_len == 0 || !options)
            continue;

        WCHAR domain_buf[256];
        wmemcpy(domain_buf, domain, domain_len);
        domain_buf[domain_len] = L'\0';

        DNS_TYPE_FILTER* type_filter = (DNS_TYPE_FILTER*)Dll_Alloc(sizeof(DNS_TYPE_FILTER));
        if (!type_filter)
            continue;
        memset(type_filter, 0, sizeof(DNS_TYPE_FILTER));

        DNS_TYPE_PARSE_CONTEXT context = { type_filter, domain_buf, FALSE };
        SbieDll_EnumTagValues(options, DNS_ParseTypeFilterTag, &context, L'=', L';');
        if (context.truncated)
            DNS_LogTypeLimit(index);
        if (type_filter->type_count == 0 && type_filter->negated_count == 0 &&
            !type_filter->has_wildcard && !type_filter->wildcard_negated) {
            Dll_Free(type_filter);
            continue;
        }

        PATTERN* pattern = Pattern_Create(Dll_Pool, domain_buf, TRUE, level);
        if (!pattern) {
            Dll_Free(type_filter);
            continue;
        }

        *Pattern_Aux(pattern) = type_filter;
        List_Insert_After(&DNS_TypeFilterList, NULL, pattern);
        DNS_LogConfigTypeFilterApplied(domain_buf, L"", type_filter->type_count, 1, type_filter->has_wildcard);
    }
    if (buffer.large)
        Dll_Free(buffer.large);
}

_FX void DNS_InitFilterRules(void)
{
    LONG state = InterlockedCompareExchange(&DNS_FilterRulesInitState, 0, 0);
    if (state == 2)
        return;

    if (InterlockedCompareExchange(&DNS_FilterRulesInitState, 1, 0) != 0) {
        while (InterlockedCompareExchange(&DNS_FilterRulesInitState, 0, 0) == 1)
            Sleep(0);
        return;
    }

    // Load debug options first (needed by various initialization stages)
    DNS_EnsureDebugOptionsLoaded();
    
    // Load DnsApi hook setting
    DNS_DnsApiHookEnabled = Config_GetSettingsForImageName_bool(L"FilterDnsApi", TRUE);
    
    // Load DnsMapIpv4ToIpv6 setting (default: disabled)
    DNS_MapIpv4ToIpv6 = Config_GetSettingsForImageName_bool(L"DnsMapIpv4ToIpv6", FALSE);

    List_Init(&DNS_FilterList);
    List_Init(&DNS_TypeFilterList);
    // Read the trace setting before reporting configuration errors.
    WCHAR wsTraceOptions[4];
    if (SbieApi_QueryConf(NULL, L"DnsTrace", 0, wsTraceOptions, sizeof(wsTraceOptions)) == STATUS_SUCCESS && wsTraceOptions[0] != L'\0') {
        // Respect explicit disable (e.g. DnsTrace=n/0) instead of treating any value as TRUE
        DNS_TraceFlag = Config_String2Bool(wsTraceOptions, FALSE);
    }
    BOOLEAN hasFilters = DNS_LoadFilterEntries();

    // Check certificate for certificate-gated DNS features.
    BOOLEAN has_valid_certificate = FALSE;
    __declspec(align(8)) SCertInfo CertInfo = { 0 };
    if (NT_SUCCESS(SbieApi_QueryDrvInfo(-1, &CertInfo, sizeof(CertInfo))) && (CertInfo.active && CertInfo.opt_net)) {
        has_valid_certificate = TRUE;
    }

    // Store certificate status globally for filtering checks
    DNS_HasValidCertificate = has_valid_certificate;

    // Encrypted DNS configuration requires the certificate state above. Load it
    // before feature gating so EncryptedDnsServer alone can enable DNS hooks.
    EncryptedDns_Init(NULL, NULL);
    EncryptedDns_LoadConfig();

    // Only load exclusions and type filters if we have base filter rules.
    // Load them after encrypted DNS so its default exclusions see final state.
    if (hasFilters) {
        DNS_LoadExclusionRules();
        DNS_LoadTypeFilterEntries();
        DNS_FilterIndex = DNS_BuildPatternIndex(&DNS_FilterList);
        DNS_TypeFilterIndex = DNS_BuildPatternIndex(&DNS_TypeFilterList);
    }

    // Always enable infrastructure when filter rules exist (for logging and potential filtering)
    // Certificate will be checked at filtering time to determine if interception/blocking is allowed
    if (DNS_FilterList.count > 0) {
        DNS_FilterEnabled = TRUE;
        WSA_EnsureLookupMapInitialized();
        
        if (!has_valid_certificate) {
            // Warn that filtering is disabled (will only log, not intercept/block)
            const WCHAR* strings[] = { L"NetworkDnsFilter" , NULL };
            SbieApi_LogMsgExt(-1, 6009, strings);
        }
    }

    // Trace-only mode works without a certificate or filter rules.
    if (DNS_TraceFlag && !DNS_FilterEnabled) {
        DNS_FilterEnabled = TRUE;
        WSA_EnsureLookupMapInitialized();
    }

    // Enable DNS filtering infrastructure when EncryptedDnsServer is configured
    // This ensures encrypted DNS works even without NetworkDnsFilter rules or DnsTrace
    if (EncryptedDns_IsEnabled()) {
        if (!DNS_FilterEnabled) {
            DNS_FilterEnabled = TRUE;
            WSA_EnsureLookupMapInitialized();
        }
    }

    InterlockedExchange(&DNS_FilterRulesInitState, 2);
}


static BOOLEAN DNS_IsExcludedEx(const WCHAR* domain, DNS_EXCLUDE_RESOLVE_MODE* pModeOut)
{
    if (pModeOut)
        *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;

    if (!domain)
        return FALSE;

    DNS_EXCLUSION_QUERY query;
    query.length = 0;
    query.is_ip = DNS_IsIPAddress(domain);
    if (!query.is_ip && !DNS_IsValidDnsName(domain))
        return FALSE;

    // Automatically exclude encrypted DNS server hostname to prevent re-entrancy loops
    // (WinHTTP resolves hostname internally, triggering DNS hooks)
    // This checks ALL configured encrypted DNS servers, not just the first one
    if (EncryptedDns_IsEnabled()) {
        if (EncryptedDns_IsServerHostname(domain)) {
            if (DNS_TraceFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_EXCL_LOG_TAG)) {
                DNS_LogEncDnsAutoExcludedHostname(domain);
            }
            if (pModeOut)
                *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;
            return TRUE;
        }
    }

    DNS_LoadExclusionRules();

    const WCHAR* image = Dll_ImageName;

    DNS_LogDebugExclusionCheck(domain, image, DNS_ExclusionListCount);

    if (image) {
        for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
            DNS_EXCLUSION_LIST* excl = &DNS_ExclusionLists[i];
            if (!excl->image_name)
                continue;
            if (_wcsicmp(excl->image_name, image) != 0)
                continue;

            DNS_LogDebugExclusionPerImageList(excl->image_name, excl->count);

            if (DNS_ListMatchesDomain(excl, domain, &query, pModeOut))
                return TRUE;
        }
    }

    for (ULONG i = 0; i < DNS_ExclusionListCount; ++i) {
        DNS_EXCLUSION_LIST* excl = &DNS_ExclusionLists[i];
        if (excl->image_name)
            continue;

        DNS_LogDebugExclusionGlobalList(excl->count);

        if (DNS_ListMatchesDomain(excl, domain, &query, pModeOut))
            return TRUE;
    }

    // Default EncDns behavior: single-label names are treated as sys:@nodot@ unless overridden.
    if (EncryptedDns_IsEnabled() && DNS_IsSingleLabelDomain(domain)) {
        DNS_LogRuleMatch(domain, L"@nodot@ (default)", DNS_EXCL_MATCH_TAG, L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;
        return TRUE;
    }

    // Default EncDns behavior: private/local IP literals are treated as sys:@pip@ unless overridden.
    if (EncryptedDns_IsEnabled() && DNS_IsPrivateIpLiteral(domain)) {
        DNS_LogRuleMatch(domain, L"@pip@ (default)", DNS_EXCL_MATCH_TAG, L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;
        return TRUE;
    }

    // Default EncDns behavior: IP literals are treated as sys:@ip@ unless overridden.
    if (EncryptedDns_IsEnabled() && query.is_ip) {
        DNS_LogRuleMatch(domain, L"@ip@ (default)", DNS_EXCL_MATCH_TAG, L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;
        return TRUE;
    }

    // Default EncDns behavior: local reverse DNS names are treated as sys:@lrdns@ unless overridden.
    if (EncryptedDns_IsEnabled() && DNS_IsLocalReverseDnsName(domain)) {
        DNS_LogRuleMatch(domain, L"@lrdns@ (default)", DNS_EXCL_MATCH_TAG, L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;
        return TRUE;
    }

    return FALSE;
}

// For IP literals, only allow exact (non-wildcard) patterns to match.
// This prevents catch-all wildcard rules (e.g., "*", "*.*") from matching IP-literal queries.
static BOOLEAN DNS_PatternIsExactNonWildcard(PATTERN* pat)
{
    if (!pat)
        return FALSE;

    const WCHAR* src = Pattern_Source(pat);
    if (!src)
        return FALSE;

    // Reject any wildcard patterns.
    if (wcschr(src, L'*') || wcschr(src, L'?'))
        return FALSE;

    // Defensive: ensure pattern engine also considers it exact.
    if (!Pattern_Exact(pat))
        return FALSE;

    if (Pattern_Wildcards(pat) != 0)
        return FALSE;

    return TRUE;
}

// Returns TRUE if domain matches any exclusion string for current image or global
BOOLEAN DNS_IsExcluded(const WCHAR* domain)
{
    return DNS_IsExcludedEx(domain, NULL);
}

BOOLEAN DNS_IsExcludedWithMode(const WCHAR* domain, DNS_EXCLUDE_RESOLVE_MODE* pModeOut)
{
    return DNS_IsExcludedEx(domain, pModeOut);
}

static int DNS_MatchCandidates(const WCHAR* name, ULONG length, LIST* list,
    const DNS_PATTERN_SLOT* slots, BOOLEAN ip_only, PATTERN** found)
{
    *found = NULL;
    if (!length)
        return 0;
    if (!slots && !ip_only)
        return Pattern_MatchList(name, length, list, NULL, NULL, NULL, found);

    int best = 0;
    ULONG literal = 0, other = 0;
    PATTERN* linear = NULL;
    if (slots) {
        literal = slots[1 + str_map_hash(&name, sizeof(name)) % List_Count(list)].head;
        other = slots[0].head;
    } else
        linear = List_Head(list);

    // Merge by original position so equal-priority matches keep the first rule.
    while (literal || other || linear) {
        PATTERN* pat;
        if (linear) {
            pat = linear;
            linear = List_Next(linear);
        } else if (literal && (!other || literal < other)) {
            pat = slots[literal].pattern;
            literal = slots[literal].next;
        } else {
            pat = slots[other].pattern;
            other = slots[other].next;
        }

        if (ip_only && !DNS_PatternIsExactNonWildcard(pat))
            continue;
        int match = Pattern_MatchX(pat, name, length);
        if (Pattern_CompareMatchPriority(pat, match, *found, best) > 0) {
            *found = pat;
            best = match;
        }
    }
    return best;
}

//---------------------------------------------------------------------------
// DNS_MatchDomain
//
// Match a DNS domain against a pattern list, handling FQDN conventions.
// Unlike Pattern_MatchPathList which adds backslashes for path matching,
// this function normalizes the trailing dot:
//   - If domain has trailing dot but pattern doesn't: try without dot
//   - If domain lacks trailing dot but pattern has one: try with dot
//
// Returns: match_len if matched, 0 if not matched
//---------------------------------------------------------------------------

static int DNS_MatchDomain(WCHAR* domain_lwr, SIZE_T domain_len, LIST* pat_list,
    const DNS_PATTERN_SLOT* slots, PATTERN** found_pat)
{
    if (!domain_lwr || !pat_list || domain_len == 0)
        return 0;

    int best_match_len = 0;
    PATTERN* best_found = NULL;
    if (found_pat)
        *found_pat = NULL;

    // IP literals only match exact NetworkDnsFilter entries.
    if (pat_list == &DNS_FilterList && DNS_IsIPAddress(domain_lwr)) {
        const WCHAR* ip_string = domain_lwr;
        ULONG ip_len = (ULONG)domain_len;
        WCHAR saved_bracket = L'\0';

        if (domain_len >= 2 && domain_lwr[0] == L'[' && domain_lwr[domain_len - 1] == L']') {
            saved_bracket = domain_lwr[domain_len - 1];
            domain_lwr[domain_len - 1] = L'\0';
            ip_string = domain_lwr + 1;
            ip_len -= 2;
        }

        best_match_len = DNS_MatchCandidates(ip_string, ip_len, pat_list, slots, TRUE, &best_found);

        if (saved_bracket)
            domain_lwr[domain_len - 1] = saved_bracket;
    } else {
        BOOLEAN has_trailing_dot = (domain_lwr[domain_len - 1] == L'.');
        ULONG len_without_dot = has_trailing_dot ? (ULONG)domain_len - 1 : (ULONG)domain_len;
        PATTERN* found = NULL;

        WCHAR saved = domain_lwr[len_without_dot];
        domain_lwr[len_without_dot] = L'\0';
        int match_len = DNS_MatchCandidates(domain_lwr, len_without_dot, pat_list, slots, FALSE, &found);
        domain_lwr[len_without_dot] = saved;
        if (Pattern_CompareMatchPriority(found, match_len, best_found, best_match_len) > 0) {
            best_found = found;
            best_match_len = match_len;
        }

        if (!has_trailing_dot) {
            domain_lwr[domain_len] = L'.';
            domain_lwr[domain_len + 1] = L'\0';
        }
        match_len = DNS_MatchCandidates(domain_lwr, (ULONG)domain_len + (has_trailing_dot ? 0 : 1),
                                         pat_list, slots, FALSE, &found);
        if (!has_trailing_dot)
            domain_lwr[domain_len] = L'\0';
        if (Pattern_CompareMatchPriority(found, match_len, best_found, best_match_len) > 0) {
            best_found = found;
            best_match_len = match_len;
        }
    }

    // A matching pattern alone does not imply interception.
    if (DNS_TraceFlag && best_found && best_match_len > 0) {
        if (pat_list == &DNS_FilterList)
            DNS_LogRuleMatch(domain_lwr, Pattern_Source(best_found), DNS_BASE_MATCH_TAG, L"NetworkDnsFilter");
        else if (pat_list == &DNS_TypeFilterList)
            DNS_LogRuleMatch(domain_lwr, Pattern_Source(best_found), DNS_TYPE_MATCH_TAG, L"NetworkDnsFilterType");
    }

    if (found_pat && best_match_len > 0)
        *found_pat = best_found;

    return best_match_len;
}

_FX int WINAPI DNS_DomainMatchPatternList(
    WCHAR* domain_lwr, SIZE_T domain_len, LIST* pat_list, PATTERN** found_pat)
{
    const DNS_PATTERN_SLOT* slots = pat_list == &DNS_FilterList ? DNS_FilterIndex :
        (pat_list == &DNS_TypeFilterList ? DNS_TypeFilterIndex : NULL);
    return DNS_MatchDomain(domain_lwr, domain_len, pat_list, slots, found_pat);
}

//---------------------------------------------------------------------------
// DNS_FindDomainPattern
//---------------------------------------------------------------------------

_FX int WINAPI DNS_FindDomainPattern(const WCHAR* domain, LIST* pat_list, PATTERN** found_pat)
{
    if (found_pat)
        *found_pat = NULL;
    if (!domain || !domain[0] || !pat_list)
        return 0;

    SIZE_T domain_len = wcslen(domain);
    if (domain_len > DNS_MATCH_NAME_MAX)
        return 0;

    WCHAR domain_lwr[DNS_MATCH_NAME_MAX + 2];
    wmemcpy(domain_lwr, domain, domain_len + 1);
    _wcslwr(domain_lwr);
    return DNS_DomainMatchPatternList(domain_lwr, domain_len, pat_list, found_pat);
}

//---------------------------------------------------------------------------

static DNS_TYPE_FILTER* DNS_GetTypeFilterForDomain(const WCHAR* domain)
{
    if (!domain || !domain[0] || List_Count(&DNS_TypeFilterList) == 0)
        return NULL;

    PATTERN* found = NULL;
    if (DNS_FindDomainPattern(domain, &DNS_TypeFilterList, &found) <= 0 || !found)
        return NULL;

    return (DNS_TYPE_FILTER*)*Pattern_Aux(found);
}

//---------------------------------------------------------------------------

static DNS_EXCLUDE_RESOLVE_MODE DNS_GetExclusionPatternMode(PATTERN* pattern)
{
    if (!pattern)
        return DNS_EXCLUDE_RESOLVE_SYS;

    PVOID value = *Pattern_Aux(pattern);
    if (!value)
        return DNS_EXCLUDE_RESOLVE_SYS;

    return (DNS_EXCLUDE_RESOLVE_MODE)((ULONG_PTR)value - 1);
}

static PATTERN* DNS_FindExclusionToken(const DNS_EXCLUSION_LIST* excl, const WCHAR* token)
{
    PATTERN* best = NULL;
    PATTERN* pattern = (PATTERN*)List_Head((LIST*)&excl->patterns);
    while (pattern) {
        if (_wcsicmp(Pattern_Source(pattern), token) == 0 &&
            (!best || Pattern_Level(pattern) < Pattern_Level(best))) {
            best = pattern;
        }
        pattern = (PATTERN*)List_Next(pattern);
    }
    return best;
}

static BOOLEAN DNS_ListMatchesDomain(const DNS_EXCLUSION_LIST* excl, const WCHAR* domain,
    DNS_EXCLUSION_QUERY* query, DNS_EXCLUDE_RESOLVE_MODE* pModeOut)
{
    if (!excl || !domain)
        return FALSE;

    if (pModeOut)
        *pModeOut = DNS_EXCLUDE_RESOLVE_SYS;

    PATTERN* nodot_token = excl->nodot_token;
    PATTERN* ip_token = excl->ip_token;
    PATTERN* pip_token = excl->pip_token;
    PATTERN* lrdns_token = excl->lrdns_token;
    PATTERN* token_match = NULL;
    if (pip_token && query->is_ip && DNS_IsPrivateIpLiteral(domain))
        token_match = pip_token;
    else if (ip_token && query->is_ip)
        token_match = ip_token;
    else if (lrdns_token && DNS_IsLocalReverseDnsName(domain))
        token_match = lrdns_token;

    if (token_match) {
        DNS_EXCLUDE_RESOLVE_MODE mode = DNS_GetExclusionPatternMode(token_match);
        DNS_LogRuleMatch(domain, Pattern_Source(token_match), DNS_EXCL_MATCH_TAG,
            mode == DNS_EXCLUDE_RESOLVE_ENC ? L"Exclude Resolve=enc" : L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = mode;
        return TRUE;
    }

    PATTERN* found = NULL;
    if (!query->length) {
        query->length = wcslen(domain);
        if (query->length <= DNS_MATCH_NAME_MAX) {
            wmemcpy(query->lower, domain, query->length + 1);
            _wcslwr(query->lower);
        }
    }
    int match_result = query->length <= DNS_MATCH_NAME_MAX
        ? DNS_MatchDomain(query->lower, query->length, (LIST*)&excl->patterns, excl->index, &found)
        : 0;

    if (match_result > 0 && found &&
        _wcsicmp(Pattern_Source(found), L"@nodot@") != 0 &&
        _wcsicmp(Pattern_Source(found), L"@ip@") != 0 &&
        _wcsicmp(Pattern_Source(found), L"@pip@") != 0 &&
        _wcsicmp(Pattern_Source(found), L"@lrdns@") != 0) {
        DNS_EXCLUDE_RESOLVE_MODE mode = DNS_GetExclusionPatternMode(found);
        DNS_LogRuleMatch(domain, Pattern_Source(found), DNS_EXCL_MATCH_TAG,
            mode == DNS_EXCLUDE_RESOLVE_ENC ? L"Exclude Resolve=enc" : L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = mode;
        return TRUE;
    }

    if (nodot_token && DNS_IsSingleLabelDomain(domain)) {
        DNS_EXCLUDE_RESOLVE_MODE mode = DNS_GetExclusionPatternMode(nodot_token);
        DNS_LogRuleMatch(domain, Pattern_Source(nodot_token), DNS_EXCL_MATCH_TAG,
            mode == DNS_EXCLUDE_RESOLVE_ENC ? L"Exclude Resolve=enc" : L"Exclude Resolve=sys");
        if (pModeOut)
            *pModeOut = mode;
        return TRUE;
    }

    return FALSE;
}
//---------------------------------------------------------------------------
// DNS_DomainMatchesFilter
//
// Helper to check if a domain matches any filter pattern (without type checking)
// Used for "Monitored" log detection in passthrough scenarios
// Returns TRUE if domain is in filter list, FALSE otherwise
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_DomainMatchesFilter(const WCHAR* domain)
{
    if (!DNS_FilterEnabled || !domain)
        return FALSE;

    return DNS_FindDomainPattern(domain, &DNS_FilterList, NULL) > 0;
}

//---------------------------------------------------------------------------
// DNS_CheckFilter
//
// Simple filter check.
// Returns LIST* of IP entries if domain matches, NULL otherwise.
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_CheckFilter(const WCHAR* pszName, WORD wType, LIST** ppEntries)
{
    if (!DNS_FilterEnabled || !pszName)
        return FALSE;

    // Check exclusion first
    if (DNS_IsExcluded(pszName))
        return FALSE;

    PATTERN* found = NULL;
    if (DNS_FindDomainPattern(pszName, &DNS_FilterList, &found) <= 0)
        return FALSE;

    PVOID* aux = Pattern_Aux(found);
    if (!aux || !*aux)
        return FALSE;

    DNS_TYPE_FILTER* type_filter = NULL;
    DNS_GetFilterRuleData(aux, pszName, ppEntries, &type_filter);

    // Certificate required for actual filtering (interception/blocking)
    // Without certificate, logging already happened above, just pass through
    extern BOOLEAN DNS_HasValidCertificate;
    if (!DNS_HasValidCertificate) {
        return FALSE;  // Pass through to real DNS (no interception without cert)
    }

    // If no IP entries (block mode), block it
    if (!*ppEntries)
        return TRUE;  // Return TRUE to indicate filtered (blocked)

    // Check type filter if specified
    if (type_filter && !DNS_IsTypeInFilterList(type_filter, wType))
        return FALSE;  // Type not in filter list, passthrough

    return TRUE;
}

//---------------------------------------------------------------------------
// DNS_FindPatternInFilterList
//
// Helper function to find a pattern in DNS_FilterList using the shared DNS matcher.
// Returns the best matching pattern, or NULL if no match found.
//---------------------------------------------------------------------------

static PATTERN* DNS_FindPatternInFilterList(const WCHAR* domain)
{
    if (!domain || !DNS_FilterList.count)
        return NULL;

    PATTERN* found = NULL;
    if (DNS_FindDomainPattern(domain, &DNS_FilterList, &found) > 0 && found)
        return found;

    return NULL;
}

//---------------------------------------------------------------------------
// WSA_InitNetDnsFilter
//---------------------------------------------------------------------------


_FX BOOLEAN WSA_InitNetDnsFilter(HMODULE module)
{
    P_WSALookupServiceBeginW WSALookupServiceBeginW;
    P_WSALookupServiceNextW WSALookupServiceNextW;
    P_WSALookupServiceEnd WSALookupServiceEnd;

    // Initialize shared filter rules (if not already done)
    DNS_InitFilterRules();

    // Initialize DNS rebind protection early for WSA-only code paths.
    DNS_Rebind_Init();

    // Check if raw socket DNS hooks are requested via FilterRawDns setting
    BOOLEAN rawDnsEnabled = Socket_GetRawDnsFilterEnabled();

    // Check if WinHTTP hooks are requested via FilterWinHttp setting
    // (This function will be defined later - forward declaration)
    BOOLEAN winHttpEnabled = (Config_GetSettingsForImageName_bool(L"FilterWinHttp", FALSE));

    // Rebind protection also requires WSA hooks. Use the initialized effective
    // state so process selectors and disabled rules are handled consistently.
    BOOLEAN rebindEnabled = DNS_Rebind_IsEnabled();

    // If none of the DNS features are enabled, skip all hooks
    // - DNS_FilterEnabled: NetworkDnsFilter rules exist
    // - DNS_TraceFlag: DnsTrace=y for logging
    // - rawDnsEnabled: FilterRawDns=y for raw socket filtering
    // - winHttpEnabled: FilterWinHttp=y for WinHTTP API filtering
    // - rebindEnabled: DnsRebindProtection enabled for this process
    if (!DNS_FilterEnabled && !DNS_TraceFlag && !rawDnsEnabled && !winHttpEnabled && !rebindEnabled) {
        return TRUE; // Nothing to do; leave original APIs untouched.
    }

    // Get WSASetLastError for error reporting in getaddrinfo hooks
    __sys_WSASetLastError = (P_WSASetLastError)GetProcAddress(module, "WSASetLastError");

    //
    // Setup WSALookupService hooks (ws2_32.dll)
    //

    WSALookupServiceBeginW = (P_WSALookupServiceBeginW)GetProcAddress(module, "WSALookupServiceBeginW");
    if (WSALookupServiceBeginW) {
        SBIEDLL_HOOK(WSA_, WSALookupServiceBeginW);
    }

    WSALookupServiceNextW = (P_WSALookupServiceNextW)GetProcAddress(module, "WSALookupServiceNextW");
    if (WSALookupServiceNextW) {
        SBIEDLL_HOOK(WSA_, WSALookupServiceNextW);
    }

    WSALookupServiceEnd = (P_WSALookupServiceEnd)GetProcAddress(module, "WSALookupServiceEnd");
    if (WSALookupServiceEnd) {
        SBIEDLL_HOOK(WSA_, WSALookupServiceEnd);
    }

    //
    // Setup getaddrinfo hooks (ws2_32.dll)
    // These are used by WinHTTP, libcurl, and many modern applications
    //

    // Note: We use explicit casting to avoid conflicts with SDK definitions
    // The SBIEDLL_HOOK macro expects the local variable name to match the export name
    void* getaddrinfo = (void*)GetProcAddress(module, "getaddrinfo");
    if (getaddrinfo) {
        SBIEDLL_HOOK(WSA_, getaddrinfo);
    }

    P_GetAddrInfoW GetAddrInfoW = (P_GetAddrInfoW)GetProcAddress(module, "GetAddrInfoW");
    if (GetAddrInfoW) {
        SBIEDLL_HOOK(WSA_, GetAddrInfoW);
    }

    P_GetAddrInfoExOverlappedResult GetAddrInfoExOverlappedResult =
        (P_GetAddrInfoExOverlappedResult)GetProcAddress(module, "GetAddrInfoExOverlappedResult");
    if (GetAddrInfoExOverlappedResult) {
        SBIEDLL_HOOK(WSA_, GetAddrInfoExOverlappedResult);
    }

    P_GetAddrInfoExCancel GetAddrInfoExCancel =
        (P_GetAddrInfoExCancel)GetProcAddress(module, "GetAddrInfoExCancel");
    if (GetAddrInfoExCancel) {
        SBIEDLL_HOOK(WSA_, GetAddrInfoExCancel);
    }

    P_GetAddrInfoExW GetAddrInfoExW = (P_GetAddrInfoExW)GetProcAddress(module, "GetAddrInfoExW");
    if (GetAddrInfoExW) {
        SBIEDLL_HOOK(WSA_, GetAddrInfoExW);
    }

    void* freeaddrinfo = (void*)GetProcAddress(module, "freeaddrinfo");
    if (freeaddrinfo) {
        SBIEDLL_HOOK(WSA_, freeaddrinfo);
    }

    P_FreeAddrInfoW FreeAddrInfoW = (P_FreeAddrInfoW)GetProcAddress(module, "FreeAddrInfoW");
    if (FreeAddrInfoW) {
        SBIEDLL_HOOK(WSA_, FreeAddrInfoW);
    }

    P_FreeAddrInfoExW FreeAddrInfoExW = (P_FreeAddrInfoExW)GetProcAddress(module, "FreeAddrInfoExW");
    if (FreeAddrInfoExW) {
        SBIEDLL_HOOK(WSA_, FreeAddrInfoExW);
    }

    //
    // Setup raw socket hooks for nslookup and other direct DNS tools
    // Certificate requirements are enforced when a matching query is filtered.
    //
    Socket_InitHooks(module);

    //
    // Attach the WinHTTP backend when WSA APIs load before dnsapi.dll.
    //
    HMODULE hWinHttp = GetModuleHandleW(L"winhttp.dll");
    if (!hWinHttp) {
        hWinHttp = LoadLibraryW(L"winhttp.dll");
    }
    EncryptedDns_Init(hWinHttp, NULL);

    return TRUE;
}

//---------------------------------------------------------------------------
// WINHTTP_Init
//
// Initializes WinHTTP hooks (called when winhttp.dll is loaded)
// Delegates to WinHttp_Init in winhttp_filter.c for modular organization.
// This function remains for backward compatibility with ldr.c.
//---------------------------------------------------------------------------

_FX BOOLEAN WINHTTP_Init(HMODULE module)
{
    // Initialize shared filter rules (if not already done)
    DNS_InitFilterRules();

    // Delegate to modular WinHTTP filter implementation
    return WinHttp_Init(module);
}

//---------------------------------------------------------------------------
// DNSAPI_Init
//
// Initializes DnsApi hooks (called when dnsapi.dll is loaded)
//---------------------------------------------------------------------------

_FX BOOLEAN DNSAPI_Init(HMODULE module)
{
    // Initialize shared filter rules (if not already done)
    DNS_InitFilterRules();
    
    if (!DNS_DnsApiHookEnabled) {
        // FilterDnsApi disabled - skip DnsApi hooking entirely
        return TRUE;
    }

    // Initialize rebind state before publishing DNSAPI hooks that consume it.
    DNS_Rebind_Init();

    //
    // Setup DnsQuery hooks from dnsapi.dll
    // DnsQuery_W/A/UTF8 are available on Windows 2000+ (compatible with Win7/10/11)
    // DnsQueryEx is available on Windows Vista+ (compatible with Win7/10/11)
    // All functions use GetProcAddress to ensure compatibility across Windows versions
    //

    P_DnsQuery_W DnsQuery_W = (P_DnsQuery_W)GetProcAddress(module, "DnsQuery_W");
    if (DnsQuery_W) {
        SBIEDLL_HOOK(DNSAPI_, DnsQuery_W);
    }

    P_DnsQuery_A DnsQuery_A = (P_DnsQuery_A)GetProcAddress(module, "DnsQuery_A");
    if (DnsQuery_A) {
        SBIEDLL_HOOK(DNSAPI_, DnsQuery_A);
    }

    P_DnsQuery_UTF8 DnsQuery_UTF8 = (P_DnsQuery_UTF8)GetProcAddress(module, "DnsQuery_UTF8");
    if (DnsQuery_UTF8) {
        SBIEDLL_HOOK(DNSAPI_, DnsQuery_UTF8);
    }

    P_DnsQueryEx DnsQueryEx = (P_DnsQueryEx)GetProcAddress(module, "DnsQueryEx");
    if (DnsQueryEx) {
        SBIEDLL_HOOK(DNSAPI_, DnsQueryEx);
    }

    //
    // Other DNS API functions
    //

    P_DnsRecordListFree DnsRecordListFree = (P_DnsRecordListFree)GetProcAddress(module, "DnsRecordListFree");
    if (DnsRecordListFree) {
        SBIEDLL_HOOK(DNSAPI_, DnsRecordListFree);
    }

    P_DnsQueryRaw DnsQueryRaw = (P_DnsQueryRaw)GetProcAddress(module, "DnsQueryRaw");
    if (DnsQueryRaw) {
        SBIEDLL_HOOK(DNSAPI_, DnsQueryRaw);
    }

    P_DnsQueryRawResultFree DnsQueryRawResultFree = (P_DnsQueryRawResultFree)GetProcAddress(module, "DnsQueryRawResultFree");
    if (DnsQueryRawResultFree) {
        SBIEDLL_HOOK(DNSAPI_, DnsQueryRawResultFree);
    }

    P_DnsCancelQuery DnsCancelQuery = (P_DnsCancelQuery)GetProcAddress(module, "DnsCancelQuery");
    if (DnsCancelQuery) {
        SBIEDLL_HOOK(DNSAPI_, DnsCancelQuery);
    }

    // Load DnsExtractRecordsFromMessage_W for parsing raw DNS responses
    // This is used to convert encrypted DNS wire format responses to DNS_RECORD structures
    __sys_DnsExtractRecordsFromMessage_W = (P_DnsExtractRecordsFromMessage_W)
        GetProcAddress(module, "DnsExtractRecordsFromMessage_W");

    // Attach the WinHTTP backend to the initialized encrypted DNS client.
    HMODULE hWinHttp = GetModuleHandleW(L"winhttp.dll");
    if (!hWinHttp) {
        hWinHttp = LoadLibraryW(L"winhttp.dll");
    }
    
    EncryptedDns_Init(hWinHttp, NULL);

    return TRUE;
}


//---------------------------------------------------------------------------
// WSA_WSALookupServiceBeginW
//---------------------------------------------------------------------------


_FX int WSA_WSALookupServiceBeginW(
    LPWSAQUERYSETW  lpqsRestrictions,
    DWORD           dwControlFlags,
    LPHANDLE        lphLookup)
{
    // Periodically cleanup stale handles to prevent memory exhaustion
    if (DNS_FilterEnabled)
        WSA_CleanupStaleHandles();
    
    // Re-entrancy check: if we're inside GetAddrInfoExW, passthrough to avoid double-interception
    // GetAddrInfoExW internally may call WSALookupService on some Windows versions
    BOOLEAN resolverFlags = WSA_GetResolverFlags();
    if (resolverFlags & WSA_IN_SYSTEM_EX) {
        if (DNS_DebugFlag && lpqsRestrictions && lpqsRestrictions->lpszServiceInstanceName) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, ARRAYSIZE(msg),
                L"WSALookupService Bypass(SysDns): %s - reason: inside GetAddrInfoExW",
                lpqsRestrictions->lpszServiceInstanceName);
            DNS_LogDebug(msg);
        }
        return __sys_WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
    }
    
    // Re-entrancy check: if we're inside system's getaddrinfo (ANSI), passthrough
    // The system's getaddrinfo calls GetAddrInfoW which may call WSALookupService
    // If we intercept here and call DoH, we'll block waiting for WinHTTP which
    // may deadlock if the DNS resolution thread pool is exhausted
    if (resolverFlags & WSA_IN_SYSTEM_ANSI) {
        if (DNS_DebugFlag && lpqsRestrictions && lpqsRestrictions->lpszServiceInstanceName) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, ARRAYSIZE(msg),
                L"WSALookupService Bypass(SysDns): %s - reason: inside system getaddrinfo",
                lpqsRestrictions->lpszServiceInstanceName);
            DNS_LogDebug(msg);
        }
        return __sys_WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
    }
    
    if (DNS_FilterEnabled && lpqsRestrictions && lpqsRestrictions->lpszServiceInstanceName) {
        if (!WSA_ShouldValidateHostQuery(lpqsRestrictions))
            goto use_system_dns;

        size_t path_len = wcslen(lpqsRestrictions->lpszServiceInstanceName);
        WCHAR* path_lwr = (WCHAR*)Dll_AllocTemp((path_len + 4) * sizeof(WCHAR));
        if (!path_lwr)
            goto use_system_dns;

        wmemcpy(path_lwr, lpqsRestrictions->lpszServiceInstanceName, path_len);
        path_lwr[path_len] = L'\0';
        _wcslwr(path_lwr);

        {
            DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
            if (DNS_IsExcludedEx(path_lwr, &excludeMode)) {
                DNS_LogExclusion(path_lwr);
                if (excludeMode == DNS_EXCLUDE_RESOLVE_SYS) {
                    // Excluded + sys: bypass filtering and EncDns - use system DNS directly
                    Dll_Free(path_lwr);
                    goto use_system_dns;
                }
                // Excluded + enc: bypass filtering but still allow EncDns passthrough logic
                Dll_Free(path_lwr);
                goto try_encdns_passthrough;
            }
        }

        PATTERN* found = NULL;
        if (DNS_DomainMatchPatternList(path_lwr, path_len, &DNS_FilterList, &found) > 0) {
            
            // Certificate required for actual filtering (interception/blocking)
            extern BOOLEAN DNS_HasValidCertificate;
            if (!DNS_HasValidCertificate) {
                // Domain matches filter but no cert - try EncDns first, then passthrough
                WORD queryType = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId) ? DNS_TYPE_AAAA : DNS_TYPE_A;
                LIST doh_list;
                DOH_RESULT encdns_result;
                if (EncryptedDns_IsEnabled() && DNS_TryDoHQuery(path_lwr, queryType, &doh_list, &encdns_result)) {
                    HANDLE fakeHandle = (HANDLE)Dll_Alloc(sizeof(ULONG_PTR));
                    if (fakeHandle) {
                        *lphLookup = fakeHandle;
                        
                        WSA_LOOKUP* pLookup = WSA_GetLookup(fakeHandle, TRUE);
                        if (pLookup) {
                            pLookup->Filtered = TRUE;
                            pLookup->NoMore = FALSE;
                            pLookup->QueryType = queryType;
                            
                            if (path_len > (SIZE_T)((ULONG_MAX / sizeof(WCHAR)) - 1)) {
                                Dll_Free(path_lwr);
                                DNS_FreeIPEntryList(&doh_list);
                                SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                                return SOCKET_ERROR;
                            }

                            pLookup->DomainName = Dll_Alloc((ULONG)((path_len + 1) * sizeof(WCHAR)));
                            if (pLookup->DomainName) {
                                wcscpy_s(pLookup->DomainName, path_len + 1, lpqsRestrictions->lpszServiceInstanceName);
                            }
                            
                            pLookup->Namespace = lpqsRestrictions->dwNameSpace;
                            
                            if (lpqsRestrictions->lpServiceClassId) {
                                pLookup->ServiceClassId = Dll_Alloc(sizeof(GUID));
                                if (pLookup->ServiceClassId) {
                                    memcpy(pLookup->ServiceClassId, lpqsRestrictions->lpServiceClassId, sizeof(GUID));
                                }
                            }
                            
                            // Convert EncDns results to IP_ENTRY list
                            IP_ENTRY* entry;
                            LIST* pEntries = &doh_list;
                            
                            pLookup->pEntries = Dll_Alloc(sizeof(LIST));
                            if (pLookup->pEntries) {
                                List_Init(pLookup->pEntries);
                                
                                entry = (IP_ENTRY*)List_Head(pEntries);
                                while (entry) {
                                    IP_ENTRY* newEntry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                                    if (newEntry) {
                                        newEntry->Type = entry->Type;
                                        memcpy(&newEntry->IP, &entry->IP, sizeof(IP_ADDRESS));
                                        List_Insert_After(pLookup->pEntries, NULL, newEntry);
                                    }
                                    entry = (IP_ENTRY*)List_Next(entry);
                                }
                            }
                            
                            WSA_LogIntercepted(lpqsRestrictions->lpszServiceInstanceName,
                                lpqsRestrictions->lpServiceClassId,
                                lpqsRestrictions->dwNameSpace,
                                fakeHandle,
                                FALSE,  // not blocked
                                pLookup->pEntries,
                                TRUE,   // is_encdns = TRUE (EncDns resolution)
                                encdns_result.ProtocolUsed);
                            
                            Dll_Free(path_lwr);
                            DNS_FreeIPEntryList(&doh_list);
                            return NO_ERROR;
                        }
                        Dll_Free(fakeHandle);
                    }
                    DNS_FreeIPEntryList(&doh_list);
                }
                
                // EncDns query failed or returned no records
                if (EncryptedDns_IsEnabled()) {
                    // EncDns is enabled but query failed - return error instead of fallback to system DNS
                    Dll_Free(path_lwr);
                    SetLastError(WSAHOST_NOT_FOUND);
                    return SOCKET_ERROR;
                }
                
                // EncDns disabled - fall through to system DNS
                Dll_Free(path_lwr);
                return __sys_WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
            }
            
            HANDLE fakeHandle = (HANDLE)Dll_Alloc(sizeof(ULONG_PTR));
            if (!fakeHandle) {
                Dll_Free(path_lwr);
                SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                return SOCKET_ERROR;
            }

            *lphLookup = fakeHandle;

            LIST* pEntries = NULL;  // Declare here so it's accessible for is_blocked check
            
            WSA_LOOKUP* pLookup = WSA_GetLookup(fakeHandle, TRUE);
            if (pLookup) {
                pLookup->Filtered = TRUE;

                if (path_len > (SIZE_T)((ULONG_MAX / sizeof(WCHAR)) - 1)) {
                    Dll_Free(path_lwr);
                    Dll_Free(fakeHandle);
                    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                    return SOCKET_ERROR;
                }

                pLookup->DomainName = Dll_Alloc((ULONG)((path_len + 1) * sizeof(WCHAR)));
                if (pLookup->DomainName) {
                    wcscpy_s(pLookup->DomainName, path_len + 1, lpqsRestrictions->lpszServiceInstanceName);
                }
                else {
                    SbieApi_Log(2205, L"NetworkDnsFilter: Failed to allocate domain name");
                }

                pLookup->Namespace = lpqsRestrictions->dwNameSpace;

                if (lpqsRestrictions->lpServiceClassId) {
                    pLookup->ServiceClassId = Dll_Alloc(sizeof(GUID));
                    if (pLookup->ServiceClassId) {
                        memcpy(pLookup->ServiceClassId, lpqsRestrictions->lpServiceClassId, sizeof(GUID));
                    }
                    else {
                        SbieApi_Log(2205, L"NetworkDnsFilter: Failed to allocate service class ID");
                    }
                }

                PVOID* aux = Pattern_Aux(found);
                if (aux && *aux) {
                    DNS_TYPE_FILTER* type_filter = NULL;
                    DNS_GetFilterRuleData(
                        aux,
                        lpqsRestrictions->lpszServiceInstanceName,
                        &pEntries,
                        &type_filter);
                    
                    // Determine query type from Service Class ID GUID
                    USHORT query_type = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId) 
                        ? DNS_TYPE_AAAA 
                        : DNS_TYPE_A;
                    
                    // Store query type in lookup structure
                    pLookup->QueryType = query_type;
                    
                    // Block mode (no IPs) should block ALL query types
                    if (!pEntries) {
                        // In block mode, block everything (set NoMore to trigger error)
                        pLookup->NoMore = TRUE;
                        pLookup->pEntries = NULL;
                    } else {
                        // Filter mode (with IPs) - check if this type should be filtered
                        BOOLEAN should_filter = DNS_IsTypeInFilterList(type_filter, query_type);
                        
                        if (!should_filter) {
                            // Type not in filter list or negated - try EncDns first, then passthrough to real DNS
                            EnterCriticalSection(&WSA_LookupMap_CritSec);
                            map_remove(&WSA_LookupMap, fakeHandle);
                            LeaveCriticalSection(&WSA_LookupMap_CritSec);
                            Dll_Free(fakeHandle);
                            
                            // Try EncDns for negated type passthrough queries
                            int encdns_result = DNS_DoHBuildWSALookup(lpqsRestrictions, lphLookup);
                            if (encdns_result == NO_ERROR) {
                                Dll_Free(path_lwr);
                                return NO_ERROR;
                            }
                            
                            // EncDns failed or disabled
                            Dll_Free(path_lwr);
                            if (EncryptedDns_IsEnabled()) {
                                // EncDns is enabled but failed - return error
                                return SOCKET_ERROR;
                            }
                            // EncDns disabled - passthrough to real DNS
                            return __sys_WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
                        }
                        
                        pLookup->pEntries = pEntries;
                    }
                } else {
                    pLookup->NoMore = TRUE;
                }
            }

            // pEntries already extracted above - determine if blocked
            BOOLEAN is_blocked = (pEntries == NULL);
            
            WSA_LogIntercepted(lpqsRestrictions->lpszServiceInstanceName,
                lpqsRestrictions->lpServiceClassId,
                lpqsRestrictions->dwNameSpace,
                fakeHandle,
                is_blocked,
                pEntries,
                FALSE,   // is_encdns = FALSE (filter-based)
                ENCRYPTED_DNS_MODE_AUTO);

            Dll_Free(path_lwr);
            return NO_ERROR;
        }

        Dll_Free(path_lwr);
    }

try_encdns_passthrough:
    // If EncDns is enabled, try EncDns for all passthrough queries (non-matching or no-cert)
    // This ensures all DNS traffic goes through secure channel when EncryptedDnsServer is configured
    if (lpqsRestrictions && lpqsRestrictions->lpszServiceInstanceName) {
        int encdns_result = DNS_DoHBuildWSALookup(lpqsRestrictions, lphLookup);
        if (encdns_result == NO_ERROR) {
            return NO_ERROR;
        }
        // EncDns failed or disabled - if EncDns is enabled, return error (no fallback)
        if (EncryptedDns_IsEnabled()) {
            return SOCKET_ERROR;
        }
    }

    // EncDns disabled - use system DNS
use_system_dns:
    int ret = __sys_WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);

    if (lpqsRestrictions && ret == NO_ERROR && lphLookup && *lphLookup) {
        // Determine query type for logging and storage
        WORD queryType = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId) ? DNS_TYPE_AAAA : DNS_TYPE_A;
        
        // Store query type for passthrough queries so WSALookupServiceNextW can log correctly
        WSA_LOOKUP* pLookup = WSA_GetLookup(*lphLookup, TRUE);
        if (pLookup) {
            pLookup->QueryType = queryType;
            pLookup->Filtered = FALSE;  // Mark as passthrough

            if (lpqsRestrictions->lpServiceClassId) {
                pLookup->ServiceClassId = Dll_Alloc(sizeof(GUID));
                if (pLookup->ServiceClassId) {
                    memcpy(pLookup->ServiceClassId, lpqsRestrictions->lpServiceClassId, sizeof(GUID));
                }
            }
        }
        
        WSA_LogPassthrough(
            lpqsRestrictions->lpszServiceInstanceName,
            lpqsRestrictions->lpServiceClassId,
            lpqsRestrictions->dwNameSpace,
            *lphLookup,
            ret == SOCKET_ERROR ? GetLastError() : 0,
            queryType);
    } else if (lpqsRestrictions && ret == SOCKET_ERROR) {
        // Log errors even when we don't have a handle
        WORD queryType = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId) ? DNS_TYPE_AAAA : DNS_TYPE_A;
        WSA_LogPassthrough(
            lpqsRestrictions->lpszServiceInstanceName,
            lpqsRestrictions->lpServiceClassId,
            lpqsRestrictions->dwNameSpace,
            NULL,
            GetLastError(),
            queryType);
    }

    return ret;
}


//---------------------------------------------------------------------------
// WSA_WSALookupServiceNextW
//---------------------------------------------------------------------------

static void WSA_ApplyLookupEntriesToQuerySet(WSA_LOOKUP* pLookup, LPWSAQUERYSETW lpqsResults)
{
    const WCHAR* rebindDomain = pLookup->DomainName ? pLookup->DomainName : (lpqsResults ? lpqsResults->lpszServiceInstanceName : NULL);
    BOOLEAN rebindEnabled = (rebindDomain ? DNS_Rebind_IsEnabledForDomain(rebindDomain) : FALSE);

    WCHAR filtered_msg[512];
    filtered_msg[0] = L'\0';

    //
    // This is a bit a simplified implementation, it assumes that all results are always of the same time
    // else it may truncate it early, also it can't return more results the have been found.
    //

    if (lpqsResults->dwNumberOfCsAddrs > 0) {

        IP_ENTRY* entry = (IP_ENTRY*)List_Head(pLookup->pEntries);

        for (DWORD i = 0; i < lpqsResults->dwNumberOfCsAddrs; i++) {

            USHORT af = lpqsResults->lpcsaBuffer[i].RemoteAddr.lpSockaddr->sa_family;
            for (; entry && entry->Type != af; entry = (IP_ENTRY*)List_Next(entry)); // skip to an entry of the right type
            if (!entry) { // no more entries clear remaining results
                lpqsResults->dwNumberOfCsAddrs = i;
                break;
            }

            if (af == AF_INET6)
            {
                SOCKADDR_IN6_LH* sa6 = (SOCKADDR_IN6_LH*)lpqsResults->lpcsaBuffer[i].RemoteAddr.lpSockaddr;
                if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(rebindDomain, &entry->IP, af)) {
                    DNS_Rebind_AppendFilteredIpMsg(
                        filtered_msg,
                        (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                        AF_INET6,
                        &entry->IP);
                    memset(sa6->sin6_addr.u.Byte, 0, 16);
                } else
                    memcpy(sa6->sin6_addr.u.Byte, entry->IP.Data, 16);
            }
            else if (af == AF_INET)
            {
                SOCKADDR_IN* sa4 = (SOCKADDR_IN*)lpqsResults->lpcsaBuffer[i].RemoteAddr.lpSockaddr;
                if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(rebindDomain, &entry->IP, af)) {
                    DNS_Rebind_AppendFilteredIpMsg(
                        filtered_msg,
                        (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                        AF_INET,
                        &entry->IP);
                    sa4->sin_addr.S_un.S_addr = 0;
                } else
                    sa4->sin_addr.S_un.S_addr = entry->IP.Data32[3];
            }

            entry = (IP_ENTRY*)List_Next(entry);
        }
    }

    if (lpqsResults->lpBlob != NULL) {

        IP_ENTRY* entry = (IP_ENTRY*)List_Head(pLookup->pEntries);

        HOSTENT* hp = (HOSTENT*)lpqsResults->lpBlob->pBlobData;
        if (hp->h_addrtype == AF_INET6 || hp->h_addrtype == AF_INET) {

            // Convert relative pointer to absolute using ABS_PTR helper
            // HOSTENT uses relative offsets (not absolute pointers) in BLOB format
            // NOTE: Windows BLOB spec requires relative offsets, but some providers may violate this
            // Extract offset from pointer-typed field (stored as offset value, not real pointer)
            uintptr_t addrListOffset = GET_REL_FROM_PTR(hp->h_addr_list);
            PCHAR* addrArray = (PCHAR*)ABS_PTR(hp, addrListOffset);

            for (PCHAR* Addr = addrArray; *Addr; Addr++) {

                for (; entry && entry->Type != hp->h_addrtype; entry = (IP_ENTRY*)List_Next(entry)); // skip to an entry of the right type
                if (!entry) { // no more entries, clear remaining results
                    *Addr = 0;
                    break;  // No point continuing - all remaining addresses will be NULL
                }

                // Convert relative offset to absolute pointer (extract offset, then convert)
                uintptr_t ipOffset = GET_REL_FROM_PTR(*Addr);
                PCHAR ptr = (PCHAR)ABS_PTR(hp, ipOffset);
                if (hp->h_addrtype == AF_INET6) {
                    if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(rebindDomain, &entry->IP, hp->h_addrtype)) {
                        DNS_Rebind_AppendFilteredIpMsg(
                            filtered_msg,
                            (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                            AF_INET6,
                            &entry->IP);
                        memset(ptr, 0, 16);
                    } else
                        memcpy(ptr, entry->IP.Data, 16);
                }
                else if (hp->h_addrtype == AF_INET) {
                    if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(rebindDomain, &entry->IP, hp->h_addrtype)) {
                        DNS_Rebind_AppendFilteredIpMsg(
                            filtered_msg,
                            (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                            AF_INET,
                            &entry->IP);
                        *(DWORD*)ptr = 0;
                    } else
                        *(DWORD*)ptr = entry->IP.Data32[3];
                }

                entry = (IP_ENTRY*)List_Next(entry);
            }
        }
    }

    DNS_LogRebindFilteredIps(rebindDomain, filtered_msg);
    pLookup->NoMore = TRUE;
}

static void WSA_LogPassthroughNextWResult(WSA_LOOKUP* pLookup, LPWSAQUERYSETW lpqsResults)
{
    USHORT query_type;
    if (pLookup) {
        query_type = pLookup->QueryType;
    } else {
        query_type = WSA_IsIPv6Query(lpqsResults->lpServiceClassId) ? DNS_TYPE_AAAA : DNS_TYPE_A;
    }

    DWORD ns = pLookup ? pLookup->Namespace : lpqsResults->dwNameSpace;

    // Log CSADDR_INFO results (includes filtering)
    DNS_LogWSAPassthroughResult(lpqsResults->lpszServiceInstanceName, ns, query_type, lpqsResults);

    // Also process HOSTENT blob if available (CSADDR_INFO and HOSTENT may contain different data)
    if (lpqsResults->lpBlob != NULL) {
        const GUID* hostentClassId = lpqsResults->lpServiceClassId;
        if (!hostentClassId && pLookup && pLookup->ServiceClassId) {
            hostentClassId = pLookup->ServiceClassId;
        }

        DNS_LogWSAPassthroughHostentBlob(lpqsResults->lpszServiceInstanceName, ns,
            query_type, hostentClassId, lpqsResults->lpBlob);
    }
}


_FX int WSA_WSALookupServiceNextW(
    HANDLE          hLookup,
    DWORD           dwControlFlags,
    LPDWORD         lpdwBufferLength,
    LPWSAQUERYSETW  lpqsResults)
{
    WSA_LOOKUP* pLookup = NULL;

    if (DNS_FilterEnabled) {
        pLookup = WSA_GetLookup(hLookup, FALSE);

        if (pLookup && pLookup->Filtered) {
            // Debug: Log entry to WSALookupServiceNextW
            DNS_LogWSALookupCall(hLookup, lpdwBufferLength ? *lpdwBufferLength : 0, 
                                 pLookup->NoMore, pLookup->pEntries);
            
            if (pLookup->NoMore || !pLookup->pEntries) {
                SetLastError(WSA_E_NO_MORE);
                return SOCKET_ERROR;
            }

            if (WSA_FillResponseStructure(pLookup, lpqsResults, lpdwBufferLength)) {
                pLookup->NoMore = TRUE;

                // Verbose debug logging only
                DNS_LogWSADebugResponse(pLookup->DomainName, lpqsResults->dwNameSpace,
                    WSA_IsIPv6Query(pLookup->ServiceClassId), hLookup,
                    lpqsResults->dwNumberOfCsAddrs,
                    lpqsResults->lpBlob ? lpqsResults->lpBlob->cbSize : 0,
                    lpqsResults->lpcsaBuffer, lpqsResults->dwNumberOfCsAddrs);

                return NO_ERROR;
            }
            else {
                // GetLastError already set in WSA_FillResponseStructure
                DWORD err = GetLastError();
                DNS_LogWSAFillFailure(hLookup, err, lpdwBufferLength ? *lpdwBufferLength : 0);
                return SOCKET_ERROR;
            }
        }

        if (pLookup && pLookup->NoMore) {

            SetLastError(WSA_E_NO_MORE);
            return SOCKET_ERROR;
        }
    }

    int ret = __sys_WSALookupServiceNextW(hLookup, dwControlFlags, lpdwBufferLength, lpqsResults);

    // Even when passthrough is used (no EncryptedDnsServer), apply DNS rebind protection
    // by sanitizing the returned addresses for enabled domains.
    if (ret == NO_ERROR && lpqsResults) {
        const WCHAR* domain = lpqsResults->lpszServiceInstanceName ? lpqsResults->lpszServiceInstanceName : lpqsResults->lpszQueryString;
        if (domain)
            DNS_Rebind_SanitizeWSAQuerySetW(domain, lpqsResults);
    }

    if (ret == NO_ERROR && pLookup && pLookup->pEntries && lpqsResults) {
        WSA_ApplyLookupEntriesToQuerySet(pLookup, lpqsResults);
    }

    if (ret == NO_ERROR && lpqsResults && DNS_TraceFlag) {
        WSA_LogPassthroughNextWResult(pLookup, lpqsResults);
    }

    return ret;
}


//---------------------------------------------------------------------------
// WSA_WSALookupServiceEnd
//---------------------------------------------------------------------------


_FX int WSA_WSALookupServiceEnd(HANDLE hLookup)
{
    if (DNS_FilterEnabled && WSA_LookupMap_Initialized) {
        WSA_LOOKUP* pLookup = WSA_GetLookup(hLookup, FALSE);

        if (pLookup && pLookup->Filtered) {
            if (pLookup->DomainName)
                Dll_Free(pLookup->DomainName);

            if (pLookup->ServiceClassId)
                Dll_Free(pLookup->ServiceClassId);

            EnterCriticalSection(&WSA_LookupMap_CritSec);
            map_remove(&WSA_LookupMap, hLookup);
            LeaveCriticalSection(&WSA_LookupMap_CritSec);

            Dll_Free(hLookup);

            DNS_LogWSADebugRequestEnd(hLookup, TRUE);

            return NO_ERROR;
        }

        if (pLookup) {
            if (pLookup->DomainName)
                Dll_Free(pLookup->DomainName);
            if (pLookup->ServiceClassId)
                Dll_Free(pLookup->ServiceClassId);
        }

        EnterCriticalSection(&WSA_LookupMap_CritSec);
        map_remove(&WSA_LookupMap, hLookup);
        LeaveCriticalSection(&WSA_LookupMap_CritSec);
    }

    DNS_LogWSADebugRequestEnd(hLookup, FALSE);

    return __sys_WSALookupServiceEnd(hLookup);
}


//---------------------------------------------------------------------------
// DnsApi Implementation (dnsapi.dll)
//---------------------------------------------------------------------------

static BOOLEAN DNSAPI_FilterDnsQueryExForName(
    const WCHAR*                     pszName,
    WORD                             wType,
    ULONG64                          queryOptions,
    PDNS_QUERY_RESULT                pQueryResults,
    PDNS_QUERY_CANCEL                pCancelHandle,
    PDNS_QUERY_COMPLETION_ROUTINE    pCompletionCallback,
    PVOID                            pCompletionContext,
    const WCHAR*                     sourceTag,
    DNS_CHARSET                      CharSet,
    DNSAPI_EX_FILTER_RESULT*         pOutcome)
{
    if (!DNS_FilterEnabled || !pszName || !pQueryResults)
        return FALSE;

    size_t path_len = wcslen(pszName);
    if (path_len == 0)
        return FALSE;

    WCHAR* path_lwr = (WCHAR*)Dll_AllocTemp((path_len + 4) * sizeof(WCHAR));
    if (!path_lwr)
        return FALSE;

    wmemcpy(path_lwr, pszName, path_len);
    path_lwr[path_len] = L'\0';
    _wcslwr(path_lwr);

    if (DNS_IsExcluded(path_lwr)) {
        DNS_LogDebugExclusionFromQueryEx(sourceTag, path_lwr);
        Dll_Free(path_lwr);
        return FALSE;
    }

    PATTERN* found = NULL;
    BOOLEAN domainMatched = (DNS_DomainMatchPatternList(path_lwr, path_len, &DNS_FilterList, &found) > 0);
    
    // When EncryptedDnsServer is enabled and query type is unsupported (not A/AAAA),
    // let encrypted DNS handle it regardless of whether domain matches filter
    if (!domainMatched && EncryptedDns_IsEnabled() && !DNS_CanSynthesizeResponse(wType)) {
        // Domain doesn't match filter, but encrypted DNS should handle unsupported types
        if (pOutcome) {
            pOutcome->PassthroughLogged = TRUE;
            pOutcome->PassthroughReason = DNS_PASSTHROUGH_UNSUPPORTED_TYPE;
        }
        Dll_Free(path_lwr);
        return FALSE;  // Let encrypted DNS handle this query
    }
    
    if (!domainMatched) {
        Dll_Free(path_lwr);
        return FALSE;
    }

    PVOID* aux = Pattern_Aux(found);
    if (!aux || !*aux) {
        Dll_Free(path_lwr);
        return FALSE;
    }

    // Certificate required for actual filtering (interception/blocking)
    extern BOOLEAN DNS_HasValidCertificate;
    if (!DNS_HasValidCertificate) {
        // Domain matches filter but no cert - passthrough (caller will log with IPs)
        if (pOutcome) {
            pOutcome->PassthroughLogged = TRUE;  // Signal caller to skip redundant logging
            pOutcome->PassthroughReason = DNS_PASSTHROUGH_NO_CERT;
        }
        Dll_Free(path_lwr);
        return FALSE;
    }

    LIST* pEntries = NULL;
    DNS_TYPE_FILTER* type_filter = NULL;
    DNS_GetFilterRuleData(aux, pszName, &pEntries, &type_filter);

    // Block mode (no IPs) should block ALL query types
    if (!pEntries) {
        // In block mode, block everything regardless of type filter
        // (Don't check DNS_IsTypeInFilterList - block all types)
    } else {
        // Filter mode (with IPs) - check if this type should be filtered
        DNS_PASSTHROUGH_REASON typeReason = DNS_PASSTHROUGH_NONE;
        BOOLEAN should_filter = DNS_IsTypeInFilterListEx(type_filter, wType, &typeReason);
        
        if (!should_filter) {
            // Type not in filter list or negated - passthrough to real DNS
            // Caller will log the final result with IPs (suppression handles dedup)
            if (pOutcome) {
                pOutcome->PassthroughLogged = TRUE;  // Signal caller to skip redundant logging
                pOutcome->PassthroughReason = typeReason;
            }
            Dll_Free(path_lwr);
            return FALSE;
        }
    }

    // Type is in filter list (or block mode) - check if we can synthesize response or should block
    PDNSAPI_DNS_RECORD pRecords = NULL;
    DNS_STATUS status = 0;

    if (pEntries && DNS_CanSynthesizeResponse(wType)) {
        // Filter mode with supported type (A/AAAA): build response
        pRecords = DNSAPI_BuildDnsRecordList(pszName, wType, pEntries, CharSet, NULL);
        // If no records built (e.g., AAAA query but only IPv4 available),
        // return NOERROR + NODATA (domain exists, no records of this type)
        // status stays 0 (NOERROR), pRecords stays NULL (NODATA)
    } else if (!pEntries) {
        // Block mode: return NXDOMAIN (domain doesn't exist)
        status = DNS_ERROR_RCODE_NAME_ERROR;
    } else {
        // Filter mode but unsupported type (MX/CNAME/TXT/etc.)
        // No encrypted DNS: Domain exists (we're filtering it), return NOERROR + NODATA (RFC 2308)
        status = 0;  // DNS_ERROR_RCODE = 0 = NOERROR, pRecords = NULL = NODATA
    }

    if (pQueryResults->Version == 0)
        pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
    pQueryResults->QueryOptions = queryOptions;
    pQueryResults->pQueryRecords = pRecords;
    pQueryResults->Reserved = NULL;
    pQueryResults->QueryStatus = status;

    if (pCancelHandle)
        ZeroMemory(pCancelHandle, sizeof(DNS_QUERY_CANCEL));

    // Log the result
    if (status == 0 && pRecords) {
        WCHAR prefix[128];
        Sbie_snwprintf(prefix, 128, L"%s Intercepted", sourceTag);
        DNS_LogDnsRecords(prefix, pszName, wType, pRecords, NULL, FALSE);
    }
    else if (status == 0 && !pRecords) {
        // NOERROR + NODATA (unsupported type in intercept mode)
        WCHAR prefix[128];
        Sbie_snwprintf(prefix, 128, L"%s Intercepted", sourceTag);
        DNS_LogInterceptedNoData(prefix, pszName, wType, L"No records for this type (NODATA)");
    }
    else {
        // NXDOMAIN (block mode)
        WCHAR prefix[128];
        Sbie_snwprintf(prefix, 128, L"%s Blocked", sourceTag);
        DNS_LogBlocked(prefix, pszName, wType, L"Domain blocked (NXDOMAIN)");
    }

    if (pOutcome) {
        pOutcome->Status = status;
        pOutcome->IsAsync = (pCompletionCallback != NULL);
    }

    if (pCompletionCallback)
        pCompletionCallback(pQueryResults, pCompletionContext);

    Dll_Free(path_lwr);
    return TRUE;
}

//---------------------------------------------------------------------------
// DNS_GetBlockedTag
//
// Helper to convert "X Intercepted" tag to "X Blocked" for consistent logging
//---------------------------------------------------------------------------

static const WCHAR* DNS_GetBlockedTag(const WCHAR* sourceTag, WCHAR* buffer, size_t bufferSize)
{
    const WCHAR* interceptedPos = wcsstr(sourceTag, L" Intercepted");
    if (interceptedPos) {
        size_t baseLen = interceptedPos - sourceTag;
        if (baseLen < bufferSize - 10) {  // Leave room for " Blocked" + null
            wmemcpy(buffer, sourceTag, baseLen);
            wcscpy(buffer + baseLen, L" Blocked");
            return buffer;
        }
    }
    return sourceTag;  // Fallback to original tag
}

//---------------------------------------------------------------------------
// DNS_LogDnsQueryResult
//
// Common logging for DnsQuery passthrough results - eliminates duplication
// Logs query result status and IP addresses (if successful)
// Note: Status 9501 (DNS_INFO_NO_RECORDS) is normal - means no records of this type exist
//---------------------------------------------------------------------------
// DNSAPI_FilterDnsQuery
//
// Common filtering logic for DnsQuery_W/A/UTF8 - eliminates code duplication
// Returns TRUE if query was intercepted (filtered/blocked), FALSE to passthrough
//---------------------------------------------------------------------------

static BOOLEAN DNSAPI_FilterDnsQuery(
    const WCHAR*            wName,
    WORD                    wType,
    LIST*                   pEntries,
    DNS_TYPE_FILTER*        type_filter,
    DNS_CHARSET             CharSet,
    const WCHAR*            sourceTag,
    PDNSAPI_DNS_RECORD*     ppQueryResults,
    DNS_STATUS*             pStatus,
    BOOLEAN*                pPassthroughLogged,     // OUT: TRUE if passthrough was already logged
    DNS_PASSTHROUGH_REASON* pPassthroughReason)     // OUT: Reason for passthrough
{
    // Initialize output flags
    if (pPassthroughLogged)
        *pPassthroughLogged = FALSE;
    if (pPassthroughReason)
        *pPassthroughReason = DNS_PASSTHROUGH_NONE;

    // Block mode (no IPs) should block ALL query types
    if (!pEntries) {
        WCHAR blockTag[128];
        DNS_LogBlocked(DNS_GetBlockedTag(sourceTag, blockTag, ARRAYSIZE(blockTag)), 
                       wName, wType, L"Domain blocked (NXDOMAIN)");
        *ppQueryResults = NULL;  // CRITICAL: Must set to NULL to prevent caller using garbage pointer
        *pStatus = DNS_ERROR_RCODE_NAME_ERROR;
        return TRUE;
    }

    // Filter mode (with IPs) - check if this type should be filtered
    DNS_PASSTHROUGH_REASON typeReason = DNS_PASSTHROUGH_NONE;
    BOOLEAN should_filter = DNS_IsTypeInFilterListEx(type_filter, wType, &typeReason);

    if (!should_filter) {
        // Type not in filter list or negated - passthrough to real DNS
        if (pPassthroughReason)
            *pPassthroughReason = typeReason;
        return FALSE;
    }

    // Type is in filter list - synthesize response or return NOERROR+NODATA for unsupported types.
    PDNSAPI_DNS_RECORD pRecords = NULL;
    DNS_STATUS status = 0;

    if (DNS_CanSynthesizeResponse(wType)) {
        pRecords = DNSAPI_BuildDnsRecordList(wName, wType, pEntries, CharSet, NULL);
        // If no records built (e.g. AAAA requested but only IPv4 available and mapping disabled),
        // keep status=NOERROR and return NODATA.
    } else {
        // Unsupported type (MX/CNAME/TXT/etc.) in intercept mode: NOERROR + NODATA.
        status = 0;
    }

    if (ppQueryResults)
        *ppQueryResults = pRecords;
    if (pStatus)
        *pStatus = status;

    // Log the result (intercepted path)
    if (status == 0 && pRecords) {
        DNS_LogDnsRecords(sourceTag, wName, wType, pRecords, NULL, FALSE);
    } else if (status == 0 && !pRecords) {
        DNS_LogInterceptedNoData(sourceTag, wName, wType, L"No records for this type (NODATA)");
    } else {
        WCHAR blockTag[128];
        DNS_LogBlocked(DNS_GetBlockedTag(sourceTag, blockTag, ARRAYSIZE(blockTag)),
                       wName, wType, L"Domain blocked (NXDOMAIN)");
    }

    return TRUE;
}

// The encrypted backend stores the wire RCODE even when the exchange succeeded.
static DNS_STATUS DNSAPI_EncryptedStatus(const DOH_RESULT* result)
{
    if (!result->Status)
        return ERROR_SUCCESS;
    if (result->Status >= DNS_RCODE_FORMERR && result->Status <= DNS_RCODE_NOTZONE)
        return DNS_ERROR_RESPONSE_CODES_BASE + result->Status;
    return DNS_ERROR_RCODE_SERVER_FAILURE;
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQuery_NarrowCommon
//
// Common logic for DnsQuery_A and DnsQuery_UTF8 hooks.
//---------------------------------------------------------------------------

static DNS_STATUS DNSAPI_DnsQuery_NarrowCommon(
    PCSTR                      pszName,
    WORD                       wType,
    DWORD                      Options,
    PVOID                      pExtra,
    PDNSAPI_DNS_RECORD*        ppQueryResults,
    PVOID*                     pReserved,
    UINT                       codePage,
    DNS_CHARSET                recordCharSet,
    const WCHAR*               apiName,
    const WCHAR*               tagPassthrough,
    const WCHAR*               tagIntercepted,
    DNSAPI_P_DnsQuery_NarrowSys sysQuery,
    BOOLEAN                    includeDebugLogs)
{
    DNS_PASSTHROUGH_REASON passthroughReason = DNS_PASSTHROUGH_NONE;
    BOOLEAN exclude_enc_passthrough = FALSE;

    // Filtering stage
    if (DNS_HasResolverRules() && pszName && sysQuery) {
        int nameLen = MultiByteToWideChar(codePage, 0, pszName, -1, NULL, 0);
        if (nameLen > 0 && nameLen < 512) {
            // Use Dll_Alloc (not Dll_AllocTemp) to match existing behavior
            WCHAR* wName = (WCHAR*)Dll_Alloc(nameLen * sizeof(WCHAR));
            if (wName) {
                MultiByteToWideChar(codePage, 0, pszName, -1, wName, nameLen);

                if (!DNS_IsValidQueryName(wName)) {
                    WCHAR blockTag[128];
                    DNS_LogBlocked(DNS_GetBlockedTag(tagIntercepted, blockTag, ARRAYSIZE(blockTag)),
                                   wName, wType, L"Invalid hostname");
                    if (ppQueryResults)
                        *ppQueryResults = NULL;
                    Dll_Free(wName);
                    return DNS_ERROR_RCODE_NAME_ERROR;
                }

                ULONG path_len = wcslen(wName);
                WCHAR* path_lwr = (WCHAR*)Dll_AllocTemp((path_len + 4) * sizeof(WCHAR));
                wmemcpy(path_lwr, wName, path_len);
                path_lwr[path_len] = L'\0';
                _wcslwr(path_lwr);

                {
                    DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
                    if (DNS_IsExcludedEx(path_lwr, &excludeMode)) {
                        DNS_LogExclusion(path_lwr);
                        Dll_Free(path_lwr);
                        if (excludeMode == DNS_EXCLUDE_RESOLVE_SYS) {
                            DNS_STATUS ex_status = sysQuery(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
                            DNS_LogDnsQueryResultWithReason(tagPassthrough, wName, wType,
                                                           ex_status, ppQueryResults, DNS_PASSTHROUGH_EXCLUDED);
                            Dll_Free(wName);
                            return ex_status;
                        }
                        Dll_Free(wName);
                        // Excluded from filtering but forced to EncDns for passthrough.
                        exclude_enc_passthrough = TRUE;
                        goto passthrough_narrow;
                    }
                }

                PATTERN* found = NULL;
                if (DNS_DomainMatchPatternList(path_lwr, path_len, &DNS_FilterList, &found) > 0) {
                    PVOID* aux = Pattern_Aux(found);
                    if (!aux || !*aux) {
                        Dll_Free(path_lwr);
                        Dll_Free(wName);
                        return sysQuery(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
                    }

                    // Certificate required for actual filtering (interception/blocking)
                    extern BOOLEAN DNS_HasValidCertificate;
                    if (!DNS_HasValidCertificate) {
                        DNS_STATUS status = sysQuery(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
                        DNS_LogDnsQueryResultWithReason(tagPassthrough, wName, wType,
                                                       status, ppQueryResults, DNS_PASSTHROUGH_NO_CERT);
                        Dll_Free(path_lwr);
                        Dll_Free(wName);
                        return status;
                    }

                    LIST* pEntries = NULL;
                    DNS_TYPE_FILTER* type_filter = NULL;
                    DNS_GetFilterRuleData(aux, wName, &pEntries, &type_filter);

                    DNS_STATUS status;
                    BOOLEAN passthroughLogged = FALSE;
                    if (DNSAPI_FilterDnsQuery(wName, wType, pEntries, type_filter, recordCharSet,
                                              tagIntercepted, ppQueryResults, &status,
                                              &passthroughLogged, &passthroughReason)) {
                        Dll_Free(path_lwr);
                        Dll_Free(wName);
                        return status;
                    }

                    // Not filtered by type - passthrough to real DNS (logged with IPs and reason below)
                }

                Dll_Free(path_lwr);
                Dll_Free(wName);
            }
        }
    }

passthrough_narrow:
    // Passthrough stage (EncDns or system DNS)
    if (EncryptedDns_IsEnabled() && pszName) {
        int nameLen = MultiByteToWideChar(codePage, 0, pszName, -1, NULL, 0);
        if (nameLen > 0 && nameLen < 512) {
            WCHAR* wName = (WCHAR*)Dll_AllocTemp(nameLen * sizeof(WCHAR));
            if (wName && MultiByteToWideChar(codePage, 0, pszName, -1, wName, nameLen)) {
                // For A/AAAA queries, perform actual EncDns lookup
                if (wType == DNS_TYPE_A || wType == DNS_TYPE_AAAA) {
                    BOOLEAN dnssec_requested = DNS_RequestWantsDnssec(Options);
                    DOH_RESULT encdns_result;
                    memset(&encdns_result, 0, sizeof(encdns_result));
                    BOOLEAN encdns_ok = FALSE;
                    LIST doh_list;
                    List_Init(&doh_list);

                    if (dnssec_requested && !DNS_IsIPAddress(wName)) {
                        encdns_ok = EncryptedDns_Query(wName, wType, TRUE, &encdns_result);
                    } else {
                        encdns_ok = DNS_TryDoHQuery(wName, wType, &doh_list, &encdns_result);
                    }

                    if (encdns_ok && !encdns_result.Status) {
                        if (!exclude_enc_passthrough) {
                            PDNS_RECORD pDnssecRecords = DNSAPI_TryExtractRawIfRequested(
                                wName, dnssec_requested,
                                encdns_result.RawResponse, encdns_result.RawResponseLen);
                            if (pDnssecRecords) {
                                WCHAR sourceTag[64];
                                if (apiName && wcscmp(apiName, L"DnsQuery_A") == 0) {
                                    Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s EncDns(%s)",
                                                   apiName, EncryptedDns_GetModeName(encdns_result.ProtocolUsed));
                                } else {
                                    DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                                }
                                DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                               DNS_RCODE_NOERROR, (PDNS_RECORDW*)&pDnssecRecords, passthroughReason);
                                DNS_FreeIPEntryList(&doh_list);
                                *ppQueryResults = (PDNSAPI_DNS_RECORD)pDnssecRecords;
                                Dll_Free(wName);
                                return DNS_RCODE_NOERROR;
                            }
                        }

                        if (List_Head(&doh_list) == NULL) {
                            for (int i = 0; i < encdns_result.AnswerCount; i++) {
                                IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                                if (entry) {
                                    entry->Type = encdns_result.Answers[i].Type;
                                    memcpy(&entry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
                                    List_Insert_After(&doh_list, NULL, entry);
                                }
                            }
                        }

                        PDNSAPI_DNS_RECORD pResult = DNSAPI_BuildDnsRecordList(wName, wType, &doh_list, recordCharSet, &encdns_result);
                        if (pResult) {
                            if (!exclude_enc_passthrough) {
                                DNS_Rebind_SanitizeDnsRecordList(wName, (PDNS_RECORD*)&pResult);
                            }
                            // Preserve existing per-API tag style:
                            // - DnsQuery_A: always includes mode in parentheses
                            // - DnsQuery_UTF8: uses DNS_FormatEncDnsSourceTag (AUTO may omit parens)
                            WCHAR sourceTag[64];
                            if (apiName && wcscmp(apiName, L"DnsQuery_A") == 0) {
                                Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s EncDns(%s)",
                                               apiName, EncryptedDns_GetModeName(encdns_result.ProtocolUsed));
                            } else {
                                DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                            }

                            DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                           DNS_RCODE_NOERROR, (PDNS_RECORDW*)&pResult, passthroughReason);
                            DNS_FreeIPEntryList(&doh_list);
                            *ppQueryResults = pResult;
                            return DNS_RCODE_NOERROR;
                        }

                        DNS_FreeIPEntryList(&doh_list);
                    }

                    DNS_STATUS failure = DNSAPI_EncryptedStatus(&encdns_result);
                    if (!failure)
                        failure = encdns_result.RawResponseLen && !encdns_result.AnswerCount
                            ? DNS_INFO_NO_RECORDS : DNS_ERROR_RCODE_NAME_ERROR;
                    {
                        WCHAR sourceTag[64];
                        DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                        DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                       failure, NULL, passthroughReason);
                    }
                    *ppQueryResults = NULL;
                    return failure;
                }

                // For non-A/AAAA queries (MX, TXT, SRV, etc.), query encrypted DNS and parse raw response
                DOH_RESULT encdns_result;
                BOOLEAN dnssec_requested = DNS_RequestWantsDnssec(Options);
                if (EncryptedDns_Query(wName, wType, dnssec_requested, &encdns_result)) {
                    if (includeDebugLogs && DNS_DebugFlag) {
                        DNS_LogDnsQueryEncDnsRawSummary(apiName, encdns_result.RawResponseLen,
                            encdns_result.Success, encdns_result.Status,
                            encdns_result.HasCname, encdns_result.CnameTarget);
                    }

                    if (!encdns_result.Status && encdns_result.RawResponseLen > 0 && __sys_DnsExtractRecordsFromMessage_W && encdns_result.Success) {
                        // DnsExtractRecordsFromMessage_W expects HOST byte order, but DoH/DoQ returns NETWORK byte order
                        DNS_FlipHeaderToHost(encdns_result.RawResponse, encdns_result.RawResponseLen);

                        PDNS_RECORD pRecords = NULL;
                        DNS_STATUS extractStatus = __sys_DnsExtractRecordsFromMessage_W(
                            (PDNS_MESSAGE_BUFFER)encdns_result.RawResponse,
                            (WORD)encdns_result.RawResponseLen,
                            &pRecords);

                        if (includeDebugLogs && DNS_DebugFlag) {
                            DNS_LogDnsQueryEncDnsExtractResult(apiName, extractStatus, pRecords);
                        }

                        if (extractStatus == 0 && pRecords) {
                            if (!exclude_enc_passthrough) {
                                DNS_Rebind_SanitizeDnsRecordList(wName, &pRecords);
                            }

                            WCHAR sourceTag[64];
                            if (apiName && wcscmp(apiName, L"DnsQuery_A") == 0) {
                                Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s EncDns(%s)",
                                               apiName, EncryptedDns_GetModeName(encdns_result.ProtocolUsed));
                            } else {
                                DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                            }
                            DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                           DNS_RCODE_NOERROR, (PDNS_RECORDW*)&pRecords, passthroughReason);
                            *ppQueryResults = (PDNSAPI_DNS_RECORD)pRecords;
                            return DNS_RCODE_NOERROR;
                        }

                        if (extractStatus == 0) {
                            if (includeDebugLogs && DNS_DebugFlag) {
                                DNS_LogDnsQueryEncDnsExtractNullRecords(apiName, wType);
                            }
                            {
                                WCHAR sourceTag[64];
                                DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                                DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                               DNS_INFO_NO_RECORDS, NULL, passthroughReason);
                            }
                            *ppQueryResults = NULL;
                            return DNS_INFO_NO_RECORDS;
                        }

                        if (includeDebugLogs && DNS_DebugFlag) {
                            DNS_LogDnsQueryEncDnsExtractFailed(apiName, extractStatus);
                        }

                        // Fallback: If extraction failed but we have CNAME data from EncDns parsing,
                        // manually build a CNAME record.
                        if (encdns_result.HasCname && encdns_result.CnameTarget[0] != L'\0' && wType == DNS_TYPE_CNAME) {
                            if (includeDebugLogs && DNS_DebugFlag) {
                                DNS_LogDnsQueryEncDnsCnameFallback(apiName, encdns_result.CnameOwner, encdns_result.CnameTarget);
                            }

                            LIST empty_list;
                            List_Init(&empty_list);
                            PDNSAPI_DNS_RECORD pCnameResult = DNSAPI_BuildDnsRecordList(wName, wType, &empty_list, recordCharSet, &encdns_result);
                            if (pCnameResult) {
                                WCHAR sourceTag[64];
                                if (apiName && wcscmp(apiName, L"DnsQuery_A") == 0) {
                                    Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s EncDns(%s)",
                                                   apiName, EncryptedDns_GetModeName(encdns_result.ProtocolUsed));
                                } else {
                                    DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                                }
                                DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                               DNS_RCODE_NOERROR, (PDNS_RECORDW*)&pCnameResult, passthroughReason);
                                *ppQueryResults = pCnameResult;
                                return DNS_RCODE_NOERROR;
                            }
                        }
                    }

                    DNS_STATUS returnStatus = encdns_result.Status ? DNSAPI_EncryptedStatus(&encdns_result) : DNS_INFO_NO_RECORDS;
                    {
                        WCHAR sourceTag[64];
                        DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), apiName, encdns_result.ProtocolUsed);
                        DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                       returnStatus, NULL, passthroughReason);
                    }
                    *ppQueryResults = NULL;
                    return returnStatus;
                }

                // Query failed - return NXDOMAIN
                {
                    WCHAR sourceTag[64];
                    Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s EncDns", apiName ? apiName : L"DnsQuery");
                    DNS_LogDnsQueryResultWithReason(sourceTag, wName, wType,
                                                   DNS_ERROR_RCODE_NAME_ERROR, NULL, passthroughReason);
                }
                *ppQueryResults = NULL;
                return DNS_ERROR_RCODE_NAME_ERROR;
            }
        }
    }

    // System DNS passthrough
    if (!sysQuery) {
        if (ppQueryResults)
            *ppQueryResults = NULL;
        return DNS_ERROR_RCODE_SERVER_FAILURE;
    }

    DNS_STATUS status = sysQuery(pszName, wType, Options, pExtra, ppQueryResults, pReserved);

    // Convert narrow domain to wide when needed (logging and/or DNS rebind enforcement)
    WCHAR* wName = NULL;
    if (pszName && (DNS_TraceFlag || (status == 0 && ppQueryResults && *ppQueryResults))) {
        int nameLen = MultiByteToWideChar(codePage, 0, pszName, -1, NULL, 0);
        if (nameLen > 0 && nameLen < 512) {
            wName = (WCHAR*)Dll_AllocTemp(nameLen * sizeof(WCHAR));
            if (!wName || !MultiByteToWideChar(codePage, 0, pszName, -1, wName, nameLen)) {
                wName = NULL;
            }
        }
    }

    if (status == 0 && wName && ppQueryResults && *ppQueryResults) {
        DNS_Rebind_SanitizeDnsRecordList(wName, (PDNS_RECORD*)ppQueryResults);
    }

    if (DNS_TraceFlag && wName) {
        DNS_LogDnsQueryResultWithReason(tagPassthrough, wName, wType,
                                       status, ppQueryResults, passthroughReason);
    }

    return status;
}

static DNS_STATUS DNSAPI_ExecuteDnsQueryWEncDnsPath(
    PCWSTR pszName,
    WORD wType,
    DWORD Options,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    DNS_PASSTHROUGH_REASON passthroughReason,
    BOOLEAN exclude_enc_passthrough)
{
    if (!ppQueryResults)
        return DNS_ERROR_RCODE_NAME_ERROR;

    if (wType == DNS_TYPE_A || wType == DNS_TYPE_AAAA) {
        BOOLEAN dnssec_requested = DNS_RequestWantsDnssec(Options);
        DOH_RESULT encdns_result;
        BOOLEAN encdns_ok = FALSE;
        LIST doh_list;
        List_Init(&doh_list);
        memset(&encdns_result, 0, sizeof(encdns_result));

        if (dnssec_requested && !DNS_IsIPAddress(pszName)) {
            encdns_ok = EncryptedDns_Query(pszName, wType, TRUE, &encdns_result);
        } else {
            encdns_ok = DNS_TryDoHQuery(pszName, wType, &doh_list, &encdns_result);
        }

        if (encdns_ok && !encdns_result.Status) {
            if (!exclude_enc_passthrough) {
                PDNS_RECORD pDnssecRecords = DNSAPI_TryExtractRawIfRequested(
                    pszName, dnssec_requested,
                    encdns_result.RawResponse, encdns_result.RawResponseLen);
                if (pDnssecRecords) {
                    DNS_LogDnsQueryWEncDnsResultWithReason(
                        pszName,
                        wType,
                        encdns_result.ProtocolUsed,
                        DNS_RCODE_NOERROR,
                        (PDNSAPI_DNS_RECORD)pDnssecRecords,
                        passthroughReason);
                    DNS_FreeIPEntryList(&doh_list);
                    *ppQueryResults = (PDNSAPI_DNS_RECORD)pDnssecRecords;
                    return DNS_RCODE_NOERROR;
                }
            }

            if (List_Head(&doh_list) == NULL) {
                for (int i = 0; i < encdns_result.AnswerCount; i++) {
                    IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                    if (entry) {
                        entry->Type = encdns_result.Answers[i].Type;
                        memcpy(&entry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
                        List_Insert_After(&doh_list, NULL, entry);
                    }
                }
            }

            PDNSAPI_DNS_RECORD pResult = DNSAPI_BuildDnsRecordList(pszName, wType, &doh_list, DnsCharSetUnicode, &encdns_result);
            if (pResult) {
                if (!exclude_enc_passthrough) {
                    DNS_Rebind_SanitizeDnsRecordList(pszName, (PDNS_RECORD*)&pResult);
                }

                DNS_LogDnsQueryWEncDnsResultWithReason(
                    pszName,
                    wType,
                    encdns_result.ProtocolUsed,
                    DNS_RCODE_NOERROR,
                    pResult,
                    passthroughReason);
                DNS_FreeIPEntryList(&doh_list);
                *ppQueryResults = pResult;
                return DNS_RCODE_NOERROR;
            }

            DNS_FreeIPEntryList(&doh_list);
        }

        DNS_STATUS failure = DNSAPI_EncryptedStatus(&encdns_result);
        if (!failure)
            failure = encdns_result.RawResponseLen && !encdns_result.AnswerCount
                ? DNS_INFO_NO_RECORDS : DNS_ERROR_RCODE_NAME_ERROR;
        DNS_LogDnsQueryWEncDnsResultWithReason(
            pszName,
            wType,
            encdns_result.ProtocolUsed,
            failure,
            NULL,
            passthroughReason);
        *ppQueryResults = NULL;
        return failure;
    }

    DOH_RESULT encdns_result;
    BOOLEAN dnssec_requested = DNS_RequestWantsDnssec(Options);
    if (EncryptedDns_Query(pszName, wType, dnssec_requested, &encdns_result)) {
        DNS_LogDnsQueryWEncDnsRawSummary(encdns_result.RawResponseLen, encdns_result.Success,
            encdns_result.Status, encdns_result.HasCname, encdns_result.CnameTarget);

        if (!encdns_result.Status && encdns_result.RawResponseLen > 0 && __sys_DnsExtractRecordsFromMessage_W && encdns_result.Success) {
            DNS_FlipHeaderToHost(encdns_result.RawResponse, encdns_result.RawResponseLen);

            PDNS_RECORD pRecords = NULL;
            DNS_STATUS extractStatus = __sys_DnsExtractRecordsFromMessage_W(
                (PDNS_MESSAGE_BUFFER)encdns_result.RawResponse,
                (WORD)encdns_result.RawResponseLen,
                &pRecords);

            DNS_LogDnsQueryWEncDnsExtractResult(extractStatus, pRecords);

            if (extractStatus == 0 && pRecords) {
                if (!exclude_enc_passthrough) {
                    DNS_Rebind_SanitizeDnsRecordList(pszName, &pRecords);
                }

                DNS_LogDnsQueryWEncDnsResultWithReason(
                    pszName,
                    wType,
                    encdns_result.ProtocolUsed,
                    DNS_RCODE_NOERROR,
                    (PDNSAPI_DNS_RECORD)pRecords,
                    passthroughReason);
                *ppQueryResults = (PDNSAPI_DNS_RECORD)pRecords;
                return DNS_RCODE_NOERROR;
            }

            if (extractStatus == 0) {
                DNS_LogDnsQueryWEncDnsExtractNullRecords(wType);

                DNS_LogDnsQueryWEncDnsResultWithReason(
                    pszName,
                    wType,
                    encdns_result.ProtocolUsed,
                    DNS_INFO_NO_RECORDS,
                    NULL,
                    passthroughReason);
                *ppQueryResults = NULL;
                return DNS_INFO_NO_RECORDS;
            }

            DNS_LogDnsQueryWEncDnsExtractFailed(extractStatus);

            if (encdns_result.HasCname && encdns_result.CnameTarget[0] != L'\0' && wType == DNS_TYPE_CNAME) {
                DNS_LogDnsQueryWEncDnsCnameFallback(encdns_result.CnameOwner, encdns_result.CnameTarget);

                LIST empty_list;
                List_Init(&empty_list);
                PDNSAPI_DNS_RECORD pCnameResult = DNSAPI_BuildDnsRecordList(pszName, wType, &empty_list, DnsCharSetUnicode, &encdns_result);
                if (pCnameResult) {
                    DNS_LogDnsQueryWEncDnsResultWithReason(
                        pszName,
                        wType,
                        encdns_result.ProtocolUsed,
                        DNS_RCODE_NOERROR,
                        pCnameResult,
                        passthroughReason);
                    *ppQueryResults = pCnameResult;
                    return DNS_RCODE_NOERROR;
                }
            }
        }

        DNS_STATUS returnStatus = encdns_result.Status ? DNSAPI_EncryptedStatus(&encdns_result) : DNS_INFO_NO_RECORDS;
        DNS_LogDnsQueryWEncDnsResultWithReason(
            pszName,
            wType,
            encdns_result.ProtocolUsed,
            returnStatus,
            NULL,
            passthroughReason);
        *ppQueryResults = NULL;
        return returnStatus;
    }

    DNS_LogDnsQueryResultWithReason(L"DnsQuery_W EncDns", pszName, wType,
                                   DNS_ERROR_RCODE_NAME_ERROR, NULL, passthroughReason);
    *ppQueryResults = NULL;
    return DNS_ERROR_RCODE_NAME_ERROR;
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQuery_W
//
// Hook for DnsQuery_W - filters DNS queries using the same rules as
// WSALookupService but returns DNS_RECORD linked list format.
//---------------------------------------------------------------------------

_FX DNS_STATUS WINAPI DNSAPI_DnsQuery_W(
    PCWSTR          pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved)
{
    // Filter or block based on configuration
    DNS_PASSTHROUGH_REASON passthroughReason = DNS_PASSTHROUGH_NONE;
    BOOLEAN exclude_enc_passthrough = FALSE;
    
    if (DNS_HasResolverRules() && pszName) {
        if (!DNS_IsValidQueryName(pszName)) {
            if (ppQueryResults)
                *ppQueryResults = NULL;
            DNS_LogBlocked(L"DnsQuery_W Blocked", pszName, wType, L"Invalid hostname");
            return DNS_ERROR_RCODE_NAME_ERROR;
        }

        ULONG path_len = wcslen(pszName);
        WCHAR* path_lwr = (WCHAR*)Dll_AllocTemp((path_len + 4) * sizeof(WCHAR));
        wmemcpy(path_lwr, pszName, path_len);
        path_lwr[path_len] = L'\0';
        _wcslwr(path_lwr);

        {
            DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
            if (DNS_IsExcludedEx(path_lwr, &excludeMode)) {
                DNS_LogExclusion(path_lwr);
                Dll_Free(path_lwr);
                if (excludeMode == DNS_EXCLUDE_RESOLVE_SYS) {
                    DNS_STATUS ex_status = __sys_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
                    DNS_LogDnsQueryResultWithReason(L"DnsQuery_W Passthrough", pszName, wType,
                                                   ex_status, ppQueryResults, DNS_PASSTHROUGH_EXCLUDED);
                    return ex_status;
                }
                // Excluded from filtering but forced to EncDns for passthrough.
                exclude_enc_passthrough = TRUE;
                goto passthrough_dnsquery_w;
            }
        }

        PATTERN* found = NULL;
        if (DNS_DomainMatchPatternList(path_lwr, path_len, &DNS_FilterList, &found) > 0) {
            PVOID* aux = Pattern_Aux(found);
            if (!aux || !*aux) {
                // Pattern matched but no aux data (config issue) - passthrough
                // Fall through to passthrough path which logs with IPs
            } else {
                // Certificate required for actual filtering (interception/blocking)
                extern BOOLEAN DNS_HasValidCertificate;
                if (!DNS_HasValidCertificate) {
                    // Domain matches filter but no cert - call real DNS and log result with IPs
                    Dll_Free(path_lwr);
                    DNS_STATUS status = __sys_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
                    if (status == 0 && ppQueryResults && *ppQueryResults) {
                        DNS_Rebind_SanitizeDnsRecordList(pszName, (PDNS_RECORD*)ppQueryResults);
                    }
                    DNS_LogDnsQueryResultWithReason(L"DnsQuery_W Passthrough", pszName, wType, 
                                                   status, ppQueryResults, DNS_PASSTHROUGH_NO_CERT);
                    return status;
                }

                LIST* pEntries = NULL;
                DNS_TYPE_FILTER* type_filter = NULL;
                DNS_GetFilterRuleData(aux, pszName, &pEntries, &type_filter);

                DNS_STATUS status;
                BOOLEAN passthroughLogged = FALSE;
                if (DNSAPI_FilterDnsQuery(pszName, wType, pEntries, type_filter, DnsCharSetUnicode,
                                          L"DnsQuery_W Intercepted", ppQueryResults, &status, 
                                          &passthroughLogged, &passthroughReason)) {
                    Dll_Free(path_lwr);
                    return status;
                }

                // Not filtered by type - passthrough to real DNS (logged with IPs and reason below)
            }
        }

        Dll_Free(path_lwr);
    }

passthrough_dnsquery_w:
    // Call original DnsQuery_W (or use EncDns exclusively if enabled)
    DNS_STATUS status;
    
    // Try encrypted DNS for all passthrough queries when enabled
    // When encrypted DNS is enabled, we should ONLY use it - no fallback to system DNS
    if (EncryptedDns_IsEnabled() && pszName) {
        return DNSAPI_ExecuteDnsQueryWEncDnsPath(
            pszName,
            wType,
            Options,
            ppQueryResults,
            passthroughReason,
            exclude_enc_passthrough);
    }
    
    // EncDns disabled - use system DNS and apply rebind protection
    {
        status = __sys_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);

        if (status == 0 && ppQueryResults && *ppQueryResults) {
            DNS_Rebind_SanitizeDnsRecordList(pszName, (PDNS_RECORD*)ppQueryResults);
        }

        DNS_LogDnsQueryResultWithReason(L"DnsQuery_W Passthrough", pszName, wType,
            status, ppQueryResults, passthroughReason);

        return status;
    }

    // Unreachable fallback
    return DNS_ERROR_RCODE_NAME_ERROR;
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQuery_A
//
// Hook for DnsQuery_A (ANSI version) - converts to wide and calls DnsQuery_W hook
//---------------------------------------------------------------------------

_FX DNS_STATUS WINAPI DNSAPI_DnsQuery_A(
    PCSTR           pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved)
{
    return DNSAPI_DnsQuery_NarrowCommon(
        pszName,
        wType,
        Options,
        pExtra,
        ppQueryResults,
        pReserved,
        CP_ACP,
        DnsCharSetAnsi,
        L"DnsQuery_A",
        L"DnsQuery_A Passthrough",
        L"DnsQuery_A Intercepted",
        (DNSAPI_P_DnsQuery_NarrowSys)__sys_DnsQuery_A,
        TRUE);
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQuery_UTF8
//
// Hook for DnsQuery_UTF8 - same logic as ANSI version but UTF-8 encoded input
//---------------------------------------------------------------------------

_FX DNS_STATUS WINAPI DNSAPI_DnsQuery_UTF8(
    PCSTR           pszName,
    WORD            wType,
    DWORD           Options,
    PVOID           pExtra,
    PDNSAPI_DNS_RECORD* ppQueryResults,
    PVOID*          pReserved)
{
    DNSAPI_P_DnsQuery_NarrowSys sysQuery = (DNSAPI_P_DnsQuery_NarrowSys)(__sys_DnsQuery_UTF8 ? __sys_DnsQuery_UTF8 : __sys_DnsQuery_A);
    return DNSAPI_DnsQuery_NarrowCommon(
        pszName,
        wType,
        Options,
        pExtra,
        ppQueryResults,
        pReserved,
        CP_UTF8,
        DnsCharSetUtf8,
        L"DnsQuery_UTF8",
        L"DnsQuery_UTF8 Passthrough",
        L"DnsQuery_UTF8 Intercepted",
        sysQuery,
        FALSE);
}

//---------------------------------------------------------------------------
// DNSAPI_AsyncCallbackWrapper
//
// Wrapper for async DnsQueryEx callbacks - logs final result before calling
// the original user callback
//---------------------------------------------------------------------------

_FX VOID WINAPI DNSAPI_AsyncCallbackWrapper(
    PVOID                            pQueryContext,
    PDNS_QUERY_RESULT                pQueryResults)
{
    DNSAPI_ASYNC_CONTEXT* ctx = (DNSAPI_ASYNC_CONTEXT*)pQueryContext;
    if (!ctx)
        return;

    // Apply DNS rebind protection to passthrough results (async)
    if (pQueryResults && pQueryResults->QueryStatus == 0 && pQueryResults->pQueryRecords) {
        DNS_Rebind_SanitizeDnsRecordList(ctx->Domain, (PDNS_RECORD*)&pQueryResults->pQueryRecords);
    }

    // Log the final async result
    DNS_STATUS status = pQueryResults ? pQueryResults->QueryStatus : -1;
    DNS_LogDnsRecordsFromQueryResult(L"DnsQueryEx Async Result", ctx->Domain, ctx->QueryType,
                                     status, pQueryResults ? (PDNSAPI_DNS_RECORD)pQueryResults->pQueryRecords : NULL);

    // Call the original user callback
    if (ctx->OriginalCallback) {
        ctx->OriginalCallback(ctx->OriginalContext, pQueryResults);
    }

    if (InterlockedDecrement(&ctx->RefCount) == 0)
        Dll_Free(ctx);
}

//---------------------------------------------------------------------------
// DNSAPI_RawPassthroughCallbackWrapper
//
// Wrapper for DnsQueryRaw passthrough callbacks - logs final result before
// calling the original user callback
//---------------------------------------------------------------------------

_FX VOID WINAPI DNSAPI_RawPassthroughCallbackWrapper(
    PVOID                            pQueryContext,
    PDNS_QUERY_RAW_RESULT            pQueryResults)
{
    DNSAPI_RAW_PASSTHROUGH_CONTEXT* ctx = (DNSAPI_RAW_PASSTHROUGH_CONTEXT*)pQueryContext;
    if (!ctx)
        return;

    // Log the final async result with IPs if available
    DNS_STATUS status = pQueryResults ? pQueryResults->queryStatus : -1;
    
    // Apply DNS rebind protection to passthrough results (async)
    if (pQueryResults && pQueryResults->queryStatus == 0 && pQueryResults->queryRecords) {
        DNS_Rebind_SanitizeDnsRecordList(ctx->Domain, (PDNS_RECORD*)&pQueryResults->queryRecords);
    }

    // Use queryRecords if Windows parsed them (preferred - structured data)
    // Otherwise fall back to status-only logging
    if (pQueryResults && pQueryResults->queryRecords) {
        DNS_LogDnsRecordsWithReason(L"DnsQueryRaw Passthrough", ctx->Domain, 
            ctx->QueryType, (PDNSAPI_DNS_RECORD)pQueryResults->queryRecords, ctx->PassthroughReason);
    } else {
        // No structured records - log with reason in status format
        DNS_LogDnsQueryResultWithReason(L"DnsQueryRaw Passthrough", ctx->Domain, ctx->QueryType,
                                        status, NULL, ctx->PassthroughReason);
    }

    // Call the original user callback
    if (ctx->OriginalCallback) {
        ctx->OriginalCallback(ctx->OriginalContext, pQueryResults);
    }

    if (InterlockedDecrement(&ctx->RefCount) == 0)
        Dll_Free(ctx);
}

//---------------------------------------------------------------------------
// DNSAPI_TryDoHForQueryEx
//
// Helper: Try EncDns for DnsQueryEx passthrough queries
// Returns TRUE if EncDns succeeded and pQueryResults filled
// For ALL query types, queries the encrypted DNS server
// Non-A/AAAA types are parsed from raw DNS response using DnsExtractRecordsFromMessage_W
//---------------------------------------------------------------------------

static BOOLEAN DNSAPI_TryDoHForQueryEx(
    const WCHAR* pszName,
    WORD wType,
    ULONG64 queryOptions,
    PDNS_QUERY_RESULT pQueryResults,
    DNS_CHARSET CharSet,
    ENCRYPTED_DNS_MODE* protocolUsedOut)
{
    if (!pszName || !pQueryResults) {
        return FALSE;
    }

    if (protocolUsedOut)
        *protocolUsedOut = ENCRYPTED_DNS_MODE_AUTO;

    // Check if encrypted DNS is enabled
    if (!EncryptedDns_IsEnabled()) {
        return FALSE;
    }

    BOOLEAN dnssec_requested = DNS_RequestWantsDnssec64(queryOptions);

    // For A/AAAA types, use the existing IP-focused path
    if (wType == DNS_TYPE_A || wType == DNS_TYPE_AAAA) {
        LIST doh_list;
        DOH_RESULT encdns_result;
        BOOLEAN encdns_ok = FALSE;
        List_Init(&doh_list);
        memset(&encdns_result, 0, sizeof(encdns_result));

        if (dnssec_requested && !DNS_IsIPAddress(pszName)) {
            encdns_ok = EncryptedDns_Query(pszName, wType, TRUE, &encdns_result);
        } else {
            encdns_ok = DNS_TryDoHQuery(pszName, wType, &doh_list, &encdns_result);
        }

        if (protocolUsedOut)
            *protocolUsedOut = encdns_result.ProtocolUsed;

        if (encdns_result.Status) {
            if (!pQueryResults->Version)
                pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
            pQueryResults->QueryOptions = queryOptions;
            pQueryResults->pQueryRecords = NULL;
            pQueryResults->Reserved = NULL;
            pQueryResults->QueryStatus = DNSAPI_EncryptedStatus(&encdns_result);
            return TRUE;
        }
        if (!encdns_ok)
            return FALSE;

        if (dnssec_requested) {
            PDNS_RECORD pDnssecRecords = DNSAPI_TryExtractRawIfRequested(
                pszName, dnssec_requested,
                encdns_result.RawResponse, encdns_result.RawResponseLen);
            if (pDnssecRecords) {
                if (pQueryResults->Version == 0)
                    pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
                pQueryResults->QueryOptions = queryOptions;
                pQueryResults->pQueryRecords = pDnssecRecords;
                pQueryResults->Reserved = NULL;
                pQueryResults->QueryStatus = 0;
                DNS_FreeIPEntryList(&doh_list);
                return TRUE;
            }
        }

        if (List_Head(&doh_list) == NULL) {
            for (int i = 0; i < encdns_result.AnswerCount; i++) {
                IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                if (entry) {
                    entry->Type = encdns_result.Answers[i].Type;
                    memcpy(&entry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
                    List_Insert_After(&doh_list, NULL, entry);
                }
            }
        }

        PDNSAPI_DNS_RECORD pRecords = DNSAPI_BuildDnsRecordList(pszName, wType, &doh_list, CharSet, &encdns_result);
        DNS_FreeIPEntryList(&doh_list);

        if (!pRecords) {
            // Empty result is still valid (NODATA)
            if (pQueryResults->Version == 0)
                pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
            pQueryResults->QueryOptions = queryOptions;
            pQueryResults->pQueryRecords = NULL;
            pQueryResults->Reserved = NULL;
            pQueryResults->QueryStatus = 0;  // NOERROR with no records
            return TRUE;
        }

        if (pRecords) {
            DNS_Rebind_SanitizeDnsRecordList(pszName, (PDNS_RECORD*)&pRecords);
        }

        // Fill query results
        if (pQueryResults->Version == 0)
            pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
        pQueryResults->QueryOptions = queryOptions;
        pQueryResults->pQueryRecords = pRecords;
        pQueryResults->Reserved = NULL;
        pQueryResults->QueryStatus = 0;

        return TRUE;
    }

    // For non-A/AAAA types (TXT, MX, SRV, etc.), query encrypted DNS and parse raw response
    DOH_RESULT encdns_result;
    if (!EncryptedDns_Query(pszName, wType, dnssec_requested, &encdns_result)) {
        return FALSE;
    }

    if (protocolUsedOut)
        *protocolUsedOut = encdns_result.ProtocolUsed;

    // Check for DNS error status
    if (!encdns_result.Success || encdns_result.Status) {
        if (pQueryResults->Version == 0)
            pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
        pQueryResults->QueryOptions = queryOptions;
        pQueryResults->pQueryRecords = NULL;
        pQueryResults->Reserved = NULL;
        pQueryResults->QueryStatus = encdns_result.Status ? DNSAPI_EncryptedStatus(&encdns_result) : DNS_ERROR_RCODE_NAME_ERROR;
        return TRUE;
    }

    // If we have raw response data and DnsExtractRecordsFromMessage_W is available, parse it
    if (encdns_result.RawResponseLen > 0 && __sys_DnsExtractRecordsFromMessage_W) {
        // DnsExtractRecordsFromMessage_W expects HOST byte order, but DoH/DoQ returns NETWORK byte order
        // Flip header counts from network to host order before extraction
        DNS_FlipHeaderToHost(encdns_result.RawResponse, encdns_result.RawResponseLen);
        
        PDNS_RECORD pRecords = NULL;
        DNS_STATUS status = __sys_DnsExtractRecordsFromMessage_W(
            (PDNS_MESSAGE_BUFFER)encdns_result.RawResponse,
            (WORD)encdns_result.RawResponseLen,
            &pRecords);

        if (status == 0 && pRecords) {
            DNS_Rebind_SanitizeDnsRecordList(pszName, &pRecords);
            
            // Success - return extracted records
            if (pQueryResults->Version == 0)
                pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
            pQueryResults->QueryOptions = queryOptions;
            pQueryResults->pQueryRecords = pRecords;
            pQueryResults->Reserved = NULL;
            pQueryResults->QueryStatus = 0;
            return TRUE;
        }
        
        // Extraction failed - fallback to manually built CNAME record if available
        if (encdns_result.HasCname && encdns_result.CnameTarget[0] != L'\0' && wType == DNS_TYPE_CNAME) {
            LIST empty_list;
            List_Init(&empty_list);
            PDNSAPI_DNS_RECORD pCnameResult = DNSAPI_BuildDnsRecordList(pszName, wType, &empty_list, CharSet, &encdns_result);
            if (pCnameResult) {
                if (pQueryResults->Version == 0)
                    pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
                pQueryResults->QueryOptions = queryOptions;
                pQueryResults->pQueryRecords = pCnameResult;
                pQueryResults->Reserved = NULL;
                pQueryResults->QueryStatus = 0;
                return TRUE;
            }
        }
        
        // Extraction failed and no fallback - return status from DNS response
        if (pQueryResults->Version == 0)
            pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
        pQueryResults->QueryOptions = queryOptions;
        pQueryResults->pQueryRecords = NULL;
        pQueryResults->Reserved = NULL;
        pQueryResults->QueryStatus = 0;
        return TRUE;
    }

    // No raw response available (shouldn't happen) - return NODATA
    if (pQueryResults->Version == 0)
        pQueryResults->Version = DNS_QUERY_RESULTS_VERSION1;
    pQueryResults->QueryOptions = queryOptions;
    pQueryResults->pQueryRecords = NULL;
    pQueryResults->Reserved = NULL;
    pQueryResults->QueryStatus = DNS_INFO_NO_RECORDS;
    return TRUE;
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQueryEx
//---------------------------------------------------------------------------

static ULONG64 DNSAPI_SanitizeDnsQueryExQueryOptionsByType(
    ULONG requestVersion,
    WORD queryType,
    ULONG64 queryOptions,
    ULONG64 flagAddrConfig,
    ULONG64 flagDualAddr,
    BOOLEAN mapIpv4ToIpv6)
{
    if (requestVersion != DNS_QUERY_REQUEST_VERSION1 &&
        requestVersion != DNS_QUERY_REQUEST_VERSION2 &&
        requestVersion != DNS_QUERY_REQUEST_VERSION3)
    {
        return queryOptions;
    }

    const BOOLEAN isV3 = (requestVersion == DNS_QUERY_REQUEST_VERSION3);

    if (queryType == DNS_TYPE_A) {
        const ULONG64 PROBLEMATIC_FLAGS = flagAddrConfig | flagDualAddr;
        if (queryOptions & PROBLEMATIC_FLAGS) {
            ULONG64 beforeStrip = queryOptions;
            queryOptions &= ~PROBLEMATIC_FLAGS;
            DNS_LogQueryExStrippedFlags(
                isV3 ? L"VERSION3 A query - stripped DUAL_ADDR/ADDRCONFIG flags"
                     : L"VERSION1/2 A query - stripped DUAL_ADDR/ADDRCONFIG flags",
                beforeStrip,
                queryOptions);
        }
        return queryOptions;
    }

    if (queryType == DNS_TYPE_AAAA) {
        if (mapIpv4ToIpv6) {
            if (queryOptions & flagAddrConfig) {
                ULONG64 beforeStrip = queryOptions;
                queryOptions &= ~flagAddrConfig;
                DNS_LogQueryExStrippedFlags(
                    isV3 ? L"VERSION3 AAAA query - stripped ADDRCONFIG (keeping DUAL_ADDR for DnsMapIpv4ToIpv6=y)"
                         : L"VERSION1/2 AAAA query - stripped ADDRCONFIG (keeping DUAL_ADDR for DnsMapIpv4ToIpv6=y)",
                    beforeStrip,
                    queryOptions);
            }
            return queryOptions;
        }

        {
            const ULONG64 PROBLEMATIC_FLAGS = flagAddrConfig | flagDualAddr;
            if (queryOptions & PROBLEMATIC_FLAGS) {
                ULONG64 beforeStrip = queryOptions;
                queryOptions &= ~PROBLEMATIC_FLAGS;
                DNS_LogQueryExStrippedFlags(
                    isV3 ? L"VERSION3 AAAA query - stripped DUAL_ADDR/ADDRCONFIG (DnsMapIpv4ToIpv6=n)"
                         : L"VERSION1/2 AAAA query - stripped DUAL_ADDR/ADDRCONFIG (DnsMapIpv4ToIpv6=n)",
                    beforeStrip,
                    queryOptions);
            }
            return queryOptions;
        }
    }

    // For non-A/AAAA queries, strip ADDRCONFIG/DUAL_ADDR unconditionally
    // (these flags are A/AAAA-specific and can trigger ERROR_INVALID_PARAMETER).
    {
        const ULONG64 PROBLEMATIC_FLAGS = flagAddrConfig | flagDualAddr;
        if (queryOptions & PROBLEMATIC_FLAGS) {
        ULONG64 beforeStrip = queryOptions;
        queryOptions &= ~PROBLEMATIC_FLAGS;
        DNS_LogQueryExStrippedFlags(
            isV3 ? L"VERSION3 non-A/AAAA query - stripped DUAL_ADDR/ADDRCONFIG flags"
                 : L"VERSION1/2 non-A/AAAA query - stripped DUAL_ADDR/ADDRCONFIG flags",
            beforeStrip,
            queryOptions);
        }
    }
    return queryOptions;
}

static ULONG64 DNSAPI_BuildDnsQueryExFallbackOptions(
    WORD queryType,
    ULONG64 queryOptions,
    ULONG64 flagAddrConfig,
    ULONG64 flagDualAddr)
{
    // Fallback is intentionally conservative:
    // - Always drop DUAL_ADDR (frequently rejected by DnsQueryEx)
    // - For A queries, also drop ADDRCONFIG (can combine badly with other flags)
    queryOptions &= ~flagDualAddr;
    if (queryType == DNS_TYPE_A)
        queryOptions &= ~flagAddrConfig;
    return queryOptions;
}

static DNS_STATUS DNSAPI_CallSysDnsQueryExWithOverrides(
    PDNS_QUERY_REQUEST  pQueryRequest,
    PDNS_QUERY_RESULT   pQueryResults,
    PDNS_QUERY_CANCEL   pCancelHandle,
    BOOLEAN             overrideOptions,
    ULONG64             queryOptions,
    BOOLEAN             overrideInterfaceIndex,
    ULONG               interfaceIndex)
{
    ULONG64 savedOptions = 0;
    ULONG savedInterfaceIndex = 0;

    if (overrideOptions) {
        savedOptions = pQueryRequest->QueryOptions;
        pQueryRequest->QueryOptions = queryOptions;
    }

    if (overrideInterfaceIndex) {
        savedInterfaceIndex = pQueryRequest->InterfaceIndex;
        pQueryRequest->InterfaceIndex = interfaceIndex;
    }

    DNS_STATUS status = __sys_DnsQueryEx(pQueryRequest, pQueryResults, pCancelHandle);

    if (overrideInterfaceIndex) {
        pQueryRequest->InterfaceIndex = savedInterfaceIndex;
    }

    if (overrideOptions) {
        pQueryRequest->QueryOptions = savedOptions;
    }

    return status;
}

typedef struct _DNSAPI_QUERYEX_ROUTE_DECISION {
    BOOLEAN TryEncrypted;
    BOOLEAN SkipSystemRebind;
    BOOLEAN SkipEncryptedRebind;
} DNSAPI_QUERYEX_ROUTE_DECISION;

static WCHAR* DNSAPI_AllocLowercaseQueryName(const WCHAR* queryName, size_t queryNameLen)
{
    if (!queryName || queryNameLen == 0)
        return NULL;

    WCHAR* domain_lwr = (WCHAR*)Dll_AllocTemp((queryNameLen + 4) * sizeof(WCHAR));
    if (!domain_lwr)
        return NULL;

    wmemcpy(domain_lwr, queryName, queryNameLen);
    domain_lwr[queryNameLen] = L'\0';
    _wcslwr(domain_lwr);
    return domain_lwr;
}

static void DNSAPI_DetermineQueryExRoute(
    const WCHAR* queryName,
    size_t queryNameLen,
    DNSAPI_QUERYEX_ROUTE_DECISION* pDecision)
{
    if (!pDecision)
        return;

    pDecision->TryEncrypted = FALSE;
    pDecision->SkipSystemRebind = FALSE;
    pDecision->SkipEncryptedRebind = FALSE;

    if (!queryName || queryNameLen == 0)
        return;

    WCHAR* domain_lwr = DNSAPI_AllocLowercaseQueryName(queryName, queryNameLen);
    if (!domain_lwr)
        return;

    DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
    BOOLEAN isExcluded = DNS_IsExcludedEx(domain_lwr, &excludeMode);
    Dll_Free(domain_lwr);

    if (!isExcluded) {
        pDecision->TryEncrypted = TRUE;
        return;
    }

    if (excludeMode == DNS_EXCLUDE_RESOLVE_SYS) {
        pDecision->SkipSystemRebind = TRUE;
        return;
    }

    pDecision->TryEncrypted = TRUE;
    pDecision->SkipEncryptedRebind = TRUE;
}

static ULONG64 DNSAPI_GetKnownDnsQueryOptionsMask(void)
{
    // Windows SDK does not expose a consolidated DNS_QUERY_VALID_SETTINGS mask.
    // Build the known-options mask from documented DNS Query API flags.
    ULONG64 knownMask = (ULONG64)DNS_QUERY_STANDARD;

#ifdef DNS_QUERY_ACCEPT_TRUNCATED_RESPONSE
    knownMask |= (ULONG64)DNS_QUERY_ACCEPT_TRUNCATED_RESPONSE;
#endif
#ifdef DNS_QUERY_USE_TCP_ONLY
    knownMask |= (ULONG64)DNS_QUERY_USE_TCP_ONLY;
#endif
#ifdef DNS_QUERY_NO_RECURSION
    knownMask |= (ULONG64)DNS_QUERY_NO_RECURSION;
#endif
#ifdef DNS_QUERY_BYPASS_CACHE
    knownMask |= (ULONG64)DNS_QUERY_BYPASS_CACHE;
#endif
#ifdef DNS_QUERY_NO_WIRE_QUERY
    knownMask |= (ULONG64)DNS_QUERY_NO_WIRE_QUERY;
#endif
#ifdef DNS_QUERY_CACHE_ONLY
    knownMask |= (ULONG64)DNS_QUERY_CACHE_ONLY;
#endif
#ifdef DNS_QUERY_NO_LOCAL_NAME
    knownMask |= (ULONG64)DNS_QUERY_NO_LOCAL_NAME;
#endif
#ifdef DNS_QUERY_NO_HOSTS_FILE
    knownMask |= (ULONG64)DNS_QUERY_NO_HOSTS_FILE;
#endif
#ifdef DNS_QUERY_NO_NETBT
    knownMask |= (ULONG64)DNS_QUERY_NO_NETBT;
#endif
#ifdef DNS_QUERY_WIRE_ONLY
    knownMask |= (ULONG64)DNS_QUERY_WIRE_ONLY;
#endif
#ifdef DNS_QUERY_RETURN_MESSAGE
    knownMask |= (ULONG64)DNS_QUERY_RETURN_MESSAGE;
#endif
#ifdef DNS_QUERY_MULTICAST_ONLY
    knownMask |= (ULONG64)DNS_QUERY_MULTICAST_ONLY;
#endif
#ifdef DNS_QUERY_NO_MULTICAST
    knownMask |= (ULONG64)DNS_QUERY_NO_MULTICAST;
#endif
#ifdef DNS_QUERY_TREAT_AS_FQDN
    knownMask |= (ULONG64)DNS_QUERY_TREAT_AS_FQDN;
#endif
#ifdef DNS_QUERY_ADDRCONFIG
    knownMask |= (ULONG64)DNS_QUERY_ADDRCONFIG;
#endif
#ifdef DNS_QUERY_DUAL_ADDR
    knownMask |= (ULONG64)DNS_QUERY_DUAL_ADDR;
#endif
#ifdef DNS_QUERY_DONT_RESET_TTL_VALUES
    knownMask |= (ULONG64)DNS_QUERY_DONT_RESET_TTL_VALUES;
#endif
#ifdef DNS_QUERY_DISABLE_IDN_ENCODING
    knownMask |= (ULONG64)DNS_QUERY_DISABLE_IDN_ENCODING;
#endif
#ifdef DNS_QUERY_APPEND_MULTILABEL
    knownMask |= (ULONG64)DNS_QUERY_APPEND_MULTILABEL;
#endif
#ifdef DNS_QUERY_DNSSEC_OK
    knownMask |= (ULONG64)DNS_QUERY_DNSSEC_OK;
#endif
#ifdef DNS_QUERY_DNSSEC_CHECKING_DISABLED
    knownMask |= (ULONG64)DNS_QUERY_DNSSEC_CHECKING_DISABLED;
#endif
#ifdef DNS_QUERY_DNSSEC_REQUIRED
    knownMask |= (ULONG64)DNS_QUERY_DNSSEC_REQUIRED;
#endif
#ifdef DNS_QUERY_RESERVED
    knownMask |= (ULONG64)DNS_QUERY_RESERVED;
#endif
#ifdef DNS_QUERY_PARSE_ALL_RECORDS
    knownMask |= (ULONG64)DNS_QUERY_PARSE_ALL_RECORDS;
#endif

    // If headers expose none of the options, keep strict behavior (mask=DNS_QUERY_STANDARD)
    // so unknown bits are removed instead of being passed to DnsQueryEx.

    return knownMask;
}

static DNS_STATUS DNSAPI_ExecuteDnsQueryExWithRetry(
    PDNS_QUERY_REQUEST  pQueryRequest,
    PDNS_QUERY_RESULT   pQueryResults,
    PDNS_QUERY_CANCEL   pCancelHandle,
    ULONG               requestVersion,
    ULONG               originalInterfaceIndex,
    ULONG64             sanitizedQueryOptions,
    ULONG64             flagAddrConfig,
    ULONG64             flagDualAddr)
{
    DNS_STATUS status = __sys_DnsQueryEx(pQueryRequest, pQueryResults, pCancelHandle);

    ULONG64 fallbackOptions = 0;
    BOOLEAN fallbackPrepared = FALSE;

    if (status == ERROR_INVALID_PARAMETER) {
        fallbackOptions = sanitizedQueryOptions;
        ULONG64 beforeFallback = fallbackOptions;
        fallbackOptions = DNSAPI_BuildDnsQueryExFallbackOptions(
            pQueryRequest->QueryType,
            fallbackOptions,
            flagAddrConfig,
            flagDualAddr);
        fallbackPrepared = TRUE;

        if (fallbackOptions != beforeFallback) {
            DNS_LogQueryExErrorRetryReduction(L"ERROR_INVALID_PARAMETER", beforeFallback, fallbackOptions);
            status = DNSAPI_CallSysDnsQueryExWithOverrides(
                pQueryRequest,
                pQueryResults,
                pCancelHandle,
                TRUE,
                fallbackOptions,
                FALSE,
                0);
        }
    }

    if (status == ERROR_INVALID_PARAMETER &&
        originalInterfaceIndex != 0 &&
        requestVersion >= DNS_QUERY_REQUEST_VERSION1)
    {
        DNS_LogQueryExRetryInterface(originalInterfaceIndex);

        ULONG64 optionsForRetry = fallbackPrepared ? fallbackOptions : sanitizedQueryOptions;
        status = DNSAPI_CallSysDnsQueryExWithOverrides(
            pQueryRequest,
            pQueryResults,
            pCancelHandle,
            TRUE,
            optionsForRetry,
            TRUE,
            0);
    }

    return status;
}

static BOOLEAN DNSAPI_ExecuteQueryExEncryptedPath(
    const WCHAR* queryName,
    size_t queryNameLen,
    WORD queryType,
    ULONG64 queryOptions,
    const DNSAPI_QUERYEX_ROUTE_DECISION* routeDecision,
    PDNS_QUERY_RESULT pQueryResults,
    DNS_STATUS* pStatusOut)
{
    if (!routeDecision || !pStatusOut)
        return FALSE;

    if (!routeDecision->TryEncrypted || queryNameLen == 0)
        return FALSE;

    ENCRYPTED_DNS_MODE protocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    if (DNSAPI_TryDoHForQueryEx(queryName, queryType,
                                 queryOptions, pQueryResults, DnsCharSetUnicode, &protocolUsed)) {
        if (!routeDecision->SkipEncryptedRebind && pQueryResults && pQueryResults->pQueryRecords) {
            DNS_Rebind_SanitizeDnsRecordList(queryName, (PDNS_RECORD*)&pQueryResults->pQueryRecords);
        }

        *pStatusOut = pQueryResults->QueryStatus;
        if (*pStatusOut)
            DNS_LogQueryExEncDnsFailure(queryName, queryType, protocolUsed, *pStatusOut);
        else
            DNS_LogQueryExEncDnsSuccess(queryName, queryType, protocolUsed, pQueryResults);
        return TRUE;
    }

    if (EncryptedDns_IsEnabled()) {
        DNS_LogQueryExEncDnsFailure(queryName, queryType,
                                    protocolUsed, DNS_ERROR_RCODE_NAME_ERROR);
        if (pQueryResults) {
            pQueryResults->QueryStatus = DNS_ERROR_RCODE_NAME_ERROR;
            pQueryResults->pQueryRecords = NULL;
        }
        *pStatusOut = DNS_ERROR_RCODE_NAME_ERROR;
        return TRUE;
    }

    return FALSE;
}

static DNSAPI_ASYNC_CONTEXT* DNSAPI_PrepareQueryExAsyncContext(
    PDNS_QUERY_REQUEST pWorkRequest,
    ULONG requestVersion,
    const WCHAR* queryName,
    size_t queryNameLen,
    const DNSAPI_QUERYEX_ROUTE_DECISION* routeDecision,
    PDNS_QUERY_COMPLETION_ROUTINE* pOriginalCallbackOut,
    PVOID* pOriginalContextOut)
{
    if (pOriginalCallbackOut)
        *pOriginalCallbackOut = NULL;
    if (pOriginalContextOut)
        *pOriginalContextOut = NULL;

    if (!pWorkRequest || !routeDecision || !queryName || queryNameLen == 0)
        return NULL;

    if (routeDecision->SkipSystemRebind ||
        requestVersion < DNS_QUERY_REQUEST_VERSION1 ||
        !pWorkRequest->pQueryCompletionCallback)
        return NULL;

    PDNS_QUERY_COMPLETION_ROUTINE originalCallback = pWorkRequest->pQueryCompletionCallback;
    PVOID originalContext = pWorkRequest->pQueryContext;

    if (pOriginalCallbackOut)
        *pOriginalCallbackOut = originalCallback;
    if (pOriginalContextOut)
        *pOriginalContextOut = originalContext;

    DNSAPI_ASYNC_CONTEXT* asyncCtx = (DNSAPI_ASYNC_CONTEXT*)Dll_Alloc(sizeof(DNSAPI_ASYNC_CONTEXT));
    if (!asyncCtx)
        return NULL;

    // Keep caller ownership until the native call and result logging finish.
    asyncCtx->RefCount = 2;
    asyncCtx->OriginalCallback = originalCallback;
    asyncCtx->OriginalContext = originalContext;
    asyncCtx->QueryType = pWorkRequest->QueryType;
    wcsncpy_s(asyncCtx->Domain, ARRAYSIZE(asyncCtx->Domain), queryName, _TRUNCATE);

    pWorkRequest->pQueryCompletionCallback = DNSAPI_AsyncCallbackWrapper;
    pWorkRequest->pQueryContext = asyncCtx;
    return asyncCtx;
}

static void DNSAPI_ReleaseQueryExAsyncContextAfterCall(
    PDNS_QUERY_REQUEST pWorkRequest,
    DNSAPI_ASYNC_CONTEXT* asyncCtx,
    DNS_STATUS status,
    PDNS_QUERY_COMPLETION_ROUTINE originalCallback,
    PVOID originalContext)
{
    if (!pWorkRequest || !asyncCtx)
        return;

    if (status != DNS_REQUEST_PENDING) {
        pWorkRequest->pQueryCompletionCallback = originalCallback;
        pWorkRequest->pQueryContext = originalContext;
        InterlockedDecrement(&asyncCtx->RefCount);
    }
    if (InterlockedDecrement(&asyncCtx->RefCount) == 0)
        Dll_Free(asyncCtx);
}

static ULONG64 DNSAPI_PrepareQueryExSanitizedOptions(
    PDNS_QUERY_REQUEST pWorkRequest,
    ULONG requestVersion,
    ULONG64 flagAddrConfig,
    ULONG64 flagDualAddr)
{
    if (!pWorkRequest)
        return 0;

    ULONG64 originalQueryOptions = pWorkRequest->QueryOptions;
    ULONG64 knownOptionsMask = DNSAPI_GetKnownDnsQueryOptionsMask();
    ULONG64 highBits = originalQueryOptions & 0xFFFFFFFF00000000ULL;
    ULONG64 lowBits = originalQueryOptions & 0x00000000FFFFFFFFULL;
    ULONG64 knownLowMask = knownOptionsMask & 0x00000000FFFFFFFFULL;
    ULONG64 sanitizedLowBits = lowBits & knownLowMask;

    // Only validate/sanitize low 32-bit QueryOptions flags.
    // Preserve high bits unchanged; downstream handling strips ADDRCONFIG/DUAL_ADDR by type.
    ULONG64 optionsAfterLowSanitize = highBits | sanitizedLowBits;
    if (optionsAfterLowSanitize != originalQueryOptions) {
        DNS_LogQueryExCorruptOptions(originalQueryOptions);
        pWorkRequest->QueryOptions = optionsAfterLowSanitize;
    }

    ULONG64 sanitizedQueryOptions = DNSAPI_SanitizeDnsQueryExQueryOptionsByType(
        requestVersion,
        pWorkRequest->QueryType,
        optionsAfterLowSanitize,
        flagAddrConfig,
        flagDualAddr,
        DNS_MapIpv4ToIpv6);

    if (sanitizedQueryOptions != optionsAfterLowSanitize) {
        DNS_LogQueryExProactiveSanitize(optionsAfterLowSanitize, sanitizedQueryOptions);
        pWorkRequest->QueryOptions = sanitizedQueryOptions;
    }

    return sanitizedQueryOptions;
}

static BOOLEAN DNSAPI_PrepareQueryExRequestContext(
    PDNS_QUERY_REQUEST pQueryRequest,
    ULONG* pRequestVersionOut,
    PDNS_QUERY_REQUEST* pWorkRequestOut,
    DNS_QUERY_REQUEST* pLocalRequestOut,
    DNS_QUERY_REQUEST3* pLocalRequest3Out,
    const WCHAR** pQueryNameOut,
    size_t* pQueryNameLenOut)
{
    if (!pQueryRequest || !pRequestVersionOut || !pWorkRequestOut ||
        !pLocalRequestOut || !pLocalRequest3Out || !pQueryNameOut || !pQueryNameLenOut)
        return FALSE;

    ULONG requestVersion = pQueryRequest->Version;
    if (requestVersion < DNS_QUERY_REQUEST_VERSION1 || requestVersion > DNS_QUERY_REQUEST_VERSION3) {
        DNS_LogQueryExInvalidVersion(requestVersion);
        return FALSE;
    }

    *pLocalRequestOut = *pQueryRequest;
    *pWorkRequestOut = pLocalRequestOut;

    if (requestVersion == DNS_QUERY_REQUEST_VERSION3) {
        *pLocalRequest3Out = *((PDNS_QUERY_REQUEST3)pQueryRequest);
        *pWorkRequestOut = (PDNS_QUERY_REQUEST)pLocalRequest3Out;

        PDNS_QUERY_REQUEST3 pReq3 = (PDNS_QUERY_REQUEST3)(*pWorkRequestOut);
        DNS_LogQueryExVersion3(pReq3->IsNetworkQueryRequired, pReq3->RequiredNetworkIndex,
            pReq3->cCustomServers, pReq3->pCustomServers);
    }

    const WCHAR* queryName = (*pWorkRequestOut)->QueryName;
    *pQueryNameOut = queryName;
    *pQueryNameLenOut = (queryName && *queryName) ? wcslen(queryName) : 0;
    *pRequestVersionOut = requestVersion;
    return TRUE;
}


_FX DNS_STATUS DNSAPI_DnsQueryEx(
    PDNS_QUERY_REQUEST  pQueryRequest,
    PDNS_QUERY_RESULT   pQueryResults,
    PDNS_QUERY_CANCEL   pCancelHandle)
{
    if (!pQueryRequest || !pQueryResults) {
        return __sys_DnsQueryEx(pQueryRequest, pQueryResults, pCancelHandle);
    }

    ULONG requestVersion = 0;
    DNS_QUERY_REQUEST localRequest;
    DNS_QUERY_REQUEST3 localRequest3;
    PDNS_QUERY_REQUEST pWorkRequest = NULL;
    const WCHAR* queryName = NULL;
    size_t queryNameLen = 0;

    if (!DNSAPI_PrepareQueryExRequestContext(
            pQueryRequest,
            &requestVersion,
            &pWorkRequest,
            &localRequest,
            &localRequest3,
            &queryName,
            &queryNameLen)) {
        return __sys_DnsQueryEx(pQueryRequest, pQueryResults, pCancelHandle);
    }

    // Debug: Log entry parameters (including InterfaceIndex)
    ULONG originalInterfaceIndex = 0;
    if (DNS_DebugFlag && queryNameLen > 0) {
        originalInterfaceIndex = (requestVersion >= DNS_QUERY_REQUEST_VERSION1) ? pWorkRequest->InterfaceIndex : 0;
        DNS_LogQueryExEntry(queryName, pWorkRequest->QueryType, requestVersion,
            pWorkRequest->QueryOptions, originalInterfaceIndex,
            (requestVersion >= DNS_QUERY_REQUEST_VERSION1 && pWorkRequest->pQueryCompletionCallback) ? TRUE : FALSE);
    } else {
        originalInterfaceIndex = (requestVersion >= DNS_QUERY_REQUEST_VERSION1) ? pWorkRequest->InterfaceIndex : 0;
    }

    if (DNS_HasResolverRules() && queryNameLen > 0 && !DNS_IsValidQueryName(queryName)) {
        if (pQueryResults) {
            pQueryResults->QueryStatus = DNS_ERROR_RCODE_NAME_ERROR;
            pQueryResults->pQueryRecords = NULL;
        }
        DNS_LogDnsQueryExStatus(L"DnsQueryEx Blocked", queryName,
                                pWorkRequest->QueryType, DNS_ERROR_RCODE_NAME_ERROR);
        return DNS_ERROR_RCODE_NAME_ERROR;
    }

    // Use centralized filtering logic
    DNSAPI_EX_FILTER_RESULT outcome = { 0 };
    BOOLEAN filterMatched = DNSAPI_FilterDnsQueryExForName(
            queryName,
            pWorkRequest->QueryType,
            pWorkRequest->QueryOptions,
            pQueryResults,
            pCancelHandle,
            NULL,  // No completion callback (synchronous)
            NULL,  // No completion context
            L"DnsQueryEx",
            DnsCharSetUnicode,
            &outcome);
    
    if (filterMatched)
    {
        // Filter handled the request - return the status
        return outcome.Status;
    }

    DNSAPI_QUERYEX_ROUTE_DECISION routeDecision;
    DNSAPI_DetermineQueryExRoute(queryName, queryNameLen, &routeDecision);

    DNS_STATUS encdnsStatus = 0;
    if (DNSAPI_ExecuteQueryExEncryptedPath(
            queryName,
            queryNameLen,
            pWorkRequest->QueryType,
            pWorkRequest->QueryOptions,
            &routeDecision,
            pQueryResults,
            &encdnsStatus)) {
        return encdnsStatus;
    }
    
    // If not filtered, passthrough logging with IPs happens after real DNS call below

    PDNS_QUERY_COMPLETION_ROUTINE originalCallback = NULL;
    PVOID originalContext = NULL;
    DNSAPI_ASYNC_CONTEXT* asyncCtx = DNSAPI_PrepareQueryExAsyncContext(
        pWorkRequest,
        requestVersion,
        queryName,
        queryNameLen,
        &routeDecision,
        &originalCallback,
        &originalContext);

    const ULONG64 queryAddrConfigFlag = 0x2000; // DNS_QUERY_ADDRCONFIG
    const ULONG64 queryDualAddrFlag = 0x4000;   // DNS_QUERY_DUAL_ADDR

    ULONG64 sanitizedQueryOptions = DNSAPI_PrepareQueryExSanitizedOptions(
        pWorkRequest,
        requestVersion,
        queryAddrConfigFlag,
        queryDualAddrFlag);

    DNS_STATUS status = DNSAPI_ExecuteDnsQueryExWithRetry(
        pWorkRequest,
        pQueryResults,
        pCancelHandle,
        requestVersion,
        originalInterfaceIndex,
        sanitizedQueryOptions,
        queryAddrConfigFlag,
        queryDualAddrFlag);

    // Apply DNS rebind protection to passthrough results (sync)
    if (!routeDecision.SkipSystemRebind && status == 0 && queryNameLen > 0 && pQueryResults && pQueryResults->pQueryRecords) {
        DNS_Rebind_SanitizeDnsRecordList(queryName, (PDNS_RECORD*)&pQueryResults->pQueryRecords);
    }
    
    DNS_LogQueryExPassthroughResult(
        queryName,
        pWorkRequest->QueryType,
        requestVersion,
        status,
        asyncCtx,
        pQueryResults,
        outcome.PassthroughReason);

    DNSAPI_ReleaseQueryExAsyncContextAfterCall(
        pWorkRequest,
        asyncCtx,
        status,
        originalCallback,
        originalContext);
    
    return status;
}

//---------------------------------------------------------------------------
// DNSAPI_GetQueryPacketForRaw
//
// Helper to obtain a DNS query packet for DnsQueryRaw handling.
// Prefers the caller-provided raw packet; otherwise builds a minimal template.
//---------------------------------------------------------------------------

static BOOLEAN DNSAPI_GetQueryPacketForRaw(
    const DNS_QUERY_RAW_REQUEST* pQueryRequest,
    const WCHAR* domain,
    USHORT qtype,
    BYTE* tempQuery,
    int tempQuerySize,
    const BYTE** queryPtr,
    int* queryLen)
{
    if (!pQueryRequest || !domain || !tempQuery || !queryPtr || !queryLen)
        return FALSE;

    *queryPtr = NULL;
    *queryLen = 0;

    if (pQueryRequest->dnsQueryRaw && pQueryRequest->dnsQueryRawSize > 0) {
        *queryPtr = pQueryRequest->dnsQueryRaw;
        *queryLen = (int)pQueryRequest->dnsQueryRawSize;
        return TRUE;
    }

    int built = DNS_BuildSimpleQuery(domain, qtype, tempQuery, tempQuerySize);
    if (built <= 0)
        return FALSE;

    *queryPtr = tempQuery;
    *queryLen = built;
    return TRUE;
}

//---------------------------------------------------------------------------
// DNSAPI_CompleteDnsQueryRaw
//
// Helper to complete a DnsQueryRaw request by invoking its completion callback
// with a caller-supplied raw response packet.
//---------------------------------------------------------------------------

static DNS_STATUS DNSAPI_CompleteDnsQueryRaw(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const BYTE* response,
    int response_len,
    DNS_STATUS queryStatus)
{
    if (!pQueryRequest || !pQueryRequest->queryCompletionCallback || !response || response_len <= 0)
        return 0;

    PDNS_QUERY_RAW_RESULT pResult = (PDNS_QUERY_RAW_RESULT)LocalAlloc(LPTR, sizeof(DNS_QUERY_RAW_RESULT));
    if (!pResult)
        return 0;

    pResult->version = DNS_QUERY_RAW_RESULTS_VERSION1;
    pResult->queryStatus = queryStatus;
    pResult->queryOptions = pQueryRequest->queryOptions;
    pResult->queryRawOptions = pQueryRequest->queryRawOptions;

    pResult->queryRawResponse = (BYTE*)LocalAlloc(LPTR, response_len);
    if (!pResult->queryRawResponse) {
        LocalFree(pResult);
        return 0;
    }

    pResult->queryRawResponseSize = response_len;
    memcpy(pResult->queryRawResponse, response, response_len);

    pQueryRequest->queryCompletionCallback(pQueryRequest->queryContext, pResult);
    return DNS_REQUEST_PENDING;
}

static int DNSAPI_BuildDnsQueryRawFilteredResponse(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const WCHAR* domain,
    USHORT qtype,
    LIST* pEntries,
    DNS_TYPE_FILTER* type_filter,
    BYTE* response,
    int responseSize,
    USHORT* pAnswerCountOut)
{
    if (!pQueryRequest || !domain || !response || responseSize <= 0)
        return 0;

    BYTE tempQuery[512];
    const BYTE* queryPtr = NULL;
    int queryLen = 0;

    if (!DNSAPI_GetQueryPacketForRaw(pQueryRequest, domain, qtype,
                                      tempQuery, sizeof(tempQuery), &queryPtr, &queryLen) ||
        !queryPtr || queryLen <= 0)
    {
        return 0;
    }

    BYTE edns_buffer[256];
    int edns_len = Socket_ExtractEdnsRecord(queryPtr, queryLen, edns_buffer, sizeof(edns_buffer));
    int response_len = Socket_BuildDnsResponse(
        queryPtr,
        queryLen,
        pEntries,
        FALSE,
        response,
        responseSize,
        qtype,
        type_filter,
        domain,
        edns_len > 0 ? edns_buffer : NULL,
        edns_len,
        NULL,
        NULL, 300);

    if (pAnswerCountOut)
        *pAnswerCountOut = (response_len >= 8) ? _ntohs(*(USHORT*)(response + 6)) : 0;

    return response_len;
}

static DNS_STATUS DNSAPI_CompleteDnsQueryRawFilteredResponse(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const WCHAR* domain,
    USHORT qtype,
    LIST* pEntries,
    const BYTE* response,
    int response_len,
    USHORT answer_count)
{
    if (answer_count > 0) {
        DNS_LogIntercepted(L"DnsQueryRaw Intercepted", domain, qtype, pEntries, FALSE);
    } else {
        DNS_LogInterceptedNoData(L"DnsQueryRaw Intercepted", domain, qtype,
                                 L"No records for this type (NODATA)");
    }

    DNS_STATUS completeStatus = DNSAPI_CompleteDnsQueryRaw(
        pQueryRequest, response, response_len, 0);
    if (completeStatus == DNS_REQUEST_PENDING)
        return DNS_REQUEST_PENDING;

    // Preserve legacy behavior: even if completion callback path is unavailable,
    // keep returning PENDING for synthesized-response flow.
    return DNS_REQUEST_PENDING;
}

static DNS_STATUS DNSAPI_CompleteDnsQueryRawNoDataResponse(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const WCHAR* domain,
    USHORT qtype)
{
    DNS_LogInterceptedNoData(L"DnsQueryRaw Intercepted", domain, qtype,
                             L"No records for this type (NODATA)");

    BYTE nodata_response[512];
    BYTE tempQuery[512];
    const BYTE* queryPtr = NULL;
    int queryLen = 0;

    if (!DNSAPI_GetQueryPacketForRaw(pQueryRequest, domain, qtype,
                                      tempQuery, sizeof(tempQuery), &queryPtr, &queryLen) ||
        !queryPtr || queryLen < 12)
    {
        return 0;
    }

    int copyLen = (queryLen < (int)sizeof(nodata_response)) ? queryLen : (int)sizeof(nodata_response);
    memcpy(nodata_response, queryPtr, copyLen);

    nodata_response[2] = 0x81;
    nodata_response[3] = 0x80;
    nodata_response[6] = 0;
    nodata_response[7] = 0;
    nodata_response[8] = 0;
    nodata_response[9] = 0;
    nodata_response[10] = 0;
    nodata_response[11] = 0;

    DNS_STATUS completeStatus = DNSAPI_CompleteDnsQueryRaw(
        pQueryRequest, nodata_response, copyLen, 0);
    if (completeStatus == DNS_REQUEST_PENDING)
        return DNS_REQUEST_PENDING;

    return 0;
}

//---------------------------------------------------------------------------
// DNSAPI_TryDoHForDnsQueryRaw
//
// Attempt to satisfy a DnsQueryRaw request via EncryptedDnsServer (DoH).
// Once encrypted handling starts, completion errors must not trigger system DNS.
//---------------------------------------------------------------------------

static BOOLEAN DNSAPI_TryDoHForDnsQueryRaw(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const WCHAR* domain,
    USHORT qtype,
    DNS_STATUS* completionStatus)
{
    if (!pQueryRequest || !domain || !*domain)
        return FALSE;

    if (!EncryptedDns_IsEnabled()) {
        DNS_LogDnsQueryRawEncDnsDisabled();
        return FALSE;
    }

    // Avoid re-entrancy loops.
    if (EncryptedDns_IsQueryActive()) {
        DNS_LogDnsQueryRawEncDnsReentrancySkipped();
        return FALSE;
    }

    // DnsQueryRaw requires a completion callback - if not provided, we can't return results
    // (DnsQueryRaw is async-only, but some callers may not set callback properly)
    if (!pQueryRequest->queryCompletionCallback) {
        DNS_LogDnsQueryRawEncDnsMissingCallback();
        return FALSE;
    }

    BYTE tempQuery[512];
    const BYTE* queryPtr = NULL;
    int queryLen = 0;
    if (!DNSAPI_GetQueryPacketForRaw(pQueryRequest, domain, qtype, tempQuery, sizeof(tempQuery), &queryPtr, &queryLen)) {
        DNS_LogDnsQueryRawEncDnsQueryPacketFailed();
        return FALSE;
    }

    DNS_LogDnsQueryRawEncDnsAttempt(domain, qtype);

    BYTE edns_buffer[256];
    int edns_len = Socket_ExtractEdnsRecord(queryPtr, queryLen, edns_buffer, sizeof(edns_buffer));
    USHORT edns_flags = 0;
    USHORT edns_payload = 0;
    if (edns_len >= DNS_OPT_RECORD_HEADER_SIZE) {
        edns_flags = (edns_buffer[7] << 8) | edns_buffer[8];
        edns_payload = (USHORT)((edns_buffer[3] << 8) | edns_buffer[4]);
        if (edns_payload < 512) {
            edns_payload = 0;
        }
    }
    BOOLEAN do_flag = (edns_flags & DNS_EDNS_FLAG_DO) != 0;

    USHORT query_flags = DNS_FLAG_RD;
    BOOLEAN use_query_flags = FALSE;
    if (queryLen >= (int)sizeof(DNS_WIRE_HEADER)) {
        query_flags = (USHORT)(_ntohs(((DNS_WIRE_HEADER*)queryPtr)->Flags) & (DNS_FLAG_RD | DNS_FLAG_CD));
        use_query_flags = TRUE;
    }

    ENCRYPTED_DNS_QUERY_OPTIONS options;
    memset(&options, 0, sizeof(options));
    options.DnsFlags = query_flags;
    options.EdnsPayloadSize = edns_payload;
    options.UseDnsFlags = use_query_flags;

    // Query encrypted DNS directly (don't use DNS_TryDoHQuery which only returns A/AAAA)
    DOH_RESULT encdns_result;
    BOOLEAN doh_ok = EncryptedDns_QueryEx(domain, qtype, do_flag, &options, &encdns_result);

    DNS_LogDnsQueryRawEncDnsQueryResult(domain, doh_ok, encdns_result.ProtocolUsed);

    // QueryEx returns a private copy, including on cache hits and shared queries.
    BYTE* response = encdns_result.RawResponse;
    const int capacity = sizeof(encdns_result.RawResponse);
    int response_len = 0;
    DNS_STATUS status = 0;

    if (doh_ok && encdns_result.Success) {
        status = DNSAPI_EncryptedStatus(&encdns_result);
        if ((do_flag || status || (qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA)) &&
                encdns_result.RawResponseLen >= sizeof(DNS_WIRE_HEADER)) {
            if (encdns_result.RawResponseLen > sizeof(encdns_result.RawResponse)) {
                *completionStatus = ERROR_INSUFFICIENT_BUFFER;
                return TRUE;
            }
            response_len = (int)encdns_result.RawResponseLen;
            if (queryLen >= (int)sizeof(DNS_WIRE_HEADER))
                ((DNS_WIRE_HEADER*)response)->TransactionID = ((const DNS_WIRE_HEADER*)queryPtr)->TransactionID;

            if (do_flag || status) {
                ULONG filteredA = 0, filteredAAAA = 0;
                DNS_Rebind_SanitizeDnsWireResponseKeepLengthNodata(
                    response, response_len, domain, FALSE, &filteredA, &filteredAAAA);
            }
            DNS_LogDnsQueryRawEncDnsRawResponseUsed(domain, qtype, response_len);
        } else if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA) {
            // For A/AAAA types, build IP list from encdns_result and use Socket_BuildDnsResponse
            LIST doh_list;
            List_Init(&doh_list);
            
            for (int i = 0; i < encdns_result.AnswerCount && i < 32; i++) {
                IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                if (entry) {
                    entry->Type = encdns_result.Answers[i].Type;
                    memcpy(&entry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
                    List_Insert_After(&doh_list, NULL, entry);
                }
            }

            DNS_Rebind_FilterIpEntryList(domain, &doh_list);
            
            const WCHAR* rebind_domain = domain;
            
            response_len = Socket_BuildDnsResponse(
                queryPtr,
                queryLen,
                &doh_list,
                FALSE,
                response,
                capacity,
                qtype,
                NULL,
                rebind_domain,
                edns_len > 0 ? edns_buffer : NULL,
                edns_len,
                NULL,
                NULL, encdns_result.TTL);
                
            // Free the temporary IP list
            DNS_FreeIPEntryList(&doh_list);
        }
    }

    if (response_len <= 0) {
        // EncDns is configured but we couldn't satisfy the request; return NXDOMAIN (no fallback).
        if (queryLen < 12)
            return FALSE;

        int copyLen = queryLen < capacity ? queryLen : capacity;
        memcpy(response, queryPtr, copyLen);

        // Set response flags to NXDOMAIN (0x8183)
        response[2] = 0x81;
        response[3] = 0x83;

        // Zero AN/NS/AR counts
        response[6] = 0;
        response[7] = 0;
        response[8] = 0;
        response[9] = 0;
        response[10] = 0;
        response[11] = 0;

        response_len = copyLen;
        status = DNS_ERROR_RCODE_NAME_ERROR;

        DNS_LogDnsQueryRawEncDnsBlocked(domain, qtype,
            encdns_result.ProtocolUsed, L"EncDns failed (no fallback)");
    } else if (status) {
        WCHAR sourceTag[64];
        DNS_FormatEncDnsSourceTag(sourceTag, ARRAYSIZE(sourceTag), L"DnsQueryRaw", encdns_result.ProtocolUsed);
        DNS_LogDnsQueryResultWithReason(sourceTag, domain, qtype, status, NULL, DNS_PASSTHROUGH_NO_MATCH);
    } else {
        USHORT answer_count = 0;
        if (response_len >= 8) {
            answer_count = _ntohs(*(USHORT*)(response + 6));
        }

        if (answer_count > 0) {
            // For logging, build temporary IP list from encdns_result
            LIST log_list;
            List_Init(&log_list);
            
            if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA) {
                for (int i = 0; i < encdns_result.AnswerCount && i < 32; i++) {
                    IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                    if (entry) {
                        entry->Type = encdns_result.Answers[i].Type;
                        memcpy(&entry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
                        List_Insert_After(&log_list, NULL, entry);
                    }
                }
            }
            
            DNS_LogDnsQueryRawEncDnsIntercepted(domain, qtype,
                encdns_result.ProtocolUsed, &log_list);
            DNS_FreeIPEntryList(&log_list);
        } else {
            DNS_LogDnsQueryRawEncDnsNoData(domain, qtype,
                encdns_result.ProtocolUsed, L"NODATA");
        }
    }

    *completionStatus = DNSAPI_CompleteDnsQueryRaw(pQueryRequest, response, response_len, status);
    if (!*completionStatus)
        *completionStatus = ERROR_NOT_ENOUGH_MEMORY;
    return TRUE;
}

static DNSAPI_RAW_PASSTHROUGH_CONTEXT* DNSAPI_PrepareRawPassthroughCallbackContext(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    const WCHAR* domain,
    USHORT qtype,
    DNS_PASSTHROUGH_REASON reason)
{
    if (!pQueryRequest || !pQueryRequest->queryCompletionCallback || !domain)
        return NULL;

    DNSAPI_RAW_PASSTHROUGH_CONTEXT* ctx = (DNSAPI_RAW_PASSTHROUGH_CONTEXT*)
        Dll_Alloc(sizeof(DNSAPI_RAW_PASSTHROUGH_CONTEXT));
    if (!ctx)
        return NULL;

    ctx->RefCount = 2;
    ctx->OriginalCallback = pQueryRequest->queryCompletionCallback;
    ctx->OriginalContext = pQueryRequest->queryContext;
    wcsncpy(ctx->Domain, domain, 255);
    ctx->Domain[255] = L'\0';
    ctx->QueryType = qtype;
    ctx->PassthroughReason = reason;

    pQueryRequest->queryCompletionCallback = DNSAPI_RawPassthroughCallbackWrapper;
    pQueryRequest->queryContext = ctx;
    return ctx;
}

static DNS_STATUS DNSAPI_PassthroughDnsQueryRawWithReason(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    PDNS_QUERY_RAW_CANCEL pCancelHandle,
    const WCHAR* domain,
    USHORT qtype,
    DNS_PASSTHROUGH_REASON reason,
    BOOLEAN tryEncryptedFirst)
{
    DNS_STATUS encryptedStatus;
    if (tryEncryptedFirst && DNSAPI_TryDoHForDnsQueryRaw(pQueryRequest, domain, qtype, &encryptedStatus))
        return encryptedStatus;

    if (!pQueryRequest)
        return __sys_DnsQueryRaw(pQueryRequest, pCancelHandle);

    DNS_QUERY_RAW_REQUEST localRequest = *pQueryRequest;
    DNSAPI_RAW_PASSTHROUGH_CONTEXT* ctx = DNSAPI_PrepareRawPassthroughCallbackContext(
        &localRequest, domain, qtype, reason);
    DNS_STATUS status = __sys_DnsQueryRaw(&localRequest, pCancelHandle);
    if (ctx) {
        if (status != DNS_REQUEST_PENDING)
            InterlockedDecrement(&ctx->RefCount);
        if (InterlockedDecrement(&ctx->RefCount) == 0)
            Dll_Free(ctx);
    }
    return status;
}

static BOOLEAN DNSAPI_HandleDnsQueryRawPolicy(
    PDNS_QUERY_RAW_REQUEST pQueryRequest,
    PDNS_QUERY_RAW_CANCEL pCancelHandle,
    const WCHAR* domain,
    USHORT qtype,
    DNS_STATUS* pStatusOut)
{
    if (!pQueryRequest || !domain || !*domain || !pStatusOut)
        return FALSE;

    size_t domain_len = wcslen(domain);
    if (domain_len == 0)
        return FALSE;

    WCHAR* domain_lwr = (WCHAR*)Dll_AllocTemp((domain_len + 4) * sizeof(WCHAR));
    if (!domain_lwr)
        return FALSE;

    wmemcpy(domain_lwr, domain, domain_len);
    domain_lwr[domain_len] = L'\0';
    _wcslwr(domain_lwr);

    DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
    if (DNS_IsExcludedEx(domain_lwr, &excludeMode)) {
        DNS_LogExclusion(domain_lwr);
        Dll_Free(domain_lwr);

        *pStatusOut = DNSAPI_PassthroughDnsQueryRawWithReason(
            pQueryRequest,
            pCancelHandle,
            domain,
            qtype,
            DNS_PASSTHROUGH_EXCLUDED,
            (excludeMode == DNS_EXCLUDE_RESOLVE_ENC));
        return TRUE;
    }

    PATTERN* found = NULL;
    if (DNS_FilterEnabled && DNS_DomainMatchPatternList(domain_lwr, domain_len, &DNS_FilterList, &found) > 0) {
        PVOID* aux = Pattern_Aux(found);
        if (aux && *aux) {
            extern BOOLEAN DNS_HasValidCertificate;
            if (!DNS_HasValidCertificate) {
                Dll_Free(domain_lwr);
                *pStatusOut = DNSAPI_PassthroughDnsQueryRawWithReason(
                    pQueryRequest,
                    pCancelHandle,
                    domain,
                    qtype,
                    DNS_PASSTHROUGH_NO_CERT,
                    TRUE);
                return TRUE;
            }

            LIST* pEntries = NULL;
            DNS_TYPE_FILTER* type_filter = NULL;
            DNS_GetFilterRuleData(aux, domain, &pEntries, &type_filter);

            if (!pEntries) {
                DNS_LogBlocked(L"DnsQueryRaw Blocked", domain, qtype,
                               L"Domain blocked (NXDOMAIN)");
                Dll_Free(domain_lwr);
                *pStatusOut = DNS_ERROR_RCODE_NAME_ERROR;
                return TRUE;
            }

            if (DNS_IsTypeNegated(type_filter, qtype)) {
                Dll_Free(domain_lwr);
                *pStatusOut = DNSAPI_PassthroughDnsQueryRawWithReason(
                    pQueryRequest,
                    pCancelHandle,
                    domain,
                    qtype,
                    DNS_PASSTHROUGH_TYPE_NEGATED,
                    TRUE);
                return TRUE;
            }

            if (!DNS_IsTypeInFilterList(type_filter, qtype)) {
                Dll_Free(domain_lwr);
                *pStatusOut = DNSAPI_PassthroughDnsQueryRawWithReason(
                    pQueryRequest,
                    pCancelHandle,
                    domain,
                    qtype,
                    DNS_PASSTHROUGH_TYPE_NOT_FILTERED,
                    TRUE);
                return TRUE;
            }

            if (DNS_CanSynthesizeResponse(qtype)) {
                BYTE response[512];
                USHORT answer_count = 0;
                int response_len = DNSAPI_BuildDnsQueryRawFilteredResponse(
                    pQueryRequest,
                    domain,
                    qtype,
                    pEntries,
                    type_filter,
                    response,
                    sizeof(response),
                    &answer_count);

                if (response_len > 0) {
                    Dll_Free(domain_lwr);
                    *pStatusOut = DNSAPI_CompleteDnsQueryRawFilteredResponse(
                        pQueryRequest,
                        domain,
                        qtype,
                        pEntries,
                        response,
                        response_len,
                        answer_count);
                    return TRUE;
                }
            }

            Dll_Free(domain_lwr);
            *pStatusOut = DNSAPI_CompleteDnsQueryRawNoDataResponse(
                pQueryRequest,
                domain,
                qtype);
            return TRUE;
        }
    }

    Dll_Free(domain_lwr);
    return FALSE;
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQueryRaw
//
// Hook for DnsQueryRaw - filters DNS queries using raw DNS packet format
// This API uses raw DNS wire format (RFC 1035) for both request and response
// Windows 10+ only - returns DNS_ERROR_CALL_NOT_IMPLEMENTED on older systems
//---------------------------------------------------------------------------

_FX DNS_STATUS WINAPI DNSAPI_DnsQueryRaw(
    PDNS_QUERY_RAW_REQUEST  pQueryRequest,
    PDNS_QUERY_RAW_CANCEL   pCancelHandle)
{
    if (!pQueryRequest) {
        return __sys_DnsQueryRaw(pQueryRequest, pCancelHandle);
    }

    // Parse domain name and query type
    // DnsQueryRaw supports two modes:
    // 1. Raw Packet Mode: dnsQueryRaw + dnsQueryRawSize (binary packet)
    // 2. Name/Type Mode: dnsQueryName + dnsQueryType (Windows builds packet)
    WCHAR domain[256] = { 0 };
    USHORT qtype = 0;
    BOOLEAN parsed = FALSE;

    // Try Name/Type Mode first (simpler)
    if (pQueryRequest->dnsQueryName && pQueryRequest->dnsQueryType) {
        size_t nameLen = wcslen(pQueryRequest->dnsQueryName);
        if (nameLen > 0 && nameLen < 256) {
            wcscpy(domain, pQueryRequest->dnsQueryName);
            qtype = pQueryRequest->dnsQueryType;
            parsed = TRUE;
        }
    }
    // Try Raw Packet Mode
    else if (pQueryRequest->dnsQueryRaw && pQueryRequest->dnsQueryRawSize > 0) {
        if (Socket_ParseDnsQuery(pQueryRequest->dnsQueryRaw, pQueryRequest->dnsQueryRawSize,
                                 domain, 256, &qtype)) {
            parsed = TRUE;
        }
    }

    if (!parsed) {
        return __sys_DnsQueryRaw(pQueryRequest, pCancelHandle);
    }

    if (DNS_HasResolverRules() && !DNS_IsValidQueryName(domain)) {
        BYTE tempQuery[512];
        const BYTE* queryPtr = NULL;
        int queryLen = 0;
        if (DNSAPI_GetQueryPacketForRaw(pQueryRequest, domain, qtype,
                                        tempQuery, sizeof(tempQuery), &queryPtr, &queryLen) &&
            queryPtr && queryLen >= (int)sizeof(DNS_WIRE_HEADER)) {
            BYTE response[512];
            int copyLen = (queryLen < (int)sizeof(response)) ? queryLen : (int)sizeof(response);
            memcpy(response, queryPtr, copyLen);
            response[2] = 0x81;
            response[3] = 0x83;
            response[6] = 0;
            response[7] = 0;
            response[8] = 0;
            response[9] = 0;
            response[10] = 0;
            response[11] = 0;

            DNS_LogBlocked(L"DnsQueryRaw Blocked", domain, qtype, L"Invalid hostname");
            DNS_STATUS completeStatus = DNSAPI_CompleteDnsQueryRaw(
                pQueryRequest, response, copyLen, DNS_ERROR_RCODE_NAME_ERROR);
            if (completeStatus == DNS_REQUEST_PENDING)
                return DNS_REQUEST_PENDING;
        }

        return DNS_ERROR_RCODE_NAME_ERROR;
    }

    DNS_STATUS policyStatus = 0;
    if (DNSAPI_HandleDnsQueryRawPolicy(
            pQueryRequest,
            pCancelHandle,
            domain,
            qtype,
            &policyStatus)) {
        return policyStatus;
    }

    // No filter match - passthrough
    DNS_STATUS encryptedStatus;
    if (DNSAPI_TryDoHForDnsQueryRaw(pQueryRequest, domain, qtype, &encryptedStatus))
        return encryptedStatus;

    DNS_LogSimple(L"DnsQueryRaw Passthrough", domain, qtype, NULL);

    return DNSAPI_PassthroughDnsQueryRawWithReason(
        pQueryRequest,
        pCancelHandle,
        domain,
        qtype,
        DNS_PASSTHROUGH_NO_MATCH,
        FALSE);
}

//---------------------------------------------------------------------------
// DNSAPI_DnsQueryRawResultFree
//
// Hook for DnsQueryRawResultFree - frees results from DnsQueryRaw
//---------------------------------------------------------------------------

_FX VOID WINAPI DNSAPI_DnsQueryRawResultFree(
    PDNS_QUERY_RAW_RESULT   pQueryResults)
{
    if (!pQueryResults)
        return;

    DNS_LogDebugDnsApiRawResultFree(pQueryResults);

    // Free the raw response buffer if present
    if (pQueryResults->queryRawResponse) {
        LocalFree(pQueryResults->queryRawResponse);
    }

    // Free DNS_RECORD list if present (our synthesized records have marker)
    if (pQueryResults->queryRecords) {
        DNSAPI_DnsRecordListFree(pQueryResults->queryRecords, 1);  // DnsFreeRecordList
    }

    // Free the result structure itself
    LocalFree(pQueryResults);
}

//---------------------------------------------------------------------------
// DNSAPI_DnsRecordListFree
//
// Hook for DnsRecordListFree - ensures proper cleanup of filtered records
// Detects our synthesized records (marked with 0x53424945 'SBIE' in dwReserved)
// and frees them with LocalFree instead of calling dnsapi.dll's internal free
//---------------------------------------------------------------------------

_FX VOID WINAPI DNSAPI_DnsRecordListFree(
    PVOID           pRecordList,
    INT             FreeType)
{
    if (!pRecordList)
        return;

    PDNSAPI_DNS_RECORD pRecord = (PDNSAPI_DNS_RECORD)pRecordList;
    
    // Check if this is our synthesized record by checking the magic marker
    // Our records have dwReserved = 0x53424945 ('SBIE')
    if (pRecord->dwReserved == 0x53424945) {
        // This is our synthesized record - free with LocalFree
        DNS_LogDebugDnsApiRecordFree(pRecordList, FreeType, TRUE);

        // Free all records in the linked list
        while (pRecord) {
            PDNSAPI_DNS_RECORD pNext = pRecord->pNext;
            
            // Free the domain name string
            if (pRecord->pName)
                LocalFree(pRecord->pName);
            
            // Free the record structure itself
            LocalFree(pRecord);
            
            pRecord = pNext;
        }
        return;
    }

    // Not our record - pass to real DnsRecordListFree
    DNS_LogDebugDnsApiRecordFree(pRecordList, FreeType, FALSE);

    __sys_DnsRecordListFree(pRecordList, FreeType);
}

//---------------------------------------------------------------------------
// DNSAPI_DnsCancelQuery
//
// Hook for DnsCancelQuery - allows cancellation of pending async queries
// This is a simple passthrough as cancellation doesn't need filtering
//---------------------------------------------------------------------------

_FX DNS_STATUS WINAPI DNSAPI_DnsCancelQuery(
    PDNS_QUERY_CANCEL       pCancelHandle)
{
    if (!__sys_DnsCancelQuery) {
        return DNS_ERROR_NOT_UNIQUE;  // Should not happen
    }

    // Simple passthrough - cancellation doesn't need filtering
    return __sys_DnsCancelQuery(pCancelHandle);
}


//---------------------------------------------------------------------------
// WSA_BuildAddrInfoList
//
// Helper function to build ADDRINFOW linked list from IP entries
// Returns synthesized ADDRINFOW chain, or NULL on failure
// Reports native service-resolution errors separately from address-list failures.
// Caller must free with FreeAddrInfoW (our hook will detect and free properly)
//---------------------------------------------------------------------------

static PADDRINFOW WSA_BuildAddrInfoList(
    const WCHAR* pNodeName,
    const WCHAR* pServiceName,
    const ADDRINFOW* pHints,
    LIST* pEntries,
    const WCHAR* pCanonName,
    INT* serviceErrorOut)
{
    if (serviceErrorOut)
        *serviceErrorOut = 0;
    if (!pEntries || !List_Head(pEntries))
        return NULL;

    int requestedFamily = pHints ? pHints->ai_family : AF_UNSPEC;
    BOOLEAN rebindEnabled = pNodeName && DNS_Rebind_IsEnabledForDomain(pNodeName);
    const WCHAR* canonName = pCanonName ? pCanonName : pNodeName;
    BOOLEAN wantCanonName = (pCanonName && pCanonName[0]) || (pHints && (pHints->ai_flags & AI_CANONNAME));
    BOOLEAN needed[2] = { FALSE, FALSE };
    WCHAR filtered_msg[512] = L"";
    for (IP_ENTRY* entry = (IP_ENTRY*)List_Head(pEntries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
        if ((entry->Type != AF_INET && entry->Type != AF_INET6) ||
            (requestedFamily != AF_UNSPEC && requestedFamily != entry->Type))
            continue;
        if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(pNodeName, &entry->IP, entry->Type)) {
            DNS_Rebind_AppendFilteredIpMsg(filtered_msg, ARRAYSIZE(filtered_msg), entry->Type, &entry->IP);
            continue;
        }
        needed[entry->Type == AF_INET6 ? 1 : 0] = TRUE;
    }
    DNS_LogRebindFilteredIps(pNodeName, filtered_msg);
    if (!needed[0] && !needed[1])
        return NULL;
    if (pNodeName && canonName && wantCanonName && wcscmp(pNodeName, canonName) != 0)
        DNS_LogGetAddrInfoCanonnameOverride(pNodeName, canonName);

    PADDRINFOW templates[2] = { NULL, NULL };
    INT familyErrors[2] = { WSANO_DATA, WSANO_DATA };
    PADDRINFOW head = NULL, tail = NULL;
    INT error = WSANO_RECOVERY;
    HANDLE heap = DNS_GetFilterHeap();
    if (!heap || !__sys_GetAddrInfoW || !__sys_FreeAddrInfoW)
        goto cleanup;

    // Numeric hosts validate the service and tuple without resolving the real hostname.
    // Include NULL services: unspecified socket/protocol hints still need native defaults.
    for (int i = 0; i < 2; ++i) {
        if (!needed[i])
            continue;
        ADDRINFOW serviceHints = {0};
        serviceHints.ai_family = i ? AF_INET6 : AF_INET;
        serviceHints.ai_socktype = pHints ? pHints->ai_socktype : 0;
        serviceHints.ai_protocol = pHints ? pHints->ai_protocol : 0;
        serviceHints.ai_flags = AI_NUMERICHOST | (pHints ? pHints->ai_flags & AI_NUMERICSERV : 0);
        error = __sys_GetAddrInfoW(i ? L"::" : L"0.0.0.0", pServiceName, &serviceHints, &templates[i]);
        familyErrors[i] = error;
        if (error && error != WSAEAFNOSUPPORT && error != WSANO_DATA && error != WSAHOST_NOT_FOUND)
            goto cleanup;
    }
    error = 0;
    for (IP_ENTRY* entry = (IP_ENTRY*)List_Head(pEntries); entry; entry = (IP_ENTRY*)List_Next(entry)) {
        if ((entry->Type != AF_INET && entry->Type != AF_INET6) ||
            (requestedFamily != AF_UNSPEC && requestedFamily != entry->Type))
            continue;
        if (rebindEnabled && DNS_Rebind_ShouldFilterIpForDomain(pNodeName, &entry->IP, entry->Type))
            continue;
        SIZE_T addrSize = entry->Type == AF_INET6 ? sizeof(SOCKADDR_IN6_LH) : sizeof(SOCKADDR_IN);
        for (PADDRINFOW tuple = templates[entry->Type == AF_INET6 ? 1 : 0]; tuple; tuple = tuple->ai_next) {
            if (tuple->ai_family != entry->Type || !tuple->ai_addr || tuple->ai_addrlen < addrSize)
                continue;
            SIZE_T nameSize = !head && wantCanonName && canonName ? (wcslen(canonName) + 1) * sizeof(WCHAR) : 0;
            BYTE* block = (BYTE*)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(ADDRINFOW) + addrSize + nameSize);
            if (!block) {
                error = WSA_NOT_ENOUGH_MEMORY;
                goto cleanup;
            }
            PADDRINFOW info = (PADDRINFOW)block;
            info->ai_family = entry->Type;
            info->ai_socktype = tuple->ai_socktype;
            info->ai_protocol = tuple->ai_protocol;
            info->ai_addrlen = addrSize;
            info->ai_addr = (struct sockaddr*)(block + sizeof(ADDRINFOW));
            memcpy(info->ai_addr, tuple->ai_addr, addrSize);
            if (entry->Type == AF_INET6)
                memcpy(((SOCKADDR_IN6_LH*)info->ai_addr)->sin6_addr.u.Byte, entry->IP.Data, 16);
            else
                ((SOCKADDR_IN*)info->ai_addr)->sin_addr.S_un.S_addr = entry->IP.Data32[3];
            if (nameSize) {
                info->ai_flags = AI_CANONNAME;
                info->ai_canonname = (PWSTR)(block + sizeof(ADDRINFOW) + addrSize);
                memcpy(info->ai_canonname, canonName, nameSize);
            }
            if (tail)
                tail->ai_next = info;
            else
                head = info;
            tail = info;
        }
    }
    if (!head)
        error = familyErrors[needed[0] ? 0 : 1] ? familyErrors[needed[0] ? 0 : 1] : WSANO_DATA;
cleanup:
    for (int i = 0; i < 2; ++i) {
        if (templates[i])
            __sys_FreeAddrInfoW(templates[i]);
    }
    if (error) {
        WSA_FreeAddrInfoW(head);
        head = NULL;
        if (serviceErrorOut)
            *serviceErrorOut = error;
    }
    if (DNS_DebugFlag && head)
        GAI_LogDebugResultDump(head);
    return head;
}
//---------------------------------------------------------------------------
// WSA_BuildIPEntryListFromAddrInfoW / ExW
//
// Helper functions to extract resolved IP addresses from system addrinfo results
// into a temporary IP_ENTRY list for logging.
//---------------------------------------------------------------------------

static void WSA_BuildIPEntryListFromAddrInfoW(PADDRINFOW pResult, LIST* pListOut)
{
    if (!pListOut)
        return;
    List_Init(pListOut);
    if (!pResult)
        return;

    for (PADDRINFOW p = pResult; p; p = p->ai_next) {
        if (!p->ai_addr)
            continue;

        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(SOCKADDR_IN)) {
            SOCKADDR_IN* pAddr4 = (SOCKADDR_IN*)p->ai_addr;
            IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
            if (!entry)
                continue;
            memset(entry, 0, sizeof(*entry));
            entry->Type = AF_INET;
            entry->IP.Data32[3] = pAddr4->sin_addr.S_un.S_addr;
            List_Insert_After(pListOut, NULL, entry);
        }
        else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(SOCKADDR_IN6_LH)) {
            SOCKADDR_IN6_LH* pAddr6 = (SOCKADDR_IN6_LH*)p->ai_addr;
            IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
            if (!entry)
                continue;
            memset(entry, 0, sizeof(*entry));
            entry->Type = AF_INET6;
            memcpy(entry->IP.Data, pAddr6->sin6_addr.u.Byte, 16);
            List_Insert_After(pListOut, NULL, entry);
        }
    }
}

static void WSA_BuildIPEntryListFromAddrInfoExW(PADDRINFOEXW pResult, LIST* pListOut)
{
    if (!pListOut)
        return;
    List_Init(pListOut);
    if (!pResult)
        return;

    for (PADDRINFOEXW p = pResult; p; p = p->ai_next) {
        if (!p->ai_addr)
            continue;

        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(SOCKADDR_IN)) {
            SOCKADDR_IN* pAddr4 = (SOCKADDR_IN*)p->ai_addr;
            IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
            if (!entry)
                continue;
            memset(entry, 0, sizeof(*entry));
            entry->Type = AF_INET;
            entry->IP.Data32[3] = pAddr4->sin_addr.S_un.S_addr;
            List_Insert_After(pListOut, NULL, entry);
        }
        else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(SOCKADDR_IN6_LH)) {
            SOCKADDR_IN6_LH* pAddr6 = (SOCKADDR_IN6_LH*)p->ai_addr;
            IP_ENTRY* entry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
            if (!entry)
                continue;
            memset(entry, 0, sizeof(*entry));
            entry->Type = AF_INET6;
            memcpy(entry->IP.Data, pAddr6->sin6_addr.u.Byte, 16);
            List_Insert_After(pListOut, NULL, entry);
        }
    }
}

//---------------------------------------------------------------------------
// DNS_IsIPAddress
//
// Check if a string is an IP address (IPv4 or IPv6)
// Returns: TRUE if string is an IP address, FALSE if it's a hostname
//---------------------------------------------------------------------------

static BOOLEAN DNS_ParseStrictIpLiteral(const WCHAR* str, IP_ADDRESS* ip_out, USHORT* af_out)
{
    return NetFw_ParseIpLiteral(str, ip_out, af_out);
}

static BOOLEAN DNS_IsIPAddress(const WCHAR* str)
{
    return DNS_ParseStrictIpLiteral(str, NULL, NULL);
}

//---------------------------------------------------------------------------
// DNS_IsValidQueryName
//
// Returns TRUE if the name is a valid DNS query target: either an IP address
// literal or a well-formed DNS hostname.  This is the inverse of the repeated
// "!DNS_IsIPAddress(x) && !DNS_IsValidDnsName(x)" idiom used throughout the
// filtering hooks to reject garbage input early.
//---------------------------------------------------------------------------

static BOOLEAN DNS_IsValidQueryName(const WCHAR* name)
{
    if (!name || !*name) return FALSE;
    return DNS_IsIPAddress(name) || DNS_IsValidDnsName(name);
}

//---------------------------------------------------------------------------
// DNS_IsIPv4MappedIPv6Literal
//
// Detect common IPv4-mapped IPv6 literal forms used by tools like ping:
//   ::ffff:1.2.3.4
//   [::ffff:1.2.3.4]
//
// When callers use AF_UNSPEC, treating these as IPv4 better matches Windows
// behavior (unsandboxed ping prints "Pinging 1.2.3.4").
//---------------------------------------------------------------------------

static BOOLEAN DNS_IsIPv4MappedIPv6Literal(const WCHAR* str)
{
    if (!str || !*str)
        return FALSE;

    const WCHAR* s = str;
    if (*s == L'[') {
        size_t len = wcslen(s);
        if (len >= 2 && s[len - 1] == L']')
            s++;
    }

    // Require dotted-quad tail.
    if (!wcschr(s, L'.'))
        return FALSE;

    // Case-insensitive prefix check for "::ffff:".
    if (_wcsnicmp(s, L"::ffff:", 7) == 0)
        return TRUE;

    return FALSE;
}

//---------------------------------------------------------------------------
// Private/local IP matching helpers (TemplateDnsRebindProtection defaults)
//---------------------------------------------------------------------------

#define DNS_PIP_RULE_MAX 64
typedef struct _DNS_PIP_RULE {
    IP_MATCH_SPEC address;
} DNS_PIP_RULE;

static DNS_PIP_RULE DNS_PipRules[DNS_PIP_RULE_MAX];
static ULONG DNS_PipRuleCount = 0;
static volatile LONG DNS_PipRulesInitState = 0; // 0=uninitialized, 1=initializing, 2=initialized

static BOOLEAN DNS_LoadPipRule(const WCHAR* value, ULONG level, ULONG index, void* param)
{
    UNREFERENCED_PARAMETER(level);
    UNREFERENCED_PARAMETER(index);
    UNREFERENCED_PARAMETER(param);

    BOOLEAN enabled = FALSE;
    const WCHAR* options = NULL;
    if (!Config_ParseTaggedBool(value, &enabled, &options) || !enabled || !options)
        return TRUE;

    const WCHAR* address = NULL;
    ULONG address_len = 0;
    if (!SbieDll_FindTagValuePtr(options, L"Address", &address, &address_len, L'=', L';') ||
        address_len == 0 || address_len >= 256)
        return TRUE;

    WCHAR address_buf[256];
    wmemcpy(address_buf, address, address_len);
    address_buf[address_len] = L'\0';

    IP_MATCH_SPEC address_spec;
    if (!NetFw_ParseIpSpec(address_buf, &address_spec))
        return TRUE;

    if (DNS_PipRuleCount < DNS_PIP_RULE_MAX) {
        DNS_PipRules[DNS_PipRuleCount].address = address_spec;
        DNS_PipRuleCount++;
    }

    return TRUE;
}

static void DNS_LoadPipRulesFromTemplate(void)
{
    LONG state = InterlockedCompareExchange(&DNS_PipRulesInitState, 0, 0);
    if (state == 2)
        return;

    if (InterlockedCompareExchange(&DNS_PipRulesInitState, 1, 0) != 0) {
        while (InterlockedCompareExchange(&DNS_PipRulesInitState, 0, 0) == 1)
            Sleep(0);
        return;
    }

    Config_EnumTaggedSettingsForImageNameExact(
        L"TemplateDnsRebindProtection",
        L"FilterDnsIP",
        Dll_ImageName,
        DNS_LoadPipRule,
        NULL);

    InterlockedExchange(&DNS_PipRulesInitState, 2);
}

static BOOLEAN DNS_PipRulesMatchIp(const IP_ADDRESS* ip, USHORT af)
{
    if (!ip)
        return FALSE;

    DNS_LoadPipRulesFromTemplate();

    if (af == AF_INET6 && NetFw_IsIpv4MappedAddress(ip))
        af = AF_INET;
    if (af != AF_INET && af != AF_INET6)
        return FALSE;

    if (DNS_PipRuleCount > 0) {
        for (ULONG i = 0; i < DNS_PipRuleCount; ++i) {
            const DNS_PIP_RULE* rule = &DNS_PipRules[i];
            if (NetFw_MatchIpSpec(&rule->address, ip, af))
                return TRUE;
        }

        return FALSE;
    }

    if (af == AF_INET) {
        const BYTE b0 = ip->Data[12];
        const BYTE b1 = ip->Data[13];
        if (b0 == 10 || b0 == 127)
            return TRUE;
        if (b0 == 172 && b1 >= 16 && b1 <= 31)
            return TRUE;
        if (b0 == 192 && b1 == 168)
            return TRUE;
        return FALSE;
    }

    if (af == AF_INET6) {
        BOOLEAN is_loopback = TRUE;
        for (int i = 0; i < 15; ++i) {
            if (ip->Data[i] != 0) {
                is_loopback = FALSE;
                break;
            }
        }
        if (is_loopback && ip->Data[15] == 1)
            return TRUE;

        if (ip->Data[0] == 0xFC || ip->Data[0] == 0xFD)
            return TRUE;
    }

    return FALSE;
}

static BOOLEAN DNS_IsPrivateIpLiteral(const WCHAR* domain)
{
    if (!domain || !*domain)
        return FALSE;

    USHORT af = 0;
    IP_ADDRESS ip = { 0 };
    if (!DNS_ParseStrictIpLiteral(domain, &ip, &af))
        return FALSE;

    return DNS_PipRulesMatchIp(&ip, af);
}

static BOOLEAN DNS_IsStrictPrivateOrLoopbackIp(const IP_ADDRESS* ip, USHORT af)
{
    if (!ip)
        return FALSE;

    if (af == AF_INET) {
        const BYTE b0 = ip->Data[12];
        const BYTE b1 = ip->Data[13];
        const BYTE b2 = ip->Data[14];
        const BYTE b3 = ip->Data[15];

        // RFC 1918 private, loopback, and local-use special IPv4 ranges.
        // - 10/8, 172.16/12, 192.168/16, 127/8
        // - 169.254/16 (link-local)
        // - 0.0.0.0/32 (unspecified)
        // - 255.255.255.255/32 (limited broadcast)
        if (b0 == 10 || b0 == 127)
            return TRUE;
        if (b0 == 172 && b1 >= 16 && b1 <= 31)
            return TRUE;
        if (b0 == 192 && b1 == 168)
            return TRUE;
        if (b0 == 169 && b1 == 254)
            return TRUE;
        if (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0)
            return TRUE;
        if (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255)
            return TRUE;
        return FALSE;
    }

    if (af == AF_INET6) {
        BOOLEAN is_loopback = TRUE;
        BOOLEAN is_unspecified = TRUE;
        for (int i = 0; i < 15; ++i) {
            if (ip->Data[i] != 0) {
                is_loopback = FALSE;
                is_unspecified = FALSE;
                break;
            }
        }
        if (is_unspecified && ip->Data[15] == 0)
            return TRUE;
        if (is_loopback && ip->Data[15] == 1)
            return TRUE;

        // fc00::/7 (ULA)
        if (ip->Data[0] == 0xFC || ip->Data[0] == 0xFD)
            return TRUE;

        // fe80::/10 (link-local unicast)
        if (ip->Data[0] == 0xFE && (ip->Data[1] & 0xC0) == 0x80)
            return TRUE;
    }

    return FALSE;
}

static BOOLEAN DNS_ParseIpv4Arpa(const WCHAR* domain, IP_ADDRESS* ip_out)
{
    if (!domain || !ip_out)
        return FALSE;

    WCHAR tmp[256];
    size_t len = wcslen(domain);
    if (len >= ARRAYSIZE(tmp))
        return FALSE;
    wmemcpy(tmp, domain, len + 1);

    // Strip trailing dot
    if (len > 0 && tmp[len - 1] == L'.')
        tmp[--len] = L'\0';

    const WCHAR suffix[] = L".in-addr.arpa";
    size_t suffix_len = ARRAYSIZE(suffix) - 1;
    if (len <= suffix_len)
        return FALSE;
    if (_wcsicmp(tmp + len - suffix_len, suffix) != 0)
        return FALSE;

    tmp[len - suffix_len] = L'\0';

    WCHAR* labels[4] = { 0 };
    int count = 0;
    WCHAR* p = tmp;
    while (p && *p && count < 4) {
        labels[count++] = p;
        WCHAR* dot = wcschr(p, L'.');
        if (!dot)
            break;
        if (count == 4)
            return FALSE;
        *dot = L'\0';
        p = dot + 1;
    }

    if (count != 4)
        return FALSE;

    BYTE octets[4] = { 0 };
    for (int i = 0; i < 4; ++i) {
        WCHAR* s = labels[i];
        if (!s || !*s)
            return FALSE;
        int val = 0;
        for (const WCHAR* c = s; *c; ++c) {
            if (*c < L'0' || *c > L'9')
                return FALSE;
            val = (val * 10) + (*c - L'0');
            if (val > 255)
                return FALSE;
        }
        octets[i] = (BYTE)val;
    }

    memset(ip_out, 0, sizeof(*ip_out));
    ip_out->Data[12] = octets[3];
    ip_out->Data[13] = octets[2];
    ip_out->Data[14] = octets[1];
    ip_out->Data[15] = octets[0];
    return TRUE;
}

static BOOLEAN DNS_ParseIpv6Arpa(const WCHAR* domain, IP_ADDRESS* ip_out)
{
    if (!domain || !ip_out)
        return FALSE;

    WCHAR tmp[512];
    size_t len = wcslen(domain);
    if (len >= ARRAYSIZE(tmp))
        return FALSE;
    wmemcpy(tmp, domain, len + 1);

    if (len > 0 && tmp[len - 1] == L'.')
        tmp[--len] = L'\0';

    const WCHAR suffix[] = L".ip6.arpa";
    size_t suffix_len = ARRAYSIZE(suffix) - 1;
    if (len <= suffix_len)
        return FALSE;
    if (_wcsicmp(tmp + len - suffix_len, suffix) != 0)
        return FALSE;

    tmp[len - suffix_len] = L'\0';

    WCHAR* labels[32] = { 0 };
    int count = 0;
    WCHAR* p = tmp;
    while (p && *p && count < 32) {
        labels[count++] = p;
        WCHAR* dot = wcschr(p, L'.');
        if (!dot)
            break;
        if (count == 32)
            return FALSE;
        *dot = L'\0';
        p = dot + 1;
    }

    if (count != 32)
        return FALSE;

    memset(ip_out, 0, sizeof(*ip_out));

    for (int i = 0; i < 32; ++i) {
        WCHAR* s = labels[i];
        if (!s || wcslen(s) != 1)
            return FALSE;
        WCHAR ch = s[0];
        int val = 0;
        if (ch >= L'0' && ch <= L'9')
            val = ch - L'0';
        else if (ch >= L'a' && ch <= L'f')
            val = 10 + (ch - L'a');
        else if (ch >= L'A' && ch <= L'F')
            val = 10 + (ch - L'A');
        else
            return FALSE;

        int byte_index = 15 - (i / 2);
        if ((i % 2) == 0)
            ip_out->Data[byte_index] |= (BYTE)val;
        else
            ip_out->Data[byte_index] |= (BYTE)(val << 4);
    }

    return TRUE;
}

static BOOLEAN DNS_IsLocalReverseDnsName(const WCHAR* domain)
{
    if (!domain || !*domain)
        return FALSE;

    IP_ADDRESS ip = { 0 };
    if (DNS_ParseIpv4Arpa(domain, &ip))
        return DNS_IsStrictPrivateOrLoopbackIp(&ip, AF_INET);

    if (DNS_ParseIpv6Arpa(domain, &ip))
        return DNS_IsStrictPrivateOrLoopbackIp(&ip, AF_INET6);

    return FALSE;
}

//---------------------------------------------------------------------------
// DNS_TryDoHQuery
//
// Helper function to attempt EncDns query for passthrough domains
// Returns: TRUE if EncDns succeeded and pResult contains valid response
//          FALSE if EncDns disabled, failed, or no results
// 
// Used by: DnsQuery_A, DnsQuery_W, DnsQuery_UTF8, GetAddrInfoW
//
// Note: EncDns (EncryptedDnsServer) requires a valid certificate.
//---------------------------------------------------------------------------

static BOOLEAN DNS_TryDoHQuery(
    const WCHAR* domain,
    USHORT qtype,
    LIST* pListOut,  // Output: IP_ENTRY list
    DOH_RESULT* pFullResult)  // Output: Full EncDnsresult (including CNAME)
{
    if (!EncryptedDns_IsEnabled() || !domain || !pListOut) {
        return FALSE;
    }

    if (!DNS_IsValidQueryName(domain)) {
        DNS_LogEncDnsInvalidHostname(domain);
        return FALSE;
    }

    // Skip encrypted DNS for IP address queries (except PTR queries)
    // IP addresses should NOT need DNS resolution - synthesize a response directly
    // Examples: ping 1.1.1.1, tracert 8.8.8.8
    if (qtype != DNS_TYPE_PTR && DNS_IsIPAddress(domain)) {
        if (DNS_DebugFlag && (qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA)) {
            DNS_LogEncDnsIpLiteralSynthesized(qtype, domain);
        }
        
        // Synthesize a response with the IP address itself
        List_Init(pListOut);
        if (pFullResult) {
            memset(pFullResult, 0, sizeof(DOH_RESULT));
            pFullResult->Success = TRUE;
            pFullResult->Status = 0;
            pFullResult->TTL = 300;  // 5 minute TTL for IP literals
        }
        
        // Parse the IP address
        IP_ADDRESS ip = { 0 };

        // Special-case ::ffff:a.b.c.d when caller asked for A.
        // Our generic parser treats any ':' as IPv6; for AF_UNSPEC we want
        // to behave like Windows tools and treat this as IPv4.
        if (qtype == DNS_TYPE_A && DNS_IsIPv4MappedIPv6Literal(domain)) {
            const WCHAR* s = domain;
            if (*s == L'[') {
                size_t len = wcslen(s);
                if (len >= 2 && s[len - 1] == L']')
                    s++;
            }

            const WCHAR* lastColon = wcsrchr(s, L':');
            if (lastColon && lastColon[1]) {
                struct in_addr v4;
                if (_inet_aton(lastColon + 1, &v4) == 1) {
                    memset(&ip, 0, sizeof(ip));
                    memcpy(&ip.Data[12], &v4, 4);

                    IP_ENTRY* pEntry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                    if (pEntry) {
                        pEntry->Type = AF_INET;
                        memcpy(&pEntry->IP, &ip, sizeof(IP_ADDRESS));
                        List_Insert_After(pListOut, NULL, pEntry);
                    }

                    if (pFullResult) {
                        pFullResult->AnswerCount = 1;
                        pFullResult->Answers[0].Type = AF_INET;
                        memcpy(&pFullResult->Answers[0].IP, &ip, sizeof(IP_ADDRESS));
                    }

                    return TRUE;
                }
            }

            return FALSE;
        }
        
        // Parse a strict IPv4 or IPv6 literal, including bracketed IPv6.
        USHORT addr_type = 0;
        if (NetFw_ParseIpLiteral(domain, &ip, &addr_type)) {
            
            // Only return result if query type matches the parsed address type
            if ((qtype == DNS_TYPE_A && addr_type == AF_INET) ||
                (qtype == DNS_TYPE_AAAA && addr_type == AF_INET6)) {
                
                IP_ENTRY* pEntry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
                if (pEntry) {
                    pEntry->Type = addr_type;  // Use actual parsed type
                    memcpy(&pEntry->IP, &ip, sizeof(IP_ADDRESS));
                    List_Insert_After(pListOut, NULL, pEntry);
                }
                
                if (pFullResult) {
                    pFullResult->AnswerCount = 1;
                    pFullResult->Answers[0].Type = addr_type;  // Use actual parsed type
                    memcpy(&pFullResult->Answers[0].IP, &ip, sizeof(IP_ADDRESS));
                }
                
                return TRUE;
            } else {
                // Query type doesn't match address type - return success with empty result
                return TRUE;
            }
        }
        
        return FALSE;  // Parsing failed, let system DNS handle it
    }

    // For non-A/AAAA queries, return success with empty result (NODATA)
    // This ensures EncDns-only mode doesn't leak non-address queries to system DNS
    // The caller will see an empty result, which is the correct response for
    // APIs like GetAddrInfo that only return addresses
    if (qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA) {
        List_Init(pListOut);
        if (pFullResult) {
            memset(pFullResult, 0, sizeof(DOH_RESULT));
            pFullResult->Success = TRUE;
            pFullResult->Status = 0;  // NOERROR but no records
            pFullResult->AnswerCount = 0;
        }
        return TRUE;  // Success with empty result
    }

    DOH_RESULT encdns_result;
    memset(&encdns_result, 0, sizeof(encdns_result));
    // EncryptedDns_Query handles all error cases internally (backend unavailable, query timeout, etc.)
    // and returns FALSE on failure. This prevents crashes from uninitialized backends.
    if (!EncryptedDns_Query(domain, qtype, FALSE, &encdns_result)) {
        return FALSE;
    }

    // Always return the full result (for logging) even on NXDOMAIN/NODATA.
    if (pFullResult) {
        memcpy(pFullResult, &encdns_result, sizeof(DOH_RESULT));
    }

    // Don't follow CNAME for passthrough queries - return EncDns response as-is
    // The EncDns server already resolved any CNAME and returned both CNAME and A records
    // Following CNAME here causes issues and duplication
    
    // Check for failure cases
    if (!encdns_result.Success || encdns_result.Status != 0) {
        return FALSE;
    }

    // Convert DOH_RESULT to IP_ENTRY list
    List_Init(pListOut);
    for (int i = 0; i < encdns_result.AnswerCount; i++) {
        IP_ENTRY* pEntry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
        if (pEntry) {
            pEntry->Type = encdns_result.Answers[i].Type;
            memcpy(&pEntry->IP, &encdns_result.Answers[i].IP, sizeof(IP_ADDRESS));
            List_Insert_After(pListOut, NULL, pEntry);
        }
    }

    DNS_Rebind_FilterIpEntryList(domain, pListOut);

    // Return TRUE even for empty result (NODATA/CNAME-only)
    // This is a valid DNS response - domain exists but has no records of requested type
    // Examples: AAAA query for a domain with only A records, or CNAME pointing to IPv4-only target
    return TRUE;
}

//---------------------------------------------------------------------------
// DNS_FreeIPEntryList
//
// Helper function to free IP_ENTRY list created by DNS_TryDoHQuery
//---------------------------------------------------------------------------

static void DNS_FreeIPEntryList(LIST* pList)
{
    if (!pList) return;
    
    IP_ENTRY* pEntry = (IP_ENTRY*)List_Head(pList);
    while (pEntry) {
        IP_ENTRY* pNext = (IP_ENTRY*)List_Next(pEntry);
        Dll_Free(pEntry);
        pEntry = pNext;
    }
}

static void DNS_Rebind_FilterIpEntryList(const WCHAR* domain, LIST* pList)
{
    if (!domain || !domain[0] || !pList)
        return;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return;

    ULONG filtered = 0;
    WCHAR filtered_msg[512];
    filtered_msg[0] = L'\0';

    IP_ENTRY* entry = (IP_ENTRY*)List_Head(pList);
    while (entry) {
        IP_ENTRY* next = (IP_ENTRY*)List_Next(entry);
        if (DNS_Rebind_ShouldFilterIpForDomain(domain, &entry->IP, entry->Type)) {
            DNS_Rebind_AppendFilteredIpMsg(
                filtered_msg,
                (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                entry->Type,
                &entry->IP);
            List_Remove(pList, entry);
            Dll_Free(entry);
            ++filtered;
        }
        entry = next;
    }

    if (filtered) {
        DNS_LogRebindFilteredIps(domain, filtered_msg);
    }
}

//---------------------------------------------------------------------------
// DNS_DoHQueryForFamily
//
// Unified EncDns query helper for address-family-based lookups (GetAddrInfo style)
// Handles AF_UNSPEC by querying both A and AAAA, merging results.
//
// Parameters:
//   domain       - Domain name to query
//   family       - AF_INET, AF_INET6, or AF_UNSPEC
//   pListOut     - Output: Combined IP_ENTRY list (caller must free with DNS_FreeIPEntryList)
//
// Returns: TRUE if any records were returned, FALSE on failure
//
// Note: Encrypted DNS (EncryptedDnsServer) requires a valid certificate.
//       Gracefully handles backend unavailability (WinHTTP not loaded).
//---------------------------------------------------------------------------

static BOOLEAN DNS_DoHQueryForFamily(
    const WCHAR* domain,
    int family,
    LIST* pListOut,
    ENCRYPTED_DNS_MODE* protocolUsedOut,
    WCHAR* cnameOut,
    SIZE_T cnameOutCch)
{
    if (!EncryptedDns_IsEnabled() || !domain || !pListOut) {
        return FALSE;
    }

    if (cnameOut && cnameOutCch > 0)
        cnameOut[0] = L'\0';

    if (protocolUsedOut)
        *protocolUsedOut = ENCRYPTED_DNS_MODE_AUTO;

    List_Init(pListOut);
    BOOLEAN hasResults = FALSE;

    // For IP addresses, determine type and avoid double queries
    if (family == AF_UNSPEC && DNS_IsIPAddress(domain)) {
        BOOLEAN isIPv6 = (wcschr(domain, L':') != NULL);
        BOOLEAN isMappedV4 = DNS_IsIPv4MappedIPv6Literal(domain);
        WORD qtype = (!isIPv6 || isMappedV4) ? DNS_TYPE_A : DNS_TYPE_AAAA;
        DOH_RESULT encdns_result;
        if (DNS_TryDoHQuery(domain, qtype, pListOut, &encdns_result)) {
            if (protocolUsedOut)
                *protocolUsedOut = encdns_result.ProtocolUsed;
            if (cnameOut && cnameOutCch > 0 && encdns_result.HasCname && encdns_result.CnameTarget[0] != L'\0') {
                wcsncpy(cnameOut, encdns_result.CnameTarget, cnameOutCch - 1);
                cnameOut[cnameOutCch - 1] = L'\0';
            }
            hasResults = TRUE;
        }
        return hasResults;
    }

    if (family == AF_UNSPEC) {
        // Query both A and AAAA records
        LIST doh_list_a;
        DOH_RESULT doh_result_a;
        if (DNS_TryDoHQuery(domain, DNS_TYPE_A, &doh_list_a, &doh_result_a)) {
            if (protocolUsedOut && *protocolUsedOut == ENCRYPTED_DNS_MODE_AUTO)
                *protocolUsedOut = doh_result_a.ProtocolUsed;
            if (cnameOut && cnameOutCch > 0 && cnameOut[0] == L'\0' &&
                doh_result_a.HasCname && doh_result_a.CnameTarget[0] != L'\0') {
                wcsncpy(cnameOut, doh_result_a.CnameTarget, cnameOutCch - 1);
                cnameOut[cnameOutCch - 1] = L'\0';
            }
            // Move A records to combined list
            IP_ENTRY* pEntry = (IP_ENTRY*)List_Head(&doh_list_a);
            while (pEntry) {
                IP_ENTRY* pNext = (IP_ENTRY*)List_Next(pEntry);
                List_Remove(&doh_list_a, pEntry);
                List_Insert_After(pListOut, NULL, pEntry);
                pEntry = pNext;
            }
            hasResults = TRUE;
        }

        LIST doh_list_aaaa;
        DOH_RESULT doh_result_aaaa;
        if (DNS_TryDoHQuery(domain, DNS_TYPE_AAAA, &doh_list_aaaa, &doh_result_aaaa)) {
            if (protocolUsedOut && *protocolUsedOut == ENCRYPTED_DNS_MODE_AUTO)
                *protocolUsedOut = doh_result_aaaa.ProtocolUsed;
            if (cnameOut && cnameOutCch > 0 && cnameOut[0] == L'\0' &&
                doh_result_aaaa.HasCname && doh_result_aaaa.CnameTarget[0] != L'\0') {
                wcsncpy(cnameOut, doh_result_aaaa.CnameTarget, cnameOutCch - 1);
                cnameOut[cnameOutCch - 1] = L'\0';
            }
            // Append AAAA records to combined list
            IP_ENTRY* pEntry = (IP_ENTRY*)List_Head(&doh_list_aaaa);
            while (pEntry) {
                IP_ENTRY* pNext = (IP_ENTRY*)List_Next(pEntry);
                List_Remove(&doh_list_aaaa, pEntry);
                List_Insert_After(pListOut, NULL, pEntry);
                pEntry = pNext;
            }
            hasResults = TRUE;
        }
    }
    else {
        // Query specific family
        WORD qtype = (family == AF_INET6) ? DNS_TYPE_AAAA : DNS_TYPE_A;
        DOH_RESULT encdns_result;
        if (DNS_TryDoHQuery(domain, qtype, pListOut, &encdns_result)) {
            if (protocolUsedOut)
                *protocolUsedOut = encdns_result.ProtocolUsed;
            if (cnameOut && cnameOutCch > 0 && encdns_result.HasCname && encdns_result.CnameTarget[0] != L'\0') {
                wcsncpy(cnameOut, encdns_result.CnameTarget, cnameOutCch - 1);
                cnameOut[cnameOutCch - 1] = L'\0';
            }
            hasResults = TRUE;
        }
    }

    if (hasResults) {
        DNS_Rebind_FilterIpEntryList(domain, pListOut);
        if (!List_Head(pListOut))
            hasResults = FALSE;
    }

    return hasResults;
}

//---------------------------------------------------------------------------
// DNS_DoHBuildWSALookup
//
// Unified EncDns helper for WSALookupService - creates a WSA_LOOKUP structure
// with EncDns results ready to be returned by WSALookupServiceNextW.
//
// Parameters:
//   lpqsRestrictions - Original WSA query parameters
//   lphLookup        - Output handle
//
// Returns: NO_ERROR on success, SOCKET_ERROR on failure (call GetLastError)
//
// Note: EncDns (EncryptedDnsServer) requires a valid certificate .
//       Returns SOCKET_ERROR gracefully if EncDns backend unavailable (no crash).
//---------------------------------------------------------------------------

static int DNS_DoHBuildWSALookup(
    LPWSAQUERYSETW lpqsRestrictions,
    LPHANDLE lphLookup)
{
    if (!EncryptedDns_IsEnabled() || !lpqsRestrictions || !lpqsRestrictions->lpszServiceInstanceName || !lphLookup) {
        return SOCKET_ERROR;
    }

    WORD queryType = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId) ? DNS_TYPE_AAAA : DNS_TYPE_A;
    
    LIST doh_list;
    DOH_RESULT encdns_result;
    if (!DNS_TryDoHQuery(lpqsRestrictions->lpszServiceInstanceName, queryType, &doh_list, &encdns_result)) {
        SetLastError(WSAHOST_NOT_FOUND);
        return SOCKET_ERROR;
    }

    HANDLE fakeHandle = (HANDLE)Dll_Alloc(sizeof(ULONG_PTR));
    if (!fakeHandle) {
        DNS_FreeIPEntryList(&doh_list);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return SOCKET_ERROR;
    }

    *lphLookup = fakeHandle;
    
    WSA_LOOKUP* pLookup = WSA_GetLookup(fakeHandle, TRUE);
    if (!pLookup) {
        Dll_Free(fakeHandle);
        DNS_FreeIPEntryList(&doh_list);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return SOCKET_ERROR;
    }

    pLookup->Filtered = TRUE;
    pLookup->NoMore = FALSE;
    pLookup->QueryType = queryType;

    ULONG nameLen = (ULONG)wcslen(lpqsRestrictions->lpszServiceInstanceName);
    pLookup->DomainName = Dll_Alloc((nameLen + 1) * sizeof(WCHAR));
    if (pLookup->DomainName) {
        wcscpy_s(pLookup->DomainName, nameLen + 1, lpqsRestrictions->lpszServiceInstanceName);
    }

    pLookup->Namespace = lpqsRestrictions->dwNameSpace;

    if (lpqsRestrictions->lpServiceClassId) {
        pLookup->ServiceClassId = Dll_Alloc(sizeof(GUID));
        if (pLookup->ServiceClassId) {
            memcpy(pLookup->ServiceClassId, lpqsRestrictions->lpServiceClassId, sizeof(GUID));
        }
    }

    // Convert EncDns results to IP_ENTRY list in lookup structure
    pLookup->pEntries = Dll_Alloc(sizeof(LIST));
    if (pLookup->pEntries) {
        List_Init(pLookup->pEntries);
        
        IP_ENTRY* entry = (IP_ENTRY*)List_Head(&doh_list);
        while (entry) {
            IP_ENTRY* newEntry = (IP_ENTRY*)Dll_Alloc(sizeof(IP_ENTRY));
            if (newEntry) {
                newEntry->Type = entry->Type;
                memcpy(&newEntry->IP, &entry->IP, sizeof(IP_ADDRESS));
                List_Insert_After(pLookup->pEntries, NULL, newEntry);
            }
            entry = (IP_ENTRY*)List_Next(entry);
        }
    }

    // Check if we have any IP entries matching the query type
    BOOLEAN has_matching_ips = FALSE;
    if (pLookup->pEntries) {
        IP_ENTRY* check_entry = (IP_ENTRY*)List_Head(pLookup->pEntries);
        BOOLEAN isIPv6Query = WSA_IsIPv6Query(lpqsRestrictions->lpServiceClassId);
        while (check_entry) {
            if ((isIPv6Query && check_entry->Type == AF_INET6) ||
                (!isIPv6Query && check_entry->Type == AF_INET)) {
                has_matching_ips = TRUE;
                break;
            }
            check_entry = (IP_ENTRY*)List_Next(check_entry);
        }
    }

    // If no matching IPs (CNAME-only or NODATA), mark as NoMore for proper WSA_E_NO_MORE handling
    if (!has_matching_ips) {
        pLookup->NoMore = TRUE;
    }

    WSA_LogIntercepted(lpqsRestrictions->lpszServiceInstanceName,
        lpqsRestrictions->lpServiceClassId,
        lpqsRestrictions->dwNameSpace,
        fakeHandle,
        FALSE,  // not blocked
        pLookup->pEntries,
        TRUE,   // is_encdns = TRUE (EncDns resolution)
        encdns_result.ProtocolUsed);

    DNS_FreeIPEntryList(&doh_list);
    return NO_ERROR;
}

//---------------------------------------------------------------------------
// WSA_ConvertAddrInfoWToEx
//
// Convert ADDRINFOW chain to ADDRINFOEXW chain for GetAddrInfoExW responses.
// Uses the DNS filter private heap for allocations.
//
// Parameters:
//   pResultW   - Input ADDRINFOW chain (will be freed after conversion)
//   ppResultEx - Output: ADDRINFOEXW chain
//
// Returns: TRUE on success, FALSE on failure (result freed on failure)
//---------------------------------------------------------------------------

static BOOLEAN WSA_ConvertAddrInfoWToEx(
    PADDRINFOW pResultW,
    PADDRINFOEXW* ppResultEx)
{
    if (!pResultW || !ppResultEx) {
        return FALSE;
    }

    PADDRINFOEXW pHead = NULL;
    PADDRINFOEXW pTail = NULL;
    HANDLE hHeap = DNS_GetFilterHeap();
    
    if (!hHeap) {
        WSA_FreeAddrInfoW(pResultW);
        return FALSE;
    }

    for (PADDRINFOW pW = pResultW; pW; pW = pW->ai_next) {
        SIZE_T canonLen = 0;
        if (pW->ai_canonname) {
            SIZE_T len = wcslen(pW->ai_canonname) + 1;
            if (len > 256) len = 256;  // DNS hostname limit (defensive cap)
            canonLen = len * sizeof(WCHAR);
        }
        SIZE_T blockSize = sizeof(ADDRINFOEXW) + pW->ai_addrlen + canonLen;
        
        BYTE* pBlock = (BYTE*)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, blockSize);
        if (!pBlock) {
            // Cleanup on failure
            while (pHead) {
                PADDRINFOEXW pNext = pHead->ai_next;
                HeapFree(hHeap, 0, pHead);
                pHead = pNext;
            }
            WSA_FreeAddrInfoW(pResultW);
            return FALSE;
        }

        PADDRINFOEXW pEx = (PADDRINFOEXW)pBlock;
        pEx->ai_flags = pW->ai_flags;
        pEx->ai_family = pW->ai_family;
        pEx->ai_socktype = pW->ai_socktype;
        pEx->ai_protocol = pW->ai_protocol;
        pEx->ai_addrlen = pW->ai_addrlen;
        pEx->ai_addr = (struct sockaddr*)(pBlock + sizeof(ADDRINFOEXW));
        memcpy(pEx->ai_addr, pW->ai_addr, pW->ai_addrlen);
        pEx->ai_blob = NULL;
        pEx->ai_bloblen = 0;
        pEx->ai_provider = NULL;
        pEx->ai_next = NULL;
        pEx->ai_version = SBIE_ADDRINFOEX_VERSION;  // ADDRINFOEX2W compatibility
        pEx->ai_fqdn = NULL;                         // ADDRINFOEX2W compatibility

        if (pW->ai_canonname && canonLen > 0) {
            pEx->ai_canonname = (PWSTR)(pBlock + sizeof(ADDRINFOEXW) + pW->ai_addrlen);
            wcscpy(pEx->ai_canonname, pW->ai_canonname);
        }

        if (!pHead) {
            pHead = pEx;
            pTail = pEx;
        } else {
            pTail->ai_next = pEx;
            pTail = pEx;
        }
    }

    WSA_FreeAddrInfoW(pResultW);
    *ppResultEx = pHead;
    return TRUE;
}

//---------------------------------------------------------------------------
// DNS_DoHQueryForGetAddrInfoExW
//
// Unified EncDns query helper for GetAddrInfoExW - handles family-based queries
// and conversion to ADDRINFOEXW.
//
// Parameters:
//   pName      - Domain name
//   family     - AF_INET, AF_INET6, or AF_UNSPEC
//   hints      - Optional ADDRINFOEXW hints
//   pServiceName - Optional service name for port resolution
//   ppResult   - Output: ADDRINFOEXW chain
//   serviceErrorOut - Optional output for a native service-resolution error
//
// Returns: TRUE on success, FALSE on failure
//---------------------------------------------------------------------------

static BOOLEAN DNS_DoHQueryForGetAddrInfoExW(
    PCWSTR pName,
    int family,
    const ADDRINFOEXW* hints,
    PCWSTR pServiceName,
    PADDRINFOEXW* ppResult,
    ENCRYPTED_DNS_MODE* protocolUsedOut,
    INT* serviceErrorOut)
{
    if (serviceErrorOut)
        *serviceErrorOut = 0;

    if (!EncryptedDns_IsEnabled() || !pName || !ppResult) {
        return FALSE;
    }

    if (protocolUsedOut)
        *protocolUsedOut = ENCRYPTED_DNS_MODE_AUTO;

    LIST doh_list;
    ENCRYPTED_DNS_MODE protocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    WCHAR cname_target[256];
    if (!DNS_DoHQueryForFamily(pName, family, &doh_list, &protocolUsed, cname_target, ARRAYSIZE(cname_target))) {
        return FALSE;
    }

    if (protocolUsedOut)
        *protocolUsedOut = protocolUsed;

    // Build basic ADDRINFOW first
    ADDRINFOW hintsW = {0};
    if (hints) {
        hintsW.ai_flags = hints->ai_flags;
        hintsW.ai_family = hints->ai_family;
        hintsW.ai_socktype = hints->ai_socktype;
        hintsW.ai_protocol = hints->ai_protocol;
    }
    
    const WCHAR* canon_name = (cname_target[0] != L'\0') ? cname_target : NULL;
    PADDRINFOW pResultW = WSA_BuildAddrInfoList(pName, pServiceName, &hintsW, &doh_list, canon_name, serviceErrorOut);
    DNS_FreeIPEntryList(&doh_list);
    
    if (!pResultW) {
        return FALSE;
    }

    // Convert to ADDRINFOEXW
    if (!WSA_ConvertAddrInfoWToEx(pResultW, ppResult)) {
        return FALSE;
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// GAI_PrepareNameLwrForCheck
//
// Shared helper for GetAddrInfoW / GetAddrInfoExW:
// - Builds lowercase copy for matching
// - Evaluates exclusion (NetworkDnsFilterExclude)
// - Applies EncDns re-entrancy guards (server hostname / active query)
//
// Caller owns *nameLwrOut and must free it with Dll_Free on all paths.
//---------------------------------------------------------------------------

typedef enum _GAI_NAME_CHECK_RESULT {
    GAI_NAME_CHECK_OK = 0,
    GAI_NAME_CHECK_EXCLUDED_SYS,
    GAI_NAME_CHECK_INVALID,
    GAI_NAME_CHECK_PASSTHROUGH_SYS,
    GAI_NAME_CHECK_NUMERICHOST_REJECT,  // AI_NUMERICHOST set for non-IP name
} GAI_NAME_CHECK_RESULT;

static GAI_NAME_CHECK_RESULT GAI_PrepareNameLwrForCheck(
    PCWSTR pName,
    int family,
    int hints_flags,
    WCHAR** nameLwrOut,
    BOOLEAN* excludedFromFilteringOut,
    DNS_EXCLUDE_RESOLVE_MODE* excludeModeOut,
    const WCHAR** passthroughReasonOut)
{
    UNREFERENCED_PARAMETER(family);

    if (nameLwrOut)
        *nameLwrOut = NULL;
    if (excludedFromFilteringOut)
        *excludedFromFilteringOut = FALSE;
    if (excludeModeOut)
        *excludeModeOut = DNS_EXCLUDE_RESOLVE_SYS;
    if (passthroughReasonOut)
        *passthroughReasonOut = NULL;

    if (!pName || !nameLwrOut || !excludedFromFilteringOut || !excludeModeOut)
        return GAI_NAME_CHECK_PASSTHROUGH_SYS;

    if (!DNS_HasResolverRules()) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"no filter match";
        return GAI_NAME_CHECK_PASSTHROUGH_SYS;
    }

    // AI_NUMERICHOST: caller asserts the hostname is already a numeric IP literal.
    // If set and the name is NOT numeric, the system returns WSAHOST_NOT_FOUND.
    // We MUST match this behavior. Applications like ping.exe first probe with
    // AI_NUMERICHOST to detect IP literals; if we return success for a hostname,
    // ping thinks it's numeric and skips the second call (with AI_CANONNAME)
    // that would display the canonical name.
    if ((hints_flags & AI_NUMERICHOST) && !DNS_IsIPAddress(pName)) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"AI_NUMERICHOST set for non-IP";
        return GAI_NAME_CHECK_NUMERICHOST_REJECT;
    }

    SIZE_T nameLen = wcslen(pName);
    if (nameLen == 0 || nameLen > 255) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"invalid hostname";
        return GAI_NAME_CHECK_INVALID;
    }

    WCHAR* nameLwr = (WCHAR*)Dll_AllocTemp((ULONG)((nameLen + 1) * sizeof(WCHAR)));
    if (!nameLwr)
        return GAI_NAME_CHECK_PASSTHROUGH_SYS;

    wmemcpy(nameLwr, pName, nameLen);
    nameLwr[nameLen] = L'\0';
    _wcslwr(nameLwr);

    *nameLwrOut = nameLwr;

    if (!DNS_IsValidQueryName(nameLwr)) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"invalid hostname";
        Dll_Free(nameLwr);
        *nameLwrOut = NULL;
        return GAI_NAME_CHECK_INVALID;
    }

    // Check if excluded - excluded domains bypass filtering; mode can still allow EncDns passthrough.
    *excludedFromFilteringOut = DNS_IsExcludedEx(nameLwr, excludeModeOut);
    if (*excludedFromFilteringOut && *excludeModeOut == DNS_EXCLUDE_RESOLVE_SYS) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"excluded from filtering";
        return GAI_NAME_CHECK_EXCLUDED_SYS;
    }

    // Exclude encrypted DNS server hostnames to prevent re-entrancy
    if (EncryptedDns_IsServerHostname(nameLwr)) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"encrypted DNS server";
        return GAI_NAME_CHECK_PASSTHROUGH_SYS;
    }

    // If an encrypted DNS query is already active, bypass to prevent re-entrancy from worker threads
    if (EncryptedDns_IsQueryActive()) {
        if (passthroughReasonOut)
            *passthroughReasonOut = L"encrypted DNS query active";
        return GAI_NAME_CHECK_PASSTHROUGH_SYS;
    }

    return GAI_NAME_CHECK_OK;
}

//---------------------------------------------------------------------------
// GAI_SysPassthroughWithRebind
//
// Shared helper: call system GetAddrInfoW and apply DNS rebind sanitization.
// Used by multiple paths in WSA_GetAddrInfoW when falling through to system DNS.
//---------------------------------------------------------------------------

static INT GAI_SysPassthroughWithRebind(
    PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult)
{
    INT result = __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    if (result == 0 && ppResult && *ppResult) {
        DNS_Rebind_SanitizeAddrInfoW(pNodeName, ppResult);
        if (ppResult && !*ppResult) {
            if (__sys_WSASetLastError)
                __sys_WSASetLastError(WSAHOST_NOT_FOUND);
            return WSAHOST_NOT_FOUND;
        }
    }
    return result;
}

//---------------------------------------------------------------------------
// GAI_TryEncDnsForGetAddrInfoW
//
// Shared helper: attempt EncDns resolution for GetAddrInfoW.
//   - Queries EncDns for the domain
//   - On success: builds ADDRINFOW list, logs, sets *ppResult, returns 0
//   - On failure: returns the native service error or WSAHOST_NOT_FOUND
//
// Parameters:
//   pNodeName, pServiceName, pHints, family - forwarded from caller
//   tagSuffix  - optional suffix for the log source tag (e.g. L"no cert", L"type passthrough")
//   ppResult   - [out] synthesized ADDRINFOW chain on success
//
// Returns: 0 on success, native service error or WSAHOST_NOT_FOUND on failure.
//          Caller should return the result directly.
//---------------------------------------------------------------------------

static INT GAI_TryEncDnsForGetAddrInfoW(
    PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints,
    int family, const WCHAR* tagSuffix, PADDRINFOW* ppResult)
{
    INT serviceError = 0;
    LIST doh_list;
    ENCRYPTED_DNS_MODE protocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    WCHAR cname_target[256];
    if (DNS_DoHQueryForFamily(pNodeName, family, &doh_list, &protocolUsed, cname_target, ARRAYSIZE(cname_target))) {
        const WCHAR* canon_name = (cname_target[0] != L'\0') ? cname_target : NULL;
        PADDRINFOW pResult = WSA_BuildAddrInfoList(pNodeName, pServiceName, pHints, &doh_list, canon_name, &serviceError);
        if (pResult) {
            WCHAR baseTag[64];
            DNS_FormatEncDnsSourceTag(baseTag, ARRAYSIZE(baseTag), L"GetAddrInfoW", protocolUsed);
            if (tagSuffix && tagSuffix[0]) {
                WCHAR sourceTag[96];
                Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s (%s)", baseTag, tagSuffix);
                GAI_LogIntercepted(sourceTag, pNodeName, family, &doh_list, TRUE);
            } else {
                GAI_LogIntercepted(baseTag, pNodeName, family, &doh_list, TRUE);
            }
            DNS_FreeIPEntryList(&doh_list);
            *ppResult = pResult;
            return 0;
        }
    }

    // EncDns query failed or returned no records
    DNS_FreeIPEntryList(&doh_list);
    if (serviceError) {
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(serviceError);
        return serviceError;
    }
    {
        WCHAR baseTag[64];
        DNS_FormatEncDnsSourceTag(baseTag, ARRAYSIZE(baseTag), L"GetAddrInfoW", ENCRYPTED_DNS_MODE_AUTO);
        if (tagSuffix && tagSuffix[0]) {
            WCHAR sourceTag[96];
            Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s (%s)", baseTag, tagSuffix);
            GAI_LogPassthrough(sourceTag, pNodeName, family, L"no EncDns records");
        } else {
            GAI_LogPassthrough(baseTag, pNodeName, family, L"no EncDns records");
        }
    }
    return WSAHOST_NOT_FOUND;
}

//---------------------------------------------------------------------------
// GAI_TryEncDnsForGetAddrInfoExW
//
// Shared helper: attempt EncDns resolution for GetAddrInfoExW.
//   - Queries EncDns and builds ADDRINFOEXW chain
//   - On success: logs, sets *ppResult, returns 0
//   - On failure: returns the native service error or WSAHOST_NOT_FOUND
//---------------------------------------------------------------------------

static INT GAI_TryEncDnsForGetAddrInfoExW(
    PCWSTR pName, int family, const ADDRINFOEXW* hints, PCWSTR pServiceName,
    const WCHAR* tagSuffix, PADDRINFOEXW* ppResult, LPHANDLE lpHandle)
{
    PADDRINFOEXW pResultEx = NULL;
    ENCRYPTED_DNS_MODE protocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    INT serviceError = 0;
    if (DNS_DoHQueryForGetAddrInfoExW(pName, family, hints, pServiceName, &pResultEx, &protocolUsed, &serviceError)) {
        LIST log_list;
        WSA_BuildIPEntryListFromAddrInfoExW(pResultEx, &log_list);
        WCHAR baseTag[64];
        DNS_FormatEncDnsSourceTag(baseTag, ARRAYSIZE(baseTag), L"GetAddrInfoExW", protocolUsed);
        if (tagSuffix && tagSuffix[0]) {
            WCHAR sourceTag[96];
            Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s (%s)", baseTag, tagSuffix);
            GAI_LogIntercepted(sourceTag, pName, family, &log_list, TRUE);
        } else {
            GAI_LogIntercepted(baseTag, pName, family, &log_list, TRUE);
        }
        DNS_FreeIPEntryList(&log_list);
        *ppResult = pResultEx;
        return 0;
    }

    if (serviceError) {
        if (ppResult) *ppResult = NULL;
        if (lpHandle) *lpHandle = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(serviceError);
        return serviceError;
    }

    // EncDns query failed or returned no records
    {
        WCHAR baseTag[64];
        DNS_FormatEncDnsSourceTag(baseTag, ARRAYSIZE(baseTag), L"GetAddrInfoExW", ENCRYPTED_DNS_MODE_AUTO);
        if (tagSuffix && tagSuffix[0]) {
            WCHAR sourceTag[96];
            Sbie_snwprintf(sourceTag, ARRAYSIZE(sourceTag), L"%s (%s)", baseTag, tagSuffix);
            GAI_LogPassthrough(sourceTag, pName, family, L"no EncDns records");
        } else {
            GAI_LogPassthrough(baseTag, pName, family, L"no EncDns records");
        }
    }
    if (ppResult) *ppResult = NULL;
    if (__sys_WSASetLastError)
        __sys_WSASetLastError(WSAHOST_NOT_FOUND);
    return WSAHOST_NOT_FOUND;
}

//---------------------------------------------------------------------------
// GAI_CallSysExW
//
// Shared helper: call system GetAddrInfoExW with async/sync branching.
// Handles the re-entrancy flag for async calls automatically.
//---------------------------------------------------------------------------

static INT GAI_CallSysExW(
    PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId,
    const ADDRINFOEXW* hints, PADDRINFOEXW* ppResult, struct timeval* timeout,
    LPOVERLAPPED lpOverlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE lpHandle, BOOLEAN isAsync)
{
    if (isAsync) {
        return WSA_CallSysGetAddrInfoExW_WithReentrancyFlag(
            pName, pServiceName, dwNameSpace, lpNspId,
            hints, ppResult, timeout, lpOverlapped,
            lpCompletionRoutine, lpHandle);
    }
    return __sys_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId,
                                 hints, ppResult, timeout, lpOverlapped,
                                 lpCompletionRoutine, lpHandle);
}

//---------------------------------------------------------------------------
// Mixed AF_UNSPEC redirects
//
// Only split when A and AAAA have different policies. Native results must be
// cloned before joining a private-heap chain: the free hook dispatches by head.
//---------------------------------------------------------------------------

static BOOLEAN GAI_ReserveAddrInfoBytes(SIZE_T* size, SIZE_T bytes, SIZE_T* offset)
{
    const SIZE_T mask = sizeof(ULONG_PTR) - 1;
    if (*size > (SIZE_T)-1 - mask)
        return FALSE;
    *offset = (*size + mask) & ~mask;
    if (bytes > (SIZE_T)-1 - *offset)
        return FALSE;
    *size = *offset + bytes;
    return TRUE;
}

static BOOLEAN GAI_CloneAddrInfo(PVOID source, BOOLEAN extended, PVOID* result, const WCHAR* headCanonicalName)
{
    HANDLE heap = DNS_GetFilterHeap();
    PVOID head = NULL, tail = NULL;
    *result = NULL;
    if (!heap)
        return FALSE;

    for (PVOID current = source; current;) {
        // ADDRINFOW and base ADDRINFOEXW share the fields through ai_addr.
        const ADDRINFOW* w = (const ADDRINFOW*)current;
        const ADDRINFOEXW* ex = extended ? (const ADDRINFOEXW*)current : NULL;
        const WCHAR* canonicalName = !head && headCanonicalName ? headCanonicalName : w->ai_canonname;
        SIZE_T nameBytes = 0, size = extended ? sizeof(ADDRINFOEXW) : sizeof(ADDRINFOW);
        SIZE_T addressOffset, nameOffset, blobOffset = 0, providerOffset = 0;
        if (canonicalName) {
            SIZE_T length = wcslen(canonicalName);
            if (length >= (SIZE_T)-1 / sizeof(WCHAR))
                goto fail;
            nameBytes = (length + 1) * sizeof(WCHAR);
        }
        if ((w->ai_addrlen && !w->ai_addr) ||
            !GAI_ReserveAddrInfoBytes(&size, w->ai_addrlen, &addressOffset) ||
            !GAI_ReserveAddrInfoBytes(&size, nameBytes, &nameOffset))
            goto fail;
        if (ex && ((ex->ai_bloblen && !ex->ai_blob) ||
            !GAI_ReserveAddrInfoBytes(&size, ex->ai_bloblen, &blobOffset) ||
            !GAI_ReserveAddrInfoBytes(&size, ex->ai_provider ? sizeof(GUID) : 0, &providerOffset)))
            goto fail;

        BYTE* block = (BYTE*)HeapAlloc(heap, HEAP_ZERO_MEMORY, size);
        if (!block)
            goto fail;
        PADDRINFOW copy = (PADDRINFOW)block;
        copy->ai_flags = w->ai_flags;
        copy->ai_family = w->ai_family;
        copy->ai_socktype = w->ai_socktype;
        copy->ai_protocol = w->ai_protocol;
        copy->ai_addrlen = w->ai_addrlen;
        if (w->ai_addr) {
            copy->ai_addr = (struct sockaddr*)(block + addressOffset);
            memcpy(copy->ai_addr, w->ai_addr, w->ai_addrlen);
        }
        if (nameBytes) {
            copy->ai_canonname = (PWSTR)(block + nameOffset);
            memcpy(copy->ai_canonname, canonicalName, nameBytes);
        }
        if (ex) {
            PADDRINFOEXW copyEx = (PADDRINFOEXW)block;
            copyEx->ai_bloblen = ex->ai_bloblen;
            if (ex->ai_blob) {
                copyEx->ai_blob = block + blobOffset;
                memcpy(copyEx->ai_blob, ex->ai_blob, ex->ai_bloblen);
            }
            if (ex->ai_provider) {
                copyEx->ai_provider = (LPGUID)(block + providerOffset);
                memcpy(copyEx->ai_provider, ex->ai_provider, sizeof(GUID));
            }
            // Native base allocations need not contain the trailing EX2 fields.
            copyEx->ai_version = SBIE_ADDRINFOEX_VERSION;
            if (tail) ((PADDRINFOEXW)tail)->ai_next = copyEx;
            current = ex->ai_next;
        } else {
            if (tail) ((PADDRINFOW)tail)->ai_next = copy;
            current = w->ai_next;
        }
        if (!head) head = block;
        tail = block;
    }
    *result = head;
    return TRUE;
fail:
    if (extended) WSA_FreeAddrInfoExW((PADDRINFOEXW)head);
    else WSA_FreeAddrInfoW((PADDRINFOW)head);
    return FALSE;
}

static BOOLEAN GAI_IsNoAddressStatus(INT status)
{
    return status == WSAHOST_NOT_FOUND || status == WSANO_DATA;
}

static BOOLEAN GAI_ShouldFilterExAddress(const WCHAR* domain, const ADDRINFOEXW* current, IP_ADDRESS* ip)
{
    int addressSize = current->ai_family == AF_INET ? sizeof(SOCKADDR_IN) :
        current->ai_family == AF_INET6 ? sizeof(SOCKADDR_IN6_LH) : 0;
    return addressSize && current->ai_addr && current->ai_addrlen >= (SIZE_T)addressSize &&
        current->ai_addr->sa_family == current->ai_family &&
        WSA_GetIP((const short*)current->ai_addr, addressSize, ip) &&
        DNS_Rebind_ShouldFilterIpForDomain(domain, ip, (ADDRESS_FAMILY)current->ai_family);
}

// Leave provider-owned chains intact unless an address must be removed.
// Only private copies can be unlinked and freed one node at a time.
static INT GAI_FilterAddrInfoExForRebind(const WCHAR* domain, PADDRINFOEXW* result)
{
    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return 0;
    PADDRINFOEXW canonicalOwner = *result;
    while (canonicalOwner && (!canonicalOwner->ai_canonname || !canonicalOwner->ai_canonname[0]))
        canonicalOwner = canonicalOwner->ai_next;
    BOOLEAN canonicalRemoved = FALSE;
    WCHAR filteredMessage[512] = L"";
    PADDRINFOEXW* link = result;
    while (*link) {
        PADDRINFOEXW current = *link;
        IP_ADDRESS ip;
        if (GAI_ShouldFilterExAddress(domain, current, &ip)) {
            DNS_Rebind_AppendFilteredIpMsg(filteredMessage, ARRAYSIZE(filteredMessage),
                (ADDRESS_FAMILY)current->ai_family, &ip);
            *link = current->ai_next;
            current->ai_next = NULL;
            if (current == canonicalOwner)
                canonicalRemoved = TRUE;
            else
                WSA_FreeAddrInfoExW(current);
        } else {
            link = &current->ai_next;
        }
    }
    DNS_LogRebindFilteredIps(domain, filteredMessage);
    if (!canonicalRemoved)
        return 0;

    INT status = 0;
    if (*result) {
        // Keep the rejected owner alive until its name is copied into the new
        // permitted head. The tail remains separately owned and unchanged.
        PADDRINFOEXW previousHead = *result;
        PADDRINFOEXW tail = previousHead->ai_next;
        PADDRINFOEXW replacement = NULL;
        previousHead->ai_next = NULL;
        if (GAI_CloneAddrInfo(previousHead, TRUE, (PVOID*)&replacement, canonicalOwner->ai_canonname)) {
            replacement->ai_next = tail;
            *result = replacement;
            WSA_FreeAddrInfoExW(previousHead);
        } else {
            previousHead->ai_next = tail;
            status = WSA_NOT_ENOUGH_MEMORY;
        }
    }
    // With no permitted native addresses, no native name is published either.
    WSA_FreeAddrInfoExW(canonicalOwner);
    return status;
}

static INT GAI_SanitizeNativeExW(const WCHAR* domain, PADDRINFOEXW* result)
{
    for (PADDRINFOEXW node = *result; node; node = node->ai_next) {
        IP_ADDRESS ip;
        if (!GAI_ShouldFilterExAddress(domain, node, &ip))
            continue;

        PADDRINFOEXW copy = NULL;
        BOOLEAN cloned = GAI_CloneAddrInfo(*result, TRUE, (PVOID*)&copy, NULL);
        WSA_FreeAddrInfoExW(*result);
        *result = NULL;
        if (!cloned)
            return WSA_NOT_ENOUGH_MEMORY;
        INT status = GAI_FilterAddrInfoExForRebind(domain, &copy);
        if (status) {
            WSA_FreeAddrInfoExW(copy);
            return status;
        }
        *result = copy;
        return copy ? 0 : WSAHOST_NOT_FOUND;
    }
    return 0;
}

// Consumes both chains on every path, preserving errors other than no-address.
static INT GAI_MergeAddrInfo(PVOID redirect, INT redirectStatus, PVOID resolved,
    INT resolvedStatus, const WCHAR* domain, BOOLEAN extended, PVOID* result)
{
    *result = NULL;
    if (!redirectStatus && !redirect) redirectStatus = WSANO_DATA;
    if (!resolvedStatus && !resolved) resolvedStatus = WSANO_DATA;
    if (redirectStatus && redirect) {
        if (extended) WSA_FreeAddrInfoExW((PADDRINFOEXW)redirect);
        else WSA_FreeAddrInfoW((PADDRINFOW)redirect);
        redirect = NULL;
    }
    if (resolvedStatus && resolved) {
        if (extended) WSA_FreeAddrInfoExW((PADDRINFOEXW)resolved);
        else WSA_FreeAddrInfoW((PADDRINFOW)resolved);
        resolved = NULL;
    }
    INT status = 0;
    if (redirectStatus && !GAI_IsNoAddressStatus(redirectStatus)) status = redirectStatus;
    else if (resolvedStatus && !GAI_IsNoAddressStatus(resolvedStatus)) status = resolvedStatus;
    else if (redirectStatus && resolvedStatus) status = resolvedStatus;
    if (!status && resolved && !DNS_IsOurAddrInfo(resolved)) {
        PVOID copy = NULL;
        if (!GAI_CloneAddrInfo(resolved, extended, &copy, NULL))
            status = WSA_NOT_ENOUGH_MEMORY;
        if (extended) WSA_FreeAddrInfoExW((PADDRINFOEXW)resolved);
        else WSA_FreeAddrInfoW((PADDRINFOW)resolved);
        resolved = copy;
    }
    if (!status && extended && resolved) {
        status = GAI_FilterAddrInfoExForRebind(domain, (PADDRINFOEXW*)&resolved);
        if (!status && !resolved && redirectStatus)
            status = WSANO_DATA;
    }
    if (status) {
        if (extended) {
            WSA_FreeAddrInfoExW((PADDRINFOEXW)redirect);
            WSA_FreeAddrInfoExW((PADDRINFOEXW)resolved);
        } else {
            WSA_FreeAddrInfoW((PADDRINFOW)redirect);
            WSA_FreeAddrInfoW((PADDRINFOW)resolved);
        }
        return status;
    }
    // Keep an available native canonical name at the aggregate head. Its node
    // and name are independently owned, never borrowed from a later node.
    if (redirect && resolved && ((PADDRINFOW)resolved)->ai_canonname &&
        ((PADDRINFOW)resolved)->ai_canonname[0]) {
        PVOID first = resolved;
        resolved = redirect;
        redirect = first;
    }
    if (!redirect) {
        *result = resolved;
    } else {
        if (extended) {
            PADDRINFOEXW tail = (PADDRINFOEXW)redirect;
            while (tail->ai_next) tail = tail->ai_next;
            tail->ai_next = (PADDRINFOEXW)resolved;
        } else {
            PADDRINFOW tail = (PADDRINFOW)redirect;
            while (tail->ai_next) tail = tail->ai_next;
            tail->ai_next = (PADDRINFOW)resolved;
        }
        *result = redirect;
    }
    return 0;
}

static INT GAI_ResolveMixedW(PCWSTR name, PCWSTR service, const ADDRINFOW* hints,
    LIST* entries, BOOLEAN filterA, PADDRINFOW* result)
{
    if (hints && (hints->ai_addrlen || hints->ai_canonname || hints->ai_addr || hints->ai_next)) {
        *result = NULL;
        if (__sys_WSASetLastError) __sys_WSASetLastError(WSANO_RECOVERY);
        return WSANO_RECOVERY;
    }
    ADDRINFOW redirectHints = {0}, sourceHints = {0};
    if (hints) redirectHints = sourceHints = *hints;
    redirectHints.ai_family = filterA ? AF_INET : AF_INET6;
    sourceHints.ai_family = filterA ? AF_INET6 : AF_INET;
    // These flags must not activate an IPv4 fallback merely because we split.
    redirectHints.ai_flags &= ~(AI_V4MAPPED | AI_ALL);
    sourceHints.ai_flags &= ~(AI_V4MAPPED | AI_ALL);
    INT redirectStatus = 0;
    PADDRINFOW redirect = WSA_BuildAddrInfoList(name, service, &redirectHints, entries, NULL, &redirectStatus);
    if (!redirect && !redirectStatus) redirectStatus = WSANO_DATA;
    PADDRINFOW resolved = NULL;
    INT status;
    if (EncryptedDns_IsEnabled())
        status = GAI_TryEncDnsForGetAddrInfoW(name, service, &sourceHints, sourceHints.ai_family,
            L"type passthrough", &resolved);
    else {
        GAI_LogPassthrough(L"GetAddrInfoW", name, sourceHints.ai_family, L"type not in filter");
        status = GAI_SysPassthroughWithRebind(name, service, &sourceHints, &resolved);
    }
    if (redirect) GAI_LogIntercepted(L"GetAddrInfoW", name, redirectHints.ai_family, entries, FALSE);
    status = GAI_MergeAddrInfo(redirect, redirectStatus, resolved, status, name, FALSE, (PVOID*)result);
    if (__sys_WSASetLastError) __sys_WSASetLastError(status);
    return status;
}

typedef struct _GAI_MIXED_EX {
    struct _GAI_MIXED_EX* Next;
    LONG RefCount;
    OVERLAPPED NativeOverlapped;
    ADDRINFOEXW NativeHints;
    PADDRINFOEXW NativeResult;
    HANDLE NativeHandle;
    PADDRINFOEXW RedirectResult;
    INT RedirectStatus;
    LPOVERLAPPED UserOverlapped;
    PADDRINFOEXW* UserResult;
    LPLOOKUPSERVICE_COMPLETION_ROUTINE UserCompletion;
    HANDLE UserEvent;
    BOOLEAN NativeOnly;
    BOOLEAN Started;
    BOOLEAN NativeDone;
    BOOLEAN Published;
    BOOLEAN Registered;
    INT NativeStatus;
    INT PublishedStatus;
    WCHAR Domain[1];
} GAI_MIXED_EX;

// Active cancellation handles only. WSA_LookupMap_CritSec also guards this list.
static GAI_MIXED_EX* GAI_MixedExPending = NULL;

static void GAI_ReleaseMixedEx(GAI_MIXED_EX* context)
{
    if (InterlockedDecrement(&context->RefCount) == 0) {
        WSA_FreeAddrInfoExW(context->RedirectResult);
        WSA_FreeAddrInfoExW(context->NativeResult);
        Dll_Free(context);
    }
}

static void GAI_NotifyMixedEx(GAI_MIXED_EX* context)
{
    if (context->UserCompletion)
        context->UserCompletion((DWORD)context->PublishedStatus, 0, context->UserOverlapped);
    else
        SetEvent(context->UserEvent);
}

static void GAI_UnregisterMixedEx(GAI_MIXED_EX* context)
{
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    if (context->Registered) {
        GAI_MIXED_EX** link = &GAI_MixedExPending;
        while (*link && *link != context) link = &(*link)->Next;
        if (*link) *link = context->Next;
        context->Registered = FALSE;
    }
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
}

static BOOLEAN GAI_PublishMixedEx(GAI_MIXED_EX* context, PADDRINFOEXW result, INT status)
{
    BOOLEAN published = FALSE;
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    if (!context->Published) {
        context->Published = TRUE;
        context->PublishedStatus = status;
        *context->UserResult = result;
        context->UserOverlapped->Pointer = context->UserResult;
        InterlockedExchangePointer((PVOID volatile*)&context->UserOverlapped->InternalHigh, (PVOID)(ULONG_PTR)status);
        published = TRUE;
    }
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
    return published;
}

static INT GAI_FinishMixedEx(GAI_MIXED_EX* context, INT nativeStatus, BOOLEAN notify)
{
    PADDRINFOEXW result = NULL;
    INT status = nativeStatus;
    if (context->NativeOnly) {
        if (!status) {
            result = context->NativeResult;
            context->NativeResult = NULL;
            status = GAI_SanitizeNativeExW(context->Domain, &result);
        }
    } else {
        status = GAI_MergeAddrInfo(context->RedirectResult, context->RedirectStatus,
            context->NativeResult, nativeStatus, context->Domain, TRUE, (PVOID*)&result);
        context->RedirectResult = NULL;
        context->NativeResult = NULL;
    }
    if (GAI_PublishMixedEx(context, result, status)) {
        if (notify) GAI_NotifyMixedEx(context);
        GAI_UnregisterMixedEx(context);
    } else {
        WSA_FreeAddrInfoExW(result);
    }
    return status;
}

static void CALLBACK GAI_MixedExCompletion(DWORD error, DWORD bytes, LPOVERLAPPED overlapped)
{
    GAI_MIXED_EX* context = CONTAINING_RECORD(overlapped, GAI_MIXED_EX, NativeOverlapped);
    (void)bytes;
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    context->NativeStatus = (INT)error;
    context->NativeDone = TRUE;
    BOOLEAN finish = context->Started;
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
    if (finish) GAI_FinishMixedEx(context, (INT)error, TRUE);
    GAI_ReleaseMixedEx(context); // Native completion reference, including early completion.
}

_FX INT WSAAPI WSA_GetAddrInfoExOverlappedResult(LPOVERLAPPED overlapped)
{
    if (overlapped && overlapped->Internal == (ULONG_PTR)&GAI_MixedExStatusTag)
        return (INT)(ULONG_PTR)InterlockedCompareExchangePointer(
            (PVOID volatile*)&overlapped->InternalHigh, NULL, NULL);
    return __sys_GetAddrInfoExOverlappedResult(overlapped);
}

_FX INT WSAAPI WSA_GetAddrInfoExCancel(LPHANDLE handle)
{
    GAI_MIXED_EX* context = NULL;
    HANDLE nativeHandle = NULL;
    BOOLEAN nativeDone = FALSE;
    if (handle && InterlockedCompareExchange(&WSA_LookupMap_InitState, 0, 0) == 2) {
        EnterCriticalSection(&WSA_LookupMap_CritSec);
        for (context = GAI_MixedExPending; context; context = context->Next) {
            if (context->NativeHandle == *handle) {
                InterlockedIncrement(&context->RefCount);
                nativeHandle = context->NativeHandle;
                nativeDone = context->NativeDone;
                break;
            }
        }
        LeaveCriticalSection(&WSA_LookupMap_CritSec);
    }
    if (!context) return __sys_GetAddrInfoExCancel(handle);

    // The native completion owns publication even when cancellation races it.
    // A failed cancellation must leave an outstanding lookup intact.
    INT status = nativeDone ? WSA_INVALID_HANDLE : __sys_GetAddrInfoExCancel(&nativeHandle);
    GAI_ReleaseMixedEx(context);
    return status;
}

static INT GAI_StartAsyncExW(GAI_MIXED_EX* context, PCWSTR service, DWORD nameSpace,
    LPGUID provider, const ADDRINFOEXW* hints, struct timeval* timeout, LPHANDLE handle)
{
    LPOVERLAPPED overlapped = context->UserOverlapped;
    PADDRINFOEXW* result = context->UserResult;
    // Winsock receives our callback, so it cannot reset the caller's event.
    if (!context->UserCompletion && !ResetEvent(context->UserEvent))
        return WSAEINVAL;
    overlapped->Pointer = result;
    overlapped->InternalHigh = WSAEINPROGRESS;
    InterlockedExchangePointer((PVOID volatile*)&overlapped->Internal, (PVOID)&GAI_MixedExStatusTag);
    InterlockedIncrement(&context->RefCount);
    INT status = GAI_CallSysExW(context->Domain, service, nameSpace, provider, hints,
        &context->NativeResult, timeout, &context->NativeOverlapped, GAI_MixedExCompletion,
        &context->NativeHandle, TRUE);
    EnterCriticalSection(&WSA_LookupMap_CritSec);
    BOOLEAN callbackOwnsRef = status == WSA_IO_PENDING || context->NativeDone;
    context->Started = TRUE;
    BOOLEAN finish = status != WSA_IO_PENDING || context->NativeDone;
    INT finalStatus = context->NativeDone ? context->NativeStatus : status;
    if (status == WSA_IO_PENDING && !context->NativeDone && handle && context->NativeHandle) {
        context->Next = GAI_MixedExPending;
        GAI_MixedExPending = context;
        context->Registered = TRUE;
        *handle = context->NativeHandle;
    }
    LeaveCriticalSection(&WSA_LookupMap_CritSec);
    if (!callbackOwnsRef) GAI_ReleaseMixedEx(context);
    if (finish) {
        INT mergedStatus = GAI_FinishMixedEx(context, finalStatus, status == WSA_IO_PENDING);
        if (status != WSA_IO_PENDING) status = mergedStatus;
    }
    return status;
}

static GAI_MIXED_EX* GAI_CreateExContext(PCWSTR name, PADDRINFOEXW* result,
    LPOVERLAPPED overlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion)
{
    SIZE_T length = wcslen(name);
    if (length > (MAXDWORD - sizeof(GAI_MIXED_EX)) / sizeof(WCHAR))
        return NULL;
    GAI_MIXED_EX* context = Dll_Alloc((ULONG)(sizeof(GAI_MIXED_EX) + length * sizeof(WCHAR)));
    if (!context) return NULL;
    memset(context, 0, sizeof(*context));
    context->RefCount = 1;
    context->UserResult = result;
    context->UserOverlapped = overlapped;
    context->UserCompletion = completion;
    context->UserEvent = overlapped ? overlapped->hEvent : NULL;
    wmemcpy(context->Domain, name, length + 1);
    return context;
}

static INT GAI_SysExWithRebind(PCWSTR name, PCWSTR service, DWORD nameSpace, LPGUID provider,
    const ADDRINFOEXW* hints, PADDRINFOEXW* result, struct timeval* timeout,
    LPOVERLAPPED overlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion,
    LPHANDLE handle, BOOLEAN async)
{
    // Let Winsock validate unsupported or inconsistent completion parameters.
    if (!name || !result || !DNS_Rebind_IsEnabledForDomain(name) ||
        (async && (!__sys_GetAddrInfoExOverlappedResult || !__sys_GetAddrInfoExCancel ||
            !overlapped || (completion ? overlapped->hEvent != NULL : overlapped->hEvent == NULL))))
        return GAI_CallSysExW(name, service, nameSpace, provider, hints, result, timeout,
            overlapped, completion, handle, async);

    INT status;
    if (!async) {
        status = GAI_CallSysExW(name, service, nameSpace, provider, hints, result, timeout,
            NULL, NULL, handle, FALSE);
        if (status) return status;
        status = GAI_SanitizeNativeExW(name, result);
    } else {
        *result = NULL;
        if (handle) *handle = NULL;
        if (!completion && Obj_GetObjectType(overlapped->hEvent) != OBJ_TYPE_EVENT)
            status = WSAEINVAL;
        else {
            GAI_MIXED_EX* context = WSA_EnsureLookupMapInitialized()
                ? GAI_CreateExContext(name, result, overlapped, completion) : NULL;
            if (!context)
                status = WSA_NOT_ENOUGH_MEMORY;
            else {
                context->NativeOnly = TRUE;
                status = GAI_StartAsyncExW(context, service, nameSpace, provider, hints, timeout, handle);
                GAI_ReleaseMixedEx(context);
            }
        }
    }
    if (__sys_WSASetLastError) __sys_WSASetLastError(status);
    return status;
}

static INT GAI_ResolveMixedExW(PCWSTR name, PCWSTR service, DWORD nameSpace, LPGUID provider,
    const ADDRINFOEXW* hints, PADDRINFOEXW* result, struct timeval* timeout,
    LPOVERLAPPED overlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion,
    LPHANDLE handle, LIST* entries, BOOLEAN filterA)
{
    BOOLEAN async = overlapped || completion;
    *result = NULL;
    if (handle) *handle = NULL;
    // Preserve unsupported async calls on Windows 7 and reject invalid completion pairs.
    if (async && (!__sys_GetAddrInfoExOverlappedResult || !__sys_GetAddrInfoExCancel))
        return GAI_CallSysExW(name, service, nameSpace, provider, hints, result, timeout,
            overlapped, completion, handle, TRUE);
    if (hints && (hints->ai_addrlen || hints->ai_canonname || hints->ai_addr || hints->ai_next)) {
        if (__sys_WSASetLastError) __sys_WSASetLastError(WSANO_RECOVERY);
        return WSANO_RECOVERY;
    }
    if (async && (!overlapped || (completion ? overlapped->hEvent != NULL : overlapped->hEvent == NULL))) {
        if (__sys_WSASetLastError) __sys_WSASetLastError(WSAEINVAL);
        return WSAEINVAL;
    }
    if (async && !completion && Obj_GetObjectType(overlapped->hEvent) != OBJ_TYPE_EVENT) {
        if (__sys_WSASetLastError) __sys_WSASetLastError(WSAEINVAL);
        return WSAEINVAL;
    }
    if (!WSA_EnsureLookupMapInitialized()) return WSA_NOT_ENOUGH_MEMORY;
    GAI_MIXED_EX* context = GAI_CreateExContext(name, result, overlapped, completion);
    if (!context) return WSA_NOT_ENOUGH_MEMORY;
    if (hints) {
        // Read the base fields only, never our private EX2 tail in a caller's hints.
        context->NativeHints.ai_flags = hints->ai_flags;
        context->NativeHints.ai_socktype = hints->ai_socktype;
        context->NativeHints.ai_protocol = hints->ai_protocol;
        context->NativeHints.ai_addrlen = hints->ai_addrlen;
        context->NativeHints.ai_canonname = hints->ai_canonname;
        context->NativeHints.ai_addr = hints->ai_addr;
        context->NativeHints.ai_blob = hints->ai_blob;
        context->NativeHints.ai_bloblen = hints->ai_bloblen;
        context->NativeHints.ai_provider = hints->ai_provider;
        context->NativeHints.ai_next = hints->ai_next;
    }
    context->NativeHints.ai_family = filterA ? AF_INET6 : AF_INET;
    context->NativeHints.ai_flags &= ~(AI_V4MAPPED | AI_ALL);
    ADDRINFOW redirectHints = {0};
    redirectHints.ai_family = filterA ? AF_INET : AF_INET6;
    redirectHints.ai_flags = context->NativeHints.ai_flags;
    redirectHints.ai_socktype = context->NativeHints.ai_socktype;
    redirectHints.ai_protocol = context->NativeHints.ai_protocol;
    PADDRINFOW redirectW = WSA_BuildAddrInfoList(name, service, &redirectHints, entries, NULL, &context->RedirectStatus);
    if (redirectW) {
        if (!WSA_ConvertAddrInfoWToEx(redirectW, &context->RedirectResult))
            context->RedirectStatus = WSA_NOT_ENOUGH_MEMORY;
        else GAI_LogIntercepted(L"GetAddrInfoExW", name, redirectHints.ai_family, entries, FALSE);
    } else if (!context->RedirectStatus) context->RedirectStatus = WSANO_DATA;

    INT status;
    if (EncryptedDns_IsEnabled()) {
        status = GAI_TryEncDnsForGetAddrInfoExW(name, context->NativeHints.ai_family,
            &context->NativeHints, service, L"type passthrough", &context->NativeResult, NULL);
        PADDRINFOEXW merged = NULL;
        status = GAI_MergeAddrInfo(context->RedirectResult, context->RedirectStatus,
            context->NativeResult, status, context->Domain, TRUE, (PVOID*)&merged);
        context->RedirectResult = context->NativeResult = NULL;
        *result = merged;
    } else if (!async) {
        GAI_LogPassthrough(L"GetAddrInfoExW", name, context->NativeHints.ai_family, L"type not in filter");
        status = GAI_CallSysExW(name, service, nameSpace, provider, &context->NativeHints,
            &context->NativeResult, timeout, NULL, NULL, handle, FALSE);
        PADDRINFOEXW merged = NULL;
        status = GAI_MergeAddrInfo(context->RedirectResult, context->RedirectStatus,
            context->NativeResult, status, context->Domain, TRUE, (PVOID*)&merged);
        context->RedirectResult = context->NativeResult = NULL;
        *result = merged;
    } else {
        GAI_LogPassthrough(L"GetAddrInfoExW", name, context->NativeHints.ai_family, L"type not in filter");
        status = GAI_StartAsyncExW(context, service, nameSpace, provider, &context->NativeHints, timeout, handle);
    }
    GAI_ReleaseMixedEx(context);
    if (__sys_WSASetLastError) __sys_WSASetLastError(status);
    return status;
}

//---------------------------------------------------------------------------
// WSA_GetAddrInfoW
//
// Hook for GetAddrInfoW - filters DNS queries and synthesizes responses
// Used by WinHTTP, curl, and many modern applications
//---------------------------------------------------------------------------

_FX INT WSAAPI WSA_GetAddrInfoW(
    PCWSTR          pNodeName,
    PCWSTR          pServiceName,
    const ADDRINFOW* pHints,
    PADDRINFOW*     ppResult)
{
    int family = pHints ? pHints->ai_family : AF_UNSPEC;
    int hints_flags = pHints ? pHints->ai_flags : 0;
    
    // Debug log entry with hints details
    GAI_LogDebugEntryEx(L"GetAddrInfoW", pNodeName, pServiceName, family, pHints);
    
    // Check if we're being called from within system's getaddrinfo (ANSI)
    // If so, passthrough to avoid returning our private heap allocations
    // that the system will try to free during ANSI conversion
    if (WSA_GetResolverFlags() & WSA_IN_SYSTEM_ANSI) {
        return __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    
    if ((!DNS_FilterEnabled && !DNS_Rebind_IsEnabled()) || !pNodeName || !ppResult) {
        return __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }

    if (!DNS_HasResolverRules()) {
        GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family, L"no filter match");
        return GAI_SysPassthroughWithRebind(pNodeName, pServiceName, pHints, ppResult);
    }

    // Convert to lowercase for checking
    WCHAR* nameLwr = NULL;
    BOOLEAN excludedFromFiltering = FALSE;
    DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
    const WCHAR* passthroughReason = NULL;
    GAI_NAME_CHECK_RESULT precheck = GAI_PrepareNameLwrForCheck(
        pNodeName, family, hints_flags, &nameLwr, &excludedFromFiltering, &excludeMode, &passthroughReason);

    if (precheck == GAI_NAME_CHECK_NUMERICHOST_REJECT) {
        GAI_LogDebugNumericHostReject(L"GetAddrInfoW", pNodeName);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }

    if (precheck == GAI_NAME_CHECK_INVALID) {
        if (nameLwr)
            Dll_Free(nameLwr);
        GAI_LogBlocked(L"GetAddrInfoW", pNodeName, family);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }

    if (precheck == GAI_NAME_CHECK_PASSTHROUGH_SYS) {
        if (passthroughReason)
            GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family, passthroughReason);
        if (nameLwr)
            Dll_Free(nameLwr);
        return __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }

    if (precheck == GAI_NAME_CHECK_EXCLUDED_SYS) {
        if (nameLwr)
            Dll_Free(nameLwr);

        INT result = __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
        if (result == 0 && ppResult && *ppResult) {
            LIST log_list;
            WSA_BuildIPEntryListFromAddrInfoW(*ppResult, &log_list);
            GAI_LogPassthroughWithEntries(L"GetAddrInfoW", pNodeName, family, &log_list,
                                          passthroughReason ? passthroughReason : L"excluded from filtering");
            DNS_FreeIPEntryList(&log_list);
        } else {
            GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family,
                               passthroughReason ? passthroughReason : L"excluded from filtering");
        }
        return result;
    }

    // Use shared validation helper
    PVOID* aux = NULL;
    PATTERN* found = NULL;
    if (!excludedFromFiltering) {
        found = DNS_FindPatternInFilterList(nameLwr);
    }
    
    if (!found) {
        // No filter match - use encrypted DNS exclusively if enabled, otherwise system DNS
        if (EncryptedDns_IsEnabled()) {
            GAI_LogDebugEncDnsPath(L"GetAddrInfoW", pNodeName, family);
            
            INT encResult = GAI_TryEncDnsForGetAddrInfoW(pNodeName, pServiceName, pHints, family, NULL, ppResult);
            Dll_Free(nameLwr);
            return encResult;
        }
        
        // EncDns disabled - use system DNS
        GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family, L"no filter match");
        Dll_Free(nameLwr);
        return GAI_SysPassthroughWithRebind(pNodeName, pServiceName, pHints, ppResult);
    }

    // Domain matches filter - check certificate
    extern BOOLEAN DNS_HasValidCertificate;
    if (!DNS_HasValidCertificate) {
        // Domain matches filter but no cert - use encrypted DNS exclusively if enabled, otherwise passthrough
        if (EncryptedDns_IsEnabled()) {
            INT encResult = GAI_TryEncDnsForGetAddrInfoW(pNodeName, pServiceName, pHints, family, L"no cert", ppResult);
            Dll_Free(nameLwr);
            return encResult;
        }
        
        // EncDns disabled - use system DNS
        GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family, L"no certificate");
        Dll_Free(nameLwr);
        return GAI_SysPassthroughWithRebind(pNodeName, pServiceName, pHints, ppResult);
    }

    aux = Pattern_Aux(found);
    if (!aux || !*aux) {
        Dll_Free(nameLwr);
        return __sys_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }

    LIST* pEntries = NULL;
    DNS_TYPE_FILTER* type_filter = NULL;
    DNS_GetFilterRuleData(aux, pNodeName, &pEntries, &type_filter);

    // Block mode (no IPs configured)
    if (!pEntries) {
        GAI_LogBlocked(L"GetAddrInfoW", pNodeName, family);
        Dll_Free(nameLwr);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }

    BOOLEAN filterA = !type_filter || DNS_IsTypeInFilterList(type_filter, DNS_TYPE_A);
    BOOLEAN filterAAAA = !type_filter || DNS_IsTypeInFilterList(type_filter, DNS_TYPE_AAAA);
    if (family == AF_UNSPEC && filterA != filterAAAA) {
        Dll_Free(nameLwr);
        return GAI_ResolveMixedW(pNodeName, pServiceName, pHints, pEntries, filterA, ppResult);
    }

    // Check type filter
    if (family == AF_INET6 ? !filterAAAA : !filterA) {
        // Type not in filter list or negated - try encrypted DNS first, then passthrough
        if (EncryptedDns_IsEnabled()) {
            INT encResult = GAI_TryEncDnsForGetAddrInfoW(pNodeName, pServiceName, pHints, family, L"type passthrough", ppResult);
            Dll_Free(nameLwr);
            return encResult;
        }
        
        // EncDns disabled - passthrough to system DNS
        GAI_LogPassthrough(L"GetAddrInfoW", pNodeName, family, L"type not in filter");
        Dll_Free(nameLwr);
        return GAI_SysPassthroughWithRebind(pNodeName, pServiceName, pHints, ppResult);
    }

    // Build synthesized response
    INT serviceError = 0;
    PADDRINFOW pResult = WSA_BuildAddrInfoList(pNodeName, pServiceName, pHints, pEntries, NULL, &serviceError);
    if (!pResult) {
        // No matching entries for requested family - return NODATA-like error
        if (!serviceError)
            GAI_LogNoData(L"GetAddrInfoW", pNodeName, family);
        Dll_Free(nameLwr);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(serviceError ? serviceError : WSANO_DATA);
        return serviceError ? serviceError : WSANO_DATA;
    }

    // Log successful interception
    if (pEntries) {
        GAI_LogIntercepted(L"GetAddrInfoW", pNodeName, family, pEntries, FALSE);
    }
    
    Dll_Free(nameLwr);
    *ppResult = pResult;
    return 0;  // Success
}

//---------------------------------------------------------------------------
// WSA_getaddrinfo
//
// Hook for getaddrinfo (ANSI version) - Just pass through to system
// The system's getaddrinfo will internally call GetAddrInfoW which we intercept
// This avoids heap ownership issues with Unicode->ANSI conversion
//---------------------------------------------------------------------------

_FX INT WSAAPI WSA_getaddrinfo(
    PCSTR           pNodeName,
    PCSTR           pServiceName,
    const ADDRINFOA* pHints,
    PADDRINFOA*     ppResult)
{
    if (DNS_HasResolverRules() && pNodeName) {
        int family = pHints ? pHints->ai_family : AF_UNSPEC;
        int wlen = MultiByteToWideChar(CP_ACP, 0, pNodeName, -1, NULL, 0);
        if (wlen <= 0 || wlen >= 512) {
            if (__sys_WSASetLastError)
                __sys_WSASetLastError(WSAHOST_NOT_FOUND);
            return WSAHOST_NOT_FOUND;
        }
        WCHAR* nodeW = (WCHAR*)Dll_AllocTemp((ULONG)(wlen * sizeof(WCHAR)));
        if (nodeW && MultiByteToWideChar(CP_ACP, 0, pNodeName, -1, nodeW, wlen) > 0) {
            if (!DNS_IsValidQueryName(nodeW)) {
                GAI_LogBlocked(L"getaddrinfo", nodeW, family);
                if (__sys_WSASetLastError)
                    __sys_WSASetLastError(WSAHOST_NOT_FOUND);
                Dll_Free(nodeW);
                return WSAHOST_NOT_FOUND;
            }
        }
        if (nodeW)
            Dll_Free(nodeW);
    }

    // The system converts its own wide results to ANSI. Keep that nested
    // lookup on the system heap without affecting other resolver threads.
    THREAD_DATA* data = Dll_GetTlsData(NULL);
    BOOLEAN previous = data ? data->dns_in_getaddrinfoex : 0;
    if (data)
        data->dns_in_getaddrinfoex |= WSA_IN_SYSTEM_ANSI;
    INT result = __sys_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    if (data)
        data->dns_in_getaddrinfoex = previous;

    // Post-sanitize system results for rebind protection (ANSI callers).
    if (result == 0 && ppResult && *ppResult && pNodeName && DNS_Rebind_IsEnabled()) {
        int wlen = MultiByteToWideChar(CP_ACP, 0, pNodeName, -1, NULL, 0);
        if (wlen > 0 && wlen < 512) {
            WCHAR* nodeW = (WCHAR*)Dll_AllocTemp((ULONG)(wlen * sizeof(WCHAR)));
            if (nodeW) {
                if (MultiByteToWideChar(CP_ACP, 0, pNodeName, -1, nodeW, wlen) > 0) {
                    DNS_Rebind_SanitizeAddrInfoA(nodeW, ppResult);
                }
                Dll_Free(nodeW);
            }
        }
        if (ppResult && !*ppResult) {
            result = WSAHOST_NOT_FOUND;
            if (__sys_WSASetLastError)
                __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        }
    }

    return result;
}

//---------------------------------------------------------------------------
// WSA_GetAddrInfoExW
//
// Hook for GetAddrInfoExW - extended async version
// For async calls, we passthrough to system - DnsQueryEx hook handles filtering
// For sync calls, we intercept directly when a filter matches
//---------------------------------------------------------------------------

_FX INT WSAAPI WSA_GetAddrInfoExW(
    PCWSTR          pName,
    PCWSTR          pServiceName,
    DWORD           dwNameSpace,
    LPGUID          lpNspId,
    const ADDRINFOEXW* hints,
    PADDRINFOEXW*   ppResult,
    struct timeval* timeout,
    LPOVERLAPPED    lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE        lpHandle)
{
    // Reusing an OVERLAPPED for a native request must not retain our old tag.
    GAI_ClearMixedExStatus(lpOverlapped);
    int family = hints ? hints->ai_family : AF_UNSPEC;
    int hints_flags = hints ? hints->ai_flags : 0;
    BOOLEAN isAsync = (lpOverlapped || lpCompletionRoutine) ? TRUE : FALSE;
    
    // Debug log entry
    GAI_LogDebugEntryEx(L"GetAddrInfoExW", pName, pServiceName, family, (const ADDRINFOW*)hints);
    
    // Check basic preconditions - passthrough if not filterable
    if (!DNS_FilterEnabled || !pName || !ppResult) {
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
            hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle, isAsync);
    }

    WCHAR* nameLwr = NULL;
    BOOLEAN excludedFromFiltering = FALSE;
    DNS_EXCLUDE_RESOLVE_MODE excludeMode = DNS_EXCLUDE_RESOLVE_SYS;
    const WCHAR* passthroughReason = NULL;
    GAI_NAME_CHECK_RESULT precheck = GAI_PrepareNameLwrForCheck(
        pName, family, hints_flags, &nameLwr, &excludedFromFiltering, &excludeMode, &passthroughReason);

    if (precheck == GAI_NAME_CHECK_NUMERICHOST_REJECT) {
        GAI_LogDebugNumericHostReject(L"GetAddrInfoExW", pName);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }

    if (precheck == GAI_NAME_CHECK_INVALID) {
        if (nameLwr)
            Dll_Free(nameLwr);
        GAI_LogBlocked(L"GetAddrInfoExW", pName, family);
        *ppResult = NULL;
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }

    if (precheck == GAI_NAME_CHECK_PASSTHROUGH_SYS) {
        if (passthroughReason)
            GAI_LogPassthrough(L"GetAddrInfoExW", pName, family, passthroughReason);
        if (nameLwr)
            Dll_Free(nameLwr);
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                              hints, ppResult, timeout, lpOverlapped,
                              lpCompletionRoutine, lpHandle, isAsync);
    }

    if (precheck == GAI_NAME_CHECK_EXCLUDED_SYS) {
        if (nameLwr)
            Dll_Free(nameLwr);

        INT result = GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                                    hints, ppResult, timeout, lpOverlapped,
                                    lpCompletionRoutine, lpHandle, isAsync);

        if (result == 0 && ppResult && *ppResult) {
            LIST log_list;
            WSA_BuildIPEntryListFromAddrInfoExW(*ppResult, &log_list);
            GAI_LogPassthroughWithEntries(L"GetAddrInfoExW", pName, family, &log_list,
                                          passthroughReason ? passthroughReason : L"excluded from filtering");
            DNS_FreeIPEntryList(&log_list);
        } else {
            GAI_LogPassthrough(L"GetAddrInfoExW", pName, family,
                               passthroughReason ? passthroughReason : L"excluded from filtering");
        }
        return result;
    }

    // Check if domain matches any filter
    PATTERN* found = NULL;
    if (!excludedFromFiltering) {
        found = DNS_FindPatternInFilterList(nameLwr);
    }
    
    if (!found) {
        // No filter match - use encrypted DNS exclusively if enabled, otherwise system DNS
        if (EncryptedDns_IsEnabled()) {
            GAI_LogDebugEncDnsPath(L"GetAddrInfoExW", pName, family);
            
            INT encResult = GAI_TryEncDnsForGetAddrInfoExW(pName, family, hints, pServiceName, NULL, ppResult, lpHandle);
            if (encResult == 0 && lpHandle) *lpHandle = NULL;
            Dll_Free(nameLwr);
            return encResult;
        }
        
        // EncDns disabled - passthrough to system DNS
        GAI_LogPassthrough(L"GetAddrInfoExW", pName, family, L"no filter match");
        Dll_Free(nameLwr);
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                              hints, ppResult, timeout, lpOverlapped,
                              lpCompletionRoutine, lpHandle, isAsync);
    }

    // Domain matches filter - check certificate
    extern BOOLEAN DNS_HasValidCertificate;
    if (!DNS_HasValidCertificate) {
        // Domain matches filter but no cert - use encrypted DNS exclusively if enabled, otherwise passthrough
        if (EncryptedDns_IsEnabled()) {
            INT encResult = GAI_TryEncDnsForGetAddrInfoExW(pName, family, hints, pServiceName, L"no cert", ppResult, lpHandle);
            if (encResult == 0 && lpHandle) *lpHandle = NULL;
            Dll_Free(nameLwr);
            return encResult;
        }
        
        // EncDns disabled - passthrough to system DNS
        GAI_LogPassthrough(L"GetAddrInfoExW", pName, family, L"no certificate");
        Dll_Free(nameLwr);
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                              hints, ppResult, timeout, lpOverlapped,
                              lpCompletionRoutine, lpHandle, isAsync);
    }

    // Get aux data from filter pattern
    PVOID* aux = Pattern_Aux(found);
    if (!aux || !*aux) {
        Dll_Free(nameLwr);
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                              hints, ppResult, timeout, lpOverlapped,
                              lpCompletionRoutine, lpHandle, isAsync);
    }

    // --- Domain matches a filter with valid aux, we handle it directly (sync or async) ---
    Dll_Free(nameLwr);  // Free the lowercase copy, we have aux now
    
    LIST* pEntries = NULL;
    DNS_TYPE_FILTER* type_filter = NULL;
    DNS_GetFilterRuleData(aux, pName, &pEntries, &type_filter);

    // Block mode - domain is blocked
    if (!pEntries) {
        GAI_LogBlocked(L"GetAddrInfoExW", pName, family);
        
        if (ppResult)
            *ppResult = NULL;
        if (lpHandle)
            *lpHandle = NULL;
        
        // Set error for both sync and async
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSAHOST_NOT_FOUND);
        
        // For async calls that we're blocking synchronously:
        // Return error immediately - don't call completion routine
        // The application will see the error return value and handle it
        // (Completion routine is only called for truly async operations)
        
        // Return immediate error (not WSA_IO_PENDING) - operation never started
        return WSAHOST_NOT_FOUND;
    }

    BOOLEAN filterA = !type_filter || DNS_IsTypeInFilterList(type_filter, DNS_TYPE_A);
    BOOLEAN filterAAAA = !type_filter || DNS_IsTypeInFilterList(type_filter, DNS_TYPE_AAAA);
    if (family == AF_UNSPEC && filterA != filterAAAA) {
        return GAI_ResolveMixedExW(pName, pServiceName, dwNameSpace, lpNspId,
            hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle, pEntries, filterA);
    }

    if (family == AF_INET6 ? !filterAAAA : !filterA) {
        if (EncryptedDns_IsEnabled()) {
            INT encResult = GAI_TryEncDnsForGetAddrInfoExW(pName, family, hints, pServiceName, L"type passthrough", ppResult, lpHandle);
            if (encResult == 0 && lpHandle) *lpHandle = NULL;
            return encResult;
        }
        GAI_LogPassthrough(L"GetAddrInfoExW", pName, family, L"type not in filter");
        return GAI_SysExWithRebind(pName, pServiceName, dwNameSpace, lpNspId,
                              hints, ppResult, timeout, lpOverlapped,
                              lpCompletionRoutine, lpHandle, isAsync);
    }

    // For GetAddrInfoExW, we need to build ADDRINFOEXW structures
    // For simplicity, we'll use the simpler ADDRINFOW version and adapt
    ADDRINFOW hintsW = {0};
    if (hints) {
        hintsW.ai_flags = hints->ai_flags;
        hintsW.ai_family = hints->ai_family;
        hintsW.ai_socktype = hints->ai_socktype;
        hintsW.ai_protocol = hints->ai_protocol;
    }

    // Build basic ADDRINFOW first
    INT serviceError = 0;
    PADDRINFOW pResultW = WSA_BuildAddrInfoList(pName, pServiceName, &hintsW, pEntries, NULL, &serviceError);
    if (!pResultW) {
        if (!serviceError)
            GAI_LogNoData(L"GetAddrInfoExW", pName, family);
        
        if (ppResult)
            *ppResult = NULL;
        if (lpHandle)
            *lpHandle = NULL;
        
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(serviceError ? serviceError : WSANO_DATA);
        
        // For async calls, return error immediately (don't call completion routine)
        // The application will see the error return value
        
        return serviceError ? serviceError : WSANO_DATA;
    }

    // Convert ADDRINFOW to ADDRINFOEXW using helper
    PADDRINFOEXW pResultEx = NULL;
    if (!WSA_ConvertAddrInfoWToEx(pResultW, &pResultEx)) {
        // pResultW is freed by the helper on failure
        if (__sys_WSASetLastError)
            __sys_WSASetLastError(WSA_NOT_ENOUGH_MEMORY);
        return WSA_NOT_ENOUGH_MEMORY;
    }

    // Log successful interception
    if (pEntries) {
        GAI_LogIntercepted(L"GetAddrInfoExW", pName, family, pEntries, FALSE);
    }
    
    *ppResult = pResultEx;
    
    // For async calls that we complete synchronously:
    // According to GetAddrInfoExW behavior, if we complete immediately, we should:
    // 1. Return 0 (not WSA_IO_PENDING)
    // 2. NOT call the completion routine (only called for truly async operations)
    // 3. Results are immediately available in *ppResult
    // The application will see return value 0 and use *ppResult directly
    
    // Return immediate success (not WSA_IO_PENDING)
    // For both sync and async, the result is immediately available in *ppResult
    return 0;
}

//---------------------------------------------------------------------------
// DNS_IsOurAddrInfo
//
// Helper function to check if an ADDRINFO allocation belongs to us.
// Uses HeapValidate on the private DNS filter heap instead of flags-based
// marker. This avoids setting non-standard bits in ai_flags which could
// confuse applications (e.g., ping.exe not displaying canonical names
// when ai_flags has high bit set making it negative as signed int).
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_IsOurAddrInfo(PVOID pAddrInfo)
{
    HANDLE hHeap = g_DnsFilterHeap;
    if (!hHeap || !pAddrInfo)
        return FALSE;
    return HeapValidate(hHeap, 0, pAddrInfo) ? TRUE : FALSE;
}

//---------------------------------------------------------------------------
// WSA_FreeAddrInfo_Common
//
// Shared implementation for freeaddrinfo/FreeAddrInfoW/FreeAddrInfoExW.
// Frees our synthesized addrinfo chains from the DNS private heap; otherwise
// forwards to the real system free function.
//---------------------------------------------------------------------------

typedef VOID (WSAAPI *P_freeaddrinfo_void)(PVOID pAddrInfo);

static VOID WSA_FreeAddrInfo_Common(PVOID pAddrInfo, P_freeaddrinfo_void sysFree, SIZE_T nextOffset)
{
    if (!pAddrInfo) {
        if (sysFree)
            sysFree(pAddrInfo);
        return;
    }

    // Check if this allocation belongs to our private DNS filter heap.
    // Uses HeapValidate instead of flags-based marker to avoid polluting ai_flags.
    if (!DNS_IsOurAddrInfo(pAddrInfo)) {
        if (sysFree)
            sysFree(pAddrInfo);
        return;
    }

    HANDLE hHeap = g_DnsFilterHeap;  // Already validated non-NULL in DNS_IsOurAddrInfo

    // CRITICAL: Our implementations allocate everything in ONE block!
    // Do NOT free embedded pointers (ai_addr/ai_canonname) separately.
    while (pAddrInfo) {
        PVOID pNext = *(PVOID*)((BYTE*)pAddrInfo + nextOffset);

        // Validate heap before freeing to catch corruption early
        if (!HeapValidate(hHeap, 0, pAddrInfo)) {
            break;
        }

        HeapFree(hHeap, 0, pAddrInfo);
        pAddrInfo = pNext;
    }
}

//---------------------------------------------------------------------------
// WSA_freeaddrinfo
//
// Hook for freeaddrinfo (ANSI) - frees ADDRINFOA structures
// Use private heap to distinguish OUR allocations from system allocations
//---------------------------------------------------------------------------

_FX VOID WSAAPI WSA_freeaddrinfo(PADDRINFOA pAddrInfo)
{
    WSA_FreeAddrInfo_Common(
        (PVOID)pAddrInfo,
        (P_freeaddrinfo_void)__sys_freeaddrinfo,
        (SIZE_T)FIELD_OFFSET(ADDRINFOA, ai_next));
}

//---------------------------------------------------------------------------
// WSA_FreeAddrInfoW
//
// Hook for FreeAddrInfoW - frees ADDRINFOW structures
// Use private heap to distinguish our allocations from system allocations
//---------------------------------------------------------------------------

_FX VOID WSAAPI WSA_FreeAddrInfoW(PADDRINFOW pAddrInfo)
{
    WSA_FreeAddrInfo_Common(
        (PVOID)pAddrInfo,
        (P_freeaddrinfo_void)__sys_FreeAddrInfoW,
        (SIZE_T)FIELD_OFFSET(ADDRINFOW, ai_next));
}

//---------------------------------------------------------------------------
// WSA_FreeAddrInfoExW
//
// Hook for FreeAddrInfoExW - frees ADDRINFOEXW structures
// Use private heap to distinguish our allocations from system allocations
//---------------------------------------------------------------------------

_FX VOID WSAAPI WSA_FreeAddrInfoExW(PADDRINFOEXW pAddrInfoEx)
{
    WSA_FreeAddrInfo_Common(
        (PVOID)pAddrInfoEx,
        (P_freeaddrinfo_void)__sys_FreeAddrInfoExW,
        (SIZE_T)FIELD_OFFSET(ADDRINFOEXW, ai_next));
}

//---------------------------------------------------------------------------
// DNS_Cleanup
//
// Cleanup DNS filter resources (called at DLL unload)
//---------------------------------------------------------------------------

_FX void DNS_Cleanup(void)
{
    EncryptedDns_Cleanup();
    
    // Destroy our private heap if it was created
    HANDLE hHeap = InterlockedExchangePointer(&g_DnsFilterHeap, NULL);
    if (hHeap) {
        HeapDestroy(hHeap);
    }
}
