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

//---------------------------------------------------------------------------
// DNS Rebind Protection Implementation
//
// Prevents DNS rebinding attacks by filtering private/loopback IP addresses
// in DNS responses. Filtered A/AAAA answers are removed.
//---------------------------------------------------------------------------

#define NOGDI
#include "dll.h"

#include <windows.h>
#include <wchar.h>
#include <windns.h>
#include "dns_rebind.h"
#include "dns_filter.h"
#include "dns_logging.h"
#include "dns_filter_util.h"
#include "dns_wire.h"
#include "dns_encrypted.h"  // For EncryptedDns_IsServerHostname()
#include "common/netfw.h"
#include "common/list.h"
#include "common/pattern.h"
#include "common/str_util.h"

extern POOL* Dll_Pool;

// External from net.c
extern void WSA_DumpIP(ADDRESS_FAMILY af, IP_ADDRESS* pIP, wchar_t* pStr);

//---------------------------------------------------------------------------
// DNS_Rebind_AppendFilteredIpMsg
//---------------------------------------------------------------------------

_FX void DNS_Rebind_AppendFilteredIpMsg(
    WCHAR* msg,
    SIZE_T msg_cch,
    ADDRESS_FAMILY af,
    const IP_ADDRESS* pIP)
{
    if (!msg || msg_cch == 0 || !pIP)
        return;

    msg[msg_cch - 1] = L'\0';

    SIZE_T len = wcslen(msg);
    if (len >= msg_cch - 1)
        return;

    WCHAR ip_msg[128] = L"";
    WSA_DumpIP(af, (IP_ADDRESS*)pIP, ip_msg);

    SIZE_T avail = msg_cch - 1 - len;
    if (avail == 0)
        return;

    Sbie_snwprintf(msg + len, avail + 1, L"%s", ip_msg);
}

//---------------------------------------------------------------------------
// Configuration
//---------------------------------------------------------------------------

// Rebind protection enable patterns
// Format: DnsRebindProtection=[process,]y|n[;Domain=pattern]
// Notes:
//   - The action flag is mandatory.
//   - <domain> supports '*' and '?' wildcards (case-insensitive).
//   - Special token: @nodot@ matches single-label names (no dots, trailing dot ignored).
//   - Special token: @ip@ matches IP literals (IPv4/IPv6).
//   - IP literals and single-label domains are ignored unless @ip@/@nodot@ is explicitly configured.
//   - More specific rules override less specific rules (exact domain beats '*.domain').
// Examples:
//   DnsRebindProtection=y                                 # Enable globally
//   DnsRebindProtection=nslookup.exe,n                    # Disable for a process
//   DnsRebindProtection=y;Domain=*.local                 # Enable for *.local
//   DnsRebindProtection=n;Domain=*.example.com           # Disable for *.example.com
//   DnsRebindProtection=y;Domain=host123.example.com     # Re-enable exact name
//   DnsRebindProtection=y;Domain=@nodot@                 # Opt-in single-label names
//   DnsRebindProtection=y;Domain=@ip@                    # Opt-in IP literals
static LIST DNS_RebindPatterns;

//---------------------------------------------------------------------------
// External Dependencies
//---------------------------------------------------------------------------

extern BOOLEAN DNS_HasValidCertificate;
extern BOOLEAN DNS_TraceFlag;
extern BOOLEAN DNS_DebugFlag;
extern ULONGLONG GetTickCount64(void);

#if !defined(_DNSDEBUG)
#undef DNS_DebugFlag
#define DNS_DebugFlag 0
#endif

extern const WCHAR* Dll_ImageName;

// System free helpers (resolved at runtime to avoid link dependencies)
typedef VOID (WINAPI *P_FreeAddrInfoW)(PADDRINFOW pAddrInfo);
typedef VOID (WINAPI *P_freeaddrinfo)(PADDRINFOA pAddrInfo);
typedef VOID (WINAPI *P_DnsRecordListFree)(PVOID pRecordList, INT FreeType);
typedef DNS_STATUS (WINAPI *P_DnsQuery_W)(
    PCWSTR              pszName,
    WORD                wType,
    DWORD               Options,
    PVOID               pExtra,
    PDNS_RECORD*        ppQueryResults,
    PVOID*              pReserved);

static BOOLEAN DNS_Rebind_ParseWireForSanitize(
    BYTE* data,
    int data_len,
    const WCHAR* domain,
    BOOLEAN isTcp,
    BYTE** pDnsData,
    int* pDnsLen,
    DNS_WIRE_HEADER** pHeader,
    int* pQuestionOffset,
    USHORT* pAnswerCount,
    USHORT* pNsCount,
    USHORT* pAddCount,
    BOOLEAN* pHasLengthPrefix);

static P_DnsRecordListFree DNS_Rebind_GetDnsRecordListFree(void);
static P_DnsQuery_W DNS_Rebind_GetDnsQueryW(void);


// Generic function pointer resolver - reduces boilerplate for lazy-loading APIs
#define DEFINE_LAZY_PROC(type, name, dll, proc) \
    static type name(void) { \
        static type fn = NULL; \
        if (!fn) { \
            HMODULE h = GetModuleHandleW(dll); \
            if (!h) h = LoadLibraryW(dll); \
            if (h) fn = (type)GetProcAddress(h, proc); \
        } \
        return fn; \
    }

DEFINE_LAZY_PROC(P_FreeAddrInfoW, DNS_Rebind_GetFreeAddrInfoW, L"ws2_32.dll", "FreeAddrInfoW")
DEFINE_LAZY_PROC(P_freeaddrinfo, DNS_Rebind_GetFreeAddrInfoA, L"ws2_32.dll", "freeaddrinfo")
DEFINE_LAZY_PROC(P_DnsRecordListFree, DNS_Rebind_GetDnsRecordListFree, L"dnsapi.dll", "DnsRecordListFree")
DEFINE_LAZY_PROC(P_DnsQuery_W, DNS_Rebind_GetDnsQueryW, L"dnsapi.dll", "DnsQuery_W")

//---------------------------------------------------------------------------
// IP Address Conversion Helpers - centralized conversion to IP_ADDRESS format
//---------------------------------------------------------------------------

// Convert IPv4 address (in network byte order) to IP_ADDRESS
static __inline void DNS_Rebind_IPv4ToIpAddress(DWORD ipv4_net_order, IP_ADDRESS* pIP)
{
    memset(pIP, 0, sizeof(IP_ADDRESS));
    pIP->Data32[3] = ipv4_net_order;
}

static __inline void DNS_Rebind_IPv4BytesToIpAddress(const BYTE* ipv4, IP_ADDRESS* pIP)
{
    memset(pIP, 0, sizeof(IP_ADDRESS));
    memcpy(&pIP->Data32[3], ipv4, sizeof(DWORD));
}

// Convert IPv6 address (16 bytes) to IP_ADDRESS
static __inline void DNS_Rebind_IPv6ToIpAddress(const BYTE* ipv6_bytes, IP_ADDRESS* pIP)
{
    memset(pIP, 0, sizeof(IP_ADDRESS));
    memcpy(pIP->Data, ipv6_bytes, 16);
}

// Convert SOCKADDR to IP_ADDRESS, returns TRUE if conversion succeeded
static BOOLEAN DNS_Rebind_SockaddrToIpAddress(ADDRESS_FAMILY af, const void* sockaddr, IP_ADDRESS* pIP)
{
    if (!sockaddr || !pIP)
        return FALSE;

    if (af == AF_INET) {
        const SOCKADDR_IN* sa4 = (const SOCKADDR_IN*)sockaddr;
        DNS_Rebind_IPv4ToIpAddress(sa4->sin_addr.S_un.S_addr, pIP);
        return TRUE;
    }
    else if (af == AF_INET6) {
        const SOCKADDR_IN6_LH* sa6 = (const SOCKADDR_IN6_LH*)sockaddr;
        DNS_Rebind_IPv6ToIpAddress(sa6->sin6_addr.u.Byte, pIP);
        return TRUE;
    }

    return FALSE;
}

//---------------------------------------------------------------------------
// DNS_Rebind_SanitizeDnsWireResponseKeepLengthNodata
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_Rebind_SanitizeDnsWireResponseKeepLengthNodata(
    BYTE* data,
    int data_len,
    const WCHAR* domain,
    BOOLEAN isTcp,
    ULONG* pFilteredA,
    ULONG* pFilteredAAAA)
{
    if (pFilteredA)
        *pFilteredA = 0;
    if (pFilteredAAAA)
        *pFilteredAAAA = 0;

    BYTE* dns_data = NULL;
    int dns_len = 0;
    DNS_WIRE_HEADER* header = NULL;
    int offset = 0;
    USHORT answer_count = 0;
    USHORT ns_count = 0;
    USHORT add_count = 0;
    BOOLEAN has_length_prefix = FALSE;

    if (!DNS_Rebind_ParseWireForSanitize(
            data, data_len, domain, isTcp,
            &dns_data, &dns_len, &header, &offset,
            &answer_count, &ns_count, &add_count,
            &has_length_prefix))
        return FALSE;

    (void)has_length_prefix;

    ULONG filteredA = 0;
    ULONG filteredAAAA = 0;

    typedef struct _DNS_REBIND_FILTERED_IP {
        ADDRESS_FAMILY af;
        IP_ADDRESS     ip;
    } DNS_REBIND_FILTERED_IP;

    DNS_REBIND_FILTERED_IP filtered_ips[16];
    ULONG filtered_ip_count = 0;

    int read_offset = offset;

    struct {
        USHORT count;
    } sections[3] = {
        { answer_count },
        { ns_count },
        { add_count },
    };

    // Pre-scan: find the first non-filtered A and AAAA IP to use as replacement.
    // When we filter a record in-place, duplicating a valid IP from the same response
    // is better than zeroing to 0.0.0.0/:: because clients won't see a bogus address.
    BYTE replacement_a[4];
    BOOLEAN has_replacement_a = FALSE;
    BYTE replacement_aaaa[16];
    BOOLEAN has_replacement_aaaa = FALSE;
    {
        int scan_off = offset;
        for (int sc = 0; sc < 3; ++sc) {
            for (USHORT si = 0; si < sections[sc].count; ++si) {
                if (!DNS_WireSkipName(dns_data, dns_len, &scan_off))
                    goto done_prescan;
                if (scan_off + 10 > dns_len)
                    goto done_prescan;
                USHORT st;
                if (!DNS_WireReadU16(dns_data, dns_len, scan_off, &st))
                    goto done_prescan;
                scan_off += 2; // TYPE
                scan_off += 2; // CLASS
                scan_off += 4; // TTL
                USHORT srdl;
                if (!DNS_WireReadU16(dns_data, dns_len, scan_off, &srdl))
                    goto done_prescan;
                scan_off += 2; // RDLENGTH
                if (scan_off + srdl > dns_len)
                    goto done_prescan;
                if (st == DNS_TYPE_A && srdl == 4 && !has_replacement_a) {
                    IP_ADDRESS sip;
                    DNS_Rebind_IPv4BytesToIpAddress(dns_data + scan_off, &sip);
                    if (!DNS_Rebind_ShouldFilterIpForDomain(domain, &sip, AF_INET)) {
                        memcpy(replacement_a, dns_data + scan_off, 4);
                        has_replacement_a = TRUE;
                    }
                } else if (st == DNS_TYPE_AAAA && srdl == 16 && !has_replacement_aaaa) {
                    IP_ADDRESS sip;
                    DNS_Rebind_IPv6ToIpAddress(dns_data + scan_off, &sip);
                    if (!DNS_Rebind_ShouldFilterIpForDomain(domain, &sip, AF_INET6)) {
                        memcpy(replacement_aaaa, dns_data + scan_off, 16);
                        has_replacement_aaaa = TRUE;
                    }
                }
                scan_off += srdl;
            }
        }
    done_prescan:;
    }

    // Main pass: replace filtered RDATA in-place.
    // Uses a valid IP from the pre-scan (duplicate) when available, falls back to 0.0.0.0/::.
    for (int s = 0; s < 3; ++s) {
        for (USHORT i = 0; i < sections[s].count; ++i) {
            if (!DNS_WireSkipName(dns_data, dns_len, &read_offset))
                return FALSE;

            // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
            if (read_offset + 10 > dns_len)
                return FALSE;

            USHORT rr_type;
            if (!DNS_WireReadU16(dns_data, dns_len, read_offset, &rr_type))
                return FALSE;
            read_offset += 2;
            read_offset += 2; // CLASS
            read_offset += 4; // TTL
            USHORT rdlength;
            if (!DNS_WireReadU16(dns_data, dns_len, read_offset, &rdlength))
                return FALSE;
            read_offset += 2;

            if (read_offset + rdlength > dns_len)
                return FALSE;

            if (rr_type == DNS_TYPE_A && rdlength == 4) {
                IP_ADDRESS ip;
                DNS_Rebind_IPv4BytesToIpAddress(dns_data + read_offset, &ip);
                if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET)) {
                    filteredA++;
                    // Replace filtered IP RDATA in-place.
                    // Prefer duplicating a valid IP so clients don't see 0.0.0.0.
                    // Critical for TCP payload-only buffers where the length prefix
                    // was already delivered and we cannot change the total size.
                    if (has_replacement_a)
                        memcpy(dns_data + read_offset, replacement_a, 4);
                    else
                        memset(dns_data + read_offset, 0, 4);
                    if (filtered_ip_count < (ULONG)(sizeof(filtered_ips) / sizeof(filtered_ips[0]))) {
                        filtered_ips[filtered_ip_count].af = AF_INET;
                        filtered_ips[filtered_ip_count].ip = ip;
                        filtered_ip_count++;
                    }
                }
            } else if (rr_type == DNS_TYPE_AAAA && rdlength == 16) {
                IP_ADDRESS ip;
                DNS_Rebind_IPv6ToIpAddress(dns_data + read_offset, &ip);
                if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET6)) {
                    filteredAAAA++;
                    // Replace filtered IP RDATA in-place (prefer valid IP duplicate).
                    if (has_replacement_aaaa)
                        memcpy(dns_data + read_offset, replacement_aaaa, 16);
                    else
                        memset(dns_data + read_offset, 0, 16);
                    if (filtered_ip_count < (ULONG)(sizeof(filtered_ips) / sizeof(filtered_ips[0]))) {
                        filtered_ips[filtered_ip_count].af = AF_INET6;
                        filtered_ips[filtered_ip_count].ip = ip;
                        filtered_ip_count++;
                    }
                }
            }

            read_offset += rdlength;
        }
    }

    if (pFilteredA)
        *pFilteredA = filteredA;
    if (pFilteredAAAA)
        *pFilteredAAAA = filteredAAAA;

    if (filteredA || filteredAAAA) {
        // Filtered IPs have been replaced in-place above.
        // The DNS wire format structure is preserved (record counts, offsets, OPT)
        // so the response remains parseable. TCP payload-only buffers require this
        // approach because the length prefix was already delivered to the client.

        if (!DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_WIRE)) {
            WCHAR msg[1024];
            msg[0] = L'\0';
            for (ULONG i = 0; i < filtered_ip_count; ++i) {
                WCHAR ip_msg[128] = L"";
                WSA_DumpIP(filtered_ips[i].af, &filtered_ips[i].ip, ip_msg);

                size_t len = wcslen(msg);
                size_t avail = (sizeof(msg) / sizeof(msg[0])) - len;
                if (avail <= 2)
                    break;

                Sbie_snwprintf(msg + len, avail, L"%s", ip_msg);
            }
            DNS_TRACE_LOG(L"[DNS Rebind] Filtered IP(s) for domain %s%s", domain, msg);
            DNS_TRACE_LOG(L"[DNS Rebind] Filtered raw DNS response (kept length) for domain: %s (A=%lu, AAAA=%lu)",
                          domain, filteredA, filteredAAAA);
        }

        return TRUE;
    }

    return FALSE;
}

//---------------------------------------------------------------------------
// Rebind Pattern Entry
//---------------------------------------------------------------------------

typedef struct _REBIND_PATTERN {
    LIST_ELEM list_elem;
    PATTERN* domain_pattern;
    BOOLEAN enabled;
} REBIND_PATTERN;

//---------------------------------------------------------------------------
// Rebind Filtered-IP Rule Entry
//---------------------------------------------------------------------------

typedef struct _REBIND_IP_RULE {
    LIST_ELEM list_elem;
    PATTERN* domain_pattern;
    WCHAR* ip_pattern;          // IP pattern string (for logging)
    BOOLEAN enabled;            // TRUE = filter, FALSE = allow/override
    IP_MATCH_SPEC address;
} REBIND_IP_RULE;

//---------------------------------------------------------------------------
// Module State
//---------------------------------------------------------------------------

// Indicates whether DnsRebindProtection has any enabled patterns.
// Used to suppress FilterDnsIP-related logging when protection is disabled.
// volatile: read from multiple threads without holding a lock
static volatile BOOLEAN DNS_Rebind_ProtectionEnabled = FALSE;
static volatile LONG DNS_Rebind_InitState = 0; // 0=uninitialized, 1=initializing, 2=initialized

//---------------------------------------------------------------------------
// Common domain pattern matching helpers
//---------------------------------------------------------------------------

static BOOLEAN DNS_Rebind_ParseProtectionConfig(
    WCHAR* buf,
    WCHAR** pDomainOut,
    BOOLEAN* pEnabledOut);
static BOOLEAN DNS_Rebind_AddPattern(const WCHAR* domain_pattern, BOOLEAN enabled, ULONG level);
static BOOLEAN DNS_Rebind_IsIpLiteral(const WCHAR* domain);

//---------------------------------------------------------------------------
// FilterDnsIP parsing helpers
//---------------------------------------------------------------------------

static BOOLEAN DNS_Rebind_IsIpLiteral(const WCHAR* domain)
{
    return NetFw_ParseIpLiteral(domain, NULL, NULL);
}

static void DNS_Rebind_GetV4Candidates(const IP_ADDRESS* pIP, BYTE out1[4])
{
    // Correctly extract the embedded IPv4 from all IPv6 transition types
    const BYTE* addr = (const BYTE*)pIP->Data;

    // Teredo (2001:0000::/32): client IPv4 is in last 4 bytes, XOR'd with 0xFF
    if (addr[0] == 0x20 && addr[1] == 0x01 && addr[2] == 0x00 && addr[3] == 0x00) {
        out1[0] = addr[12] ^ 0xFF;
        out1[1] = addr[13] ^ 0xFF;
        out1[2] = addr[14] ^ 0xFF;
        out1[3] = addr[15] ^ 0xFF;
        return;
    }

    // 6to4 (2002::/16): IPv4 is in bytes 2-5
    if (addr[0] == 0x20 && addr[1] == 0x02) {
        out1[0] = addr[2];
        out1[1] = addr[3];
        out1[2] = addr[4];
        out1[3] = addr[5];
        return;
    }

    // IPv4-mapped/compatible: IPv4 is in bytes 12-15
    out1[0] = addr[12];
    out1[1] = addr[13];
    out1[2] = addr[14];
    out1[3] = addr[15];
}

static BOOLEAN DNS_Rebind_IsV4Like(const IP_ADDRESS* pIP)
{
    if (!pIP)
        return FALSE;
    const BYTE* a = (const BYTE*)pIP->Data;

    // Detect all IPv6 transition mechanisms that embed IPv4 addresses
    // Teredo tunneling (2001:0000::/32) - RFC 4380
    if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x00 && a[3] == 0x00)
        return TRUE;
    // 6to4 tunneling (2002::/16) - RFC 3056
    if (a[0] == 0x20 && a[1] == 0x02)
        return TRUE;

    for (int i = 0; i < 10; ++i) {
        if (a[i] != 0)
            return FALSE;
    }
    // Accept IPv4-compatible (::w.x.y.z, deprecated) and IPv4-mapped (::ffff:w.x.y.z)
    if ((a[10] == 0 && a[11] == 0) || (a[10] == 0xFF && a[11] == 0xFF))
        return TRUE;
    return FALSE;
}

static BOOLEAN DNS_Rebind_IsV4LikeWithHint(const IP_ADDRESS* pIP, ADDRESS_FAMILY af_hint)
{
    if (af_hint == AF_INET)
        return TRUE;
    if (af_hint == AF_INET6)
        return NetFw_IsIpv4MappedAddress(pIP);
    return DNS_Rebind_IsV4Like(pIP);
}

static BOOLEAN DNS_Rebind_IpRuleMatches(
    const REBIND_IP_RULE* rule, WCHAR* domain_lwr, ULONG domain_len, const IP_ADDRESS* pIP,
    ADDRESS_FAMILY af_hint, int* pDomainMatch)
{
    if (pDomainMatch)
        *pDomainMatch = 0;

    if (!rule || !pIP)
        return FALSE;

    if (!domain_lwr || domain_len == 0)
        return FALSE;

    int domain_match = DNS_MatchDomainPattern(rule->domain_pattern, domain_lwr, domain_len);
    if (domain_match <= 0)
        return FALSE;

    if (rule->address.Type == AF_INET) {
        if (!DNS_Rebind_IsV4LikeWithHint(pIP, af_hint))
            return FALSE;
        BYTE cand[4];
        IP_ADDRESS candidate_ip;
        memset(&candidate_ip, 0, sizeof(candidate_ip));
        DNS_Rebind_GetV4Candidates(pIP, cand);
        memcpy(&candidate_ip.Data[12], cand, sizeof(cand));
        if (!NetFw_MatchIpSpec(&rule->address, &candidate_ip, AF_INET))
            return FALSE;
    } else if (rule->address.Type == AF_INET6) {
        if (af_hint == AF_INET)
            return FALSE;
        if (af_hint == AF_INET6 && NetFw_IsIpv4MappedAddress(pIP))
            return FALSE;
        if (!NetFw_MatchIpSpec(&rule->address, pIP, AF_INET6))
            return FALSE;
    } else {
        return FALSE;
    }

    if (pDomainMatch)
        *pDomainMatch = domain_match;
    return TRUE;
}

static BOOLEAN DNS_Rebind_IsBetterIpRule(
    const REBIND_IP_RULE* candidate, int candidate_match,
    const REBIND_IP_RULE* best, int best_match)
{
    if (!candidate || candidate_match <= 0)
        return FALSE;
    if (!best)
        return TRUE;

    int pattern_priority = Pattern_CompareMatchPriority(
        candidate->domain_pattern,
        candidate_match,
        best->domain_pattern,
        best_match);
    if (pattern_priority != 0)
        return pattern_priority > 0;

    if (candidate->address.PrefixLen != best->address.PrefixLen)
        return candidate->address.PrefixLen > best->address.PrefixLen;

    return TRUE;
}

static LIST DNS_RebindFilteredIpRules;

//---------------------------------------------------------------------------
// String Allocation Helpers
//---------------------------------------------------------------------------

static WCHAR* DNS_Rebind_DuplicateString(const WCHAR* s)
{
    if (!s || !s[0])
        return NULL;
    size_t len = wcslen(s);
    WCHAR* dup = (WCHAR*)Dll_Alloc((len + 1) * sizeof(WCHAR));
    if (dup)
        wmemcpy(dup, s, len + 1);
    return dup;
}

static BOOLEAN DNS_Rebind_AddFilteredIpRule(const WCHAR* domain_pattern, const WCHAR* ip_pattern, BOOLEAN enabled, ULONG level)
{
    if (!ip_pattern || !ip_pattern[0])
        return FALSE;

    // Parse IP pattern first to fail early without allocating
    IP_MATCH_SPEC address;
    if (!NetFw_ParseIpSpec(ip_pattern, &address))
        return FALSE;

    REBIND_IP_RULE* rule = (REBIND_IP_RULE*)Dll_Alloc(sizeof(REBIND_IP_RULE));
    if (!rule)
        return FALSE;
    memset(rule, 0, sizeof(*rule));

    rule->enabled = enabled;
    rule->address = address;
    rule->domain_pattern = Pattern_Create(Dll_Pool, domain_pattern ? domain_pattern : L"*", TRUE, level);
    if (!rule->domain_pattern) {
        Dll_Free(rule);
        return FALSE;
    }
    rule->ip_pattern = DNS_Rebind_DuplicateString(ip_pattern);

    List_Insert_After(&DNS_RebindFilteredIpRules, NULL, rule);
    return TRUE;
}

static BOOLEAN DNS_Rebind_ParseFilteredIpRuleValue(
    WCHAR* buf, WCHAR** pDomainOut, WCHAR** pIpOut, BOOLEAN* pEnabledOut)
{
    if (!buf || !pDomainOut || !pIpOut || !pEnabledOut)
        return FALSE;

    *pDomainOut = NULL;
    *pIpOut = NULL;
    *pEnabledOut = TRUE;

    const WCHAR* options = NULL;
    if (!Config_ParseTaggedBool(buf, pEnabledOut, &options))
        return FALSE;

    const WCHAR* address = NULL;
    ULONG address_len = 0;
    if (!options || !SbieDll_FindTagValuePtr(options, L"Address", &address, &address_len, L'=', L';') || address_len == 0)
        return FALSE;

    const WCHAR* domain = NULL;
    ULONG domain_len = 0;
    SbieDll_FindTagValuePtr(options, L"Domain", &domain, &domain_len, L'=', L';');

    ((WCHAR*)address)[address_len] = L'\0';
    *pIpOut = (WCHAR*)address;
    if (domain && domain_len > 0) {
        ((WCHAR*)domain)[domain_len] = L'\0';
        *pDomainOut = (WCHAR*)domain;
    }

    return TRUE;
}

static BOOLEAN DNS_Rebind_LoadFilteredIpRule(
    const WCHAR* value, ULONG level, ULONG index, void* param)
{
    const WCHAR* log_section = (const WCHAR*)param;

    if (!DNS_IsSuppressLogEnabled()) {
        DNS_DEBUG_LOG(L"[DNS Rebind] FilterDnsIP read from [%s][%lu]: %s",
                      log_section, index, value);
    }

    WCHAR* buf = DNS_Rebind_DuplicateString(value);
    if (!buf)
        return TRUE;

    WCHAR* dom_pat = NULL;
    WCHAR* ip_pat = NULL;
    BOOLEAN enabled = TRUE;

    if (DNS_Rebind_ParseFilteredIpRuleValue(buf, &dom_pat, &ip_pat, &enabled)) {
        if (!DNS_Rebind_AddFilteredIpRule(dom_pat, ip_pat, enabled, level)) {
            DNS_DEBUG_LOG(L"[DNS Rebind] FilterDnsIP add failed in [%s]: level=%lu, dom=%s, ip=%s",
                          log_section,
                          level,
                          dom_pat ? dom_pat : L"(all)",
                          ip_pat ? ip_pat : L"(null)");
        } else if (!DNS_IsSuppressLogEnabled()) {
            DNS_DEBUG_LOG(L"[DNS Rebind] FilterDnsIP added from [%s]: level=%lu, dom=%s, ip=%s, enabled=%d",
                          log_section,
                          level,
                          dom_pat ? dom_pat : L"(all)",
                          ip_pat ? ip_pat : L"(null)",
                          enabled ? 1 : 0);
        }
    } else {
        DNS_DEBUG_LOG(L"[DNS Rebind] FilterDnsIP parse failed in [%s]: %s", log_section, value);
    }

    Dll_Free(buf);
    return TRUE;
}

static void DNS_Rebind_LoadFilteredIpRulesFromSection(const WCHAR* section_name)
{
    const WCHAR* log_section = section_name;
    if (!log_section || !log_section[0]) {
        log_section = (Dll_BoxName && Dll_BoxName[0]) ? Dll_BoxName : L"<box>";
    }

    Config_EnumTaggedSettingsForImageNameExact(
        section_name,
        L"FilterDnsIP",
        Dll_ImageName,
        DNS_Rebind_LoadFilteredIpRule,
        (void*)log_section);
}

static BOOLEAN DNS_Rebind_LoadProtectionRule(
    const WCHAR* value, ULONG level, ULONG index, void* param)
{
    UNREFERENCED_PARAMETER(index);
    UNREFERENCED_PARAMETER(param);

    WCHAR* buf = DNS_Rebind_DuplicateString(value);
    if (!buf)
        return TRUE;

    WCHAR* domain_pattern = NULL;
    BOOLEAN enabled = FALSE;

    if (DNS_Rebind_ParseProtectionConfig(buf, &domain_pattern, &enabled))
        DNS_Rebind_AddPattern(domain_pattern, enabled, level);

    Dll_Free(buf);
    return TRUE;
}

static void DNS_Rebind_LoadProtectionFromSection(const WCHAR* section_name)
{
    Config_EnumTaggedSettingsForImageNameExact(
        section_name,
        L"DnsRebindProtection",
        Dll_ImageName,
        DNS_Rebind_LoadProtectionRule,
        NULL);
}

static BOOLEAN DNS_Rebind_IsFilteredIpByRuleList(const WCHAR* domain, const IP_ADDRESS* pIP, ADDRESS_FAMILY af_hint)
{
    if (!pIP)
        return FALSE;

    if (List_Count(&DNS_RebindFilteredIpRules) <= 0)
        return FALSE;

    if (!domain || !domain[0])
        return FALSE;

    ULONG domain_len = (ULONG)wcslen(domain);
    WCHAR* domain_lwr = (WCHAR*)Dll_AllocTemp((domain_len + 2) * sizeof(WCHAR));
    if (!domain_lwr)
        return FALSE;
    wmemcpy(domain_lwr, domain, domain_len);
    domain_lwr[domain_len] = L'\0';
    _wcslwr(domain_lwr);

    REBIND_IP_RULE* best = NULL;
    int best_domain_match = 0;

    for (REBIND_IP_RULE* entry = (REBIND_IP_RULE*)List_Head(&DNS_RebindFilteredIpRules); entry; entry = (REBIND_IP_RULE*)List_Next(entry)) {
        int domain_match = 0;
        if (!DNS_Rebind_IpRuleMatches(entry, domain_lwr, domain_len, pIP, af_hint, &domain_match))
            continue;
        
        // Format IP address for logging
        WCHAR msg[256] = L"";
        extern void WSA_DumpIP(ADDRESS_FAMILY af, IP_ADDRESS* pIP, wchar_t* pStr);
        ADDRESS_FAMILY af = af_hint;
        if (af != AF_INET && af != AF_INET6)
            af = DNS_Rebind_IsV4Like(pIP) ? AF_INET : AF_INET6;
        WSA_DumpIP(af, (IP_ADDRESS*)pIP, msg);
        
        if (DNS_Rebind_ProtectionEnabled && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
            DNS_TRACE_LOG(L"[DNS Rebind IP] Rule matched: level=%lu, dom=%s, match=%d, prefix=%u, ip_pattern=%s, enabled=%d%s",
                          Pattern_Level(entry->domain_pattern),
                          Pattern_Source(entry->domain_pattern),
                          domain_match,
                          entry->address.PrefixLen,
                          entry->ip_pattern ? entry->ip_pattern : L"(null)",
                          entry->enabled ? 1 : 0, msg);
        }
        if (DNS_Rebind_IsBetterIpRule(entry, domain_match, best, best_domain_match)) {
            best = entry;
            best_domain_match = domain_match;
        }
    }

    Dll_Free(domain_lwr);
    return best ? best->enabled : FALSE;
}

//---------------------------------------------------------------------------
// Check if rebind protection is enabled for domain
// Supports pattern matching with wildcards
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_Rebind_IsEnabledForDomain(const WCHAR* domain)
{
    if (!DNS_Rebind_ProtectionEnabled)
        return FALSE;

    if (!domain) {
        DNS_DEBUG_LOG(L"[DNS Rebind Check] domain is NULL");
        return FALSE;
    }

    if (!List_Head(&DNS_RebindPatterns)) {
        DNS_DEBUG_LOG(L"[DNS Rebind Check] No patterns configured for domain: %s", domain);
        return FALSE;
    }

    if (DNS_IsExcluded(domain))
        return FALSE;

    BOOLEAN is_ip_literal = DNS_Rebind_IsIpLiteral(domain);
    BOOLEAN is_single_label = !is_ip_literal && DNS_IsSingleLabelDomain(domain);
    ULONG domain_len = (ULONG)wcslen(domain);
    WCHAR* domain_lwr = (WCHAR*)Dll_AllocTemp((domain_len + 2) * sizeof(WCHAR));
    if (!domain_lwr)
        return FALSE;

    wmemcpy(domain_lwr, domain, domain_len);
    domain_lwr[domain_len] = L'\0';
    _wcslwr(domain_lwr);

    REBIND_PATTERN* best = NULL;
    int best_match_len = 0;
    REBIND_PATTERN* entry = (REBIND_PATTERN*)List_Head(&DNS_RebindPatterns);
    while (entry) {
        const WCHAR* source = Pattern_Source(entry->domain_pattern);
        int match_len = 0;

        if (is_ip_literal) {
            if (_wcsicmp(source, L"@ip@") == 0)
                match_len = domain_len;
        } else if (is_single_label) {
            if (_wcsicmp(source, L"@nodot@") == 0)
                match_len = domain_len;
        } else if (_wcsicmp(source, L"@ip@") != 0 && _wcsicmp(source, L"@nodot@") != 0) {
            match_len = DNS_MatchDomainPattern(entry->domain_pattern, domain_lwr, domain_len);
        }

        if (Pattern_CompareMatchPriority(
                entry->domain_pattern,
                match_len,
                best ? best->domain_pattern : NULL,
                best_match_len) >= 0) {
            best = entry;
            best_match_len = match_len;
        }

        entry = (REBIND_PATTERN*)List_Next(entry);
    }

    Dll_Free(domain_lwr);

    if (!best)
        return FALSE;

    if (best->enabled && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
        DNS_DEBUG_LOG(L"[DNS Rebind Check] Domain %s matched best rule (level=%lu, match=%d) enabled=%d dom=%s",
                      domain, Pattern_Level(best->domain_pattern), best_match_len, best->enabled,
                      Pattern_Source(best->domain_pattern));
    }
    return best->enabled;
}
//---------------------------------------------------------------------------
// Shared helpers
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_Rebind_ShouldFilterIpForDomain(const WCHAR* domain, const IP_ADDRESS* pIP, ADDRESS_FAMILY af_hint)
{
    if (!domain || !domain[0] || !pIP)
        return FALSE;

    // Auto-exclude encrypted DNS server hostnames (prevents chicken-and-egg problem
    // when WinHTTP needs to resolve DoH server hostname to connect)
    if (EncryptedDns_IsServerHostname(domain))
        return FALSE;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return FALSE;

    // Determine qtype from address family hint (shared by NetworkDnsFilter checks)
    USHORT qtype;
    if (af_hint == AF_INET)
        qtype = DNS_TYPE_A;
    else if (af_hint == AF_INET6)
        qtype = DNS_TYPE_AAAA;
    else
        qtype = DNS_Rebind_IsV4Like(pIP) ? DNS_TYPE_A : DNS_TYPE_AAAA;

    // If domain is filtered by NetworkDnsFilter for this IP family, don't apply rebind protection.
    // This keeps filter rules authoritative per address family.
    LIST* filter_entries = NULL;
    if (DNS_CheckFilter(domain, qtype, &filter_entries)) {
        return FALSE;
    }

    // Use rule-based filtering (templates.ini always loads default private IP ranges)
    return DNS_Rebind_IsFilteredIpByRuleList(domain, pIP, af_hint);
}

//---------------------------------------------------------------------------
// Passthrough sanitizers (system-DNS results)
//---------------------------------------------------------------------------

// Relative pointer helpers for HOSTENT blob (WSALookupService)
// Windows BLOB format uses offsets (not absolute pointers) from the base address.
#define DNS_REBIND_ABS_PTR(base, rel)    ((void*)(((BYTE*)(base)) + (uintptr_t)(rel)))
static __inline uintptr_t DNS_REBIND_GET_REL_FROM_PTR(void* p) { return (uintptr_t)(p); }

static BOOLEAN DNS_Rebind_ShouldFilterSockaddrForDomain(const WCHAR* domain, ADDRESS_FAMILY af, const void* sockaddrPtr)
{
    if (!sockaddrPtr)
        return FALSE;

    IP_ADDRESS ip;
    if (!DNS_Rebind_SockaddrToIpAddress(af, sockaddrPtr, &ip))
        return FALSE;

    if (domain && domain[0]) return DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, af);
    return DNS_Rebind_IsFilteredIpByRuleList(NULL, &ip, af);
}

_FX void DNS_Rebind_SanitizeSockaddr(ADDRESS_FAMILY af, void* sockaddrPtr)
{
    // Deprecated in filter-only mode: no rewriting is performed.
    (void)af;
    (void)sockaddrPtr;
}

_FX void DNS_Rebind_SanitizeAddrInfoW(const WCHAR* domain, PADDRINFOW* ppResult)
{
    if (!domain || !ppResult || !*ppResult)
        return;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return;

    ULONG filtered = 0;
    ULONG kept = 0;

    PADDRINFOW prev = NULL;
    PADDRINFOW cur = *ppResult;
    while (cur) {
        PADDRINFOW next = cur->ai_next;
        if (cur->ai_addr && DNS_Rebind_ShouldFilterSockaddrForDomain(domain, (ADDRESS_FAMILY)cur->ai_family, cur->ai_addr)) {
            if (prev)
                prev->ai_next = next;
            else
                *ppResult = next;
            cur->ai_next = NULL;
            P_FreeAddrInfoW freeW = DNS_Rebind_GetFreeAddrInfoW();
            if (freeW)
                freeW(cur);
            else if (!DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT))
                DNS_DEBUG_LOG(L"[DNS Rebind] FreeAddrInfoW not available while filtering %s", domain);
            ++filtered;
        } else {
            ++kept;
            prev = cur;
        }
        cur = next;
    }

    if (filtered && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
        DNS_TRACE_LOG(L"[DNS Rebind] Filtered ADDRINFOW results for domain: %s (filtered=%lu, kept=%lu)",
                      domain, filtered, kept);
    }
}

_FX void DNS_Rebind_SanitizeAddrInfoA(const WCHAR* domain, PADDRINFOA* ppResult)
{
    if (!domain || !ppResult || !*ppResult)
        return;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return;

    ULONG filtered = 0;
    ULONG kept = 0;

    PADDRINFOA prev = NULL;
    PADDRINFOA cur = *ppResult;
    while (cur) {
        PADDRINFOA next = cur->ai_next;
        if (cur->ai_addr && DNS_Rebind_ShouldFilterSockaddrForDomain(domain, (ADDRESS_FAMILY)cur->ai_family, cur->ai_addr)) {
            if (prev)
                prev->ai_next = next;
            else
                *ppResult = next;
            cur->ai_next = NULL;
            P_freeaddrinfo freeA = DNS_Rebind_GetFreeAddrInfoA();
            if (freeA)
                freeA(cur);
            else if (!DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT))
                DNS_DEBUG_LOG(L"[DNS Rebind] freeaddrinfo not available while filtering %s", domain);
            ++filtered;
        } else {
            ++kept;
            prev = cur;
        }
        cur = next;
    }

    if (filtered && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
        DNS_TRACE_LOG(L"[DNS Rebind] Filtered ADDRINFOA results for domain: %s (filtered=%lu, kept=%lu)",
                      domain, filtered, kept);
    }
}

_FX void DNS_Rebind_SanitizeWSAQuerySetW(const WCHAR* domain, LPWSAQUERYSETW lpqsResults)
{
    if (!domain || !lpqsResults)
        return;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return;

    ULONG filtered_csaddr = 0;
    ULONG kept_csaddr = 0;
    ULONG filtered_hostent = 0;
    ULONG kept_hostent = 0;

    // Sanitize CSADDR_INFO
    if (lpqsResults->dwNumberOfCsAddrs > 0 && lpqsResults->lpcsaBuffer) {
        DWORD out = 0;
        for (DWORD i = 0; i < lpqsResults->dwNumberOfCsAddrs; ++i) {
            SOCKADDR* sa = lpqsResults->lpcsaBuffer[i].RemoteAddr.lpSockaddr;
            if (sa && DNS_Rebind_ShouldFilterSockaddrForDomain(domain, sa->sa_family, sa)) {
                ++filtered_csaddr;
                continue;
            }
            if (out != i)
                lpqsResults->lpcsaBuffer[out] = lpqsResults->lpcsaBuffer[i];
            ++out;
            ++kept_csaddr;
        }
        lpqsResults->dwNumberOfCsAddrs = out;
    }

    // Sanitize HOSTENT blob (best-effort; respect relative-pointer format)
    if (lpqsResults->lpBlob && lpqsResults->lpBlob->pBlobData && lpqsResults->lpBlob->cbSize >= sizeof(HOSTENT)) {
        HOSTENT* hp = (HOSTENT*)lpqsResults->lpBlob->pBlobData;
        if (hp->h_addrtype == AF_INET || hp->h_addrtype == AF_INET6) {
            if (hp->h_addr_list) {
                DWORD blobSize = lpqsResults->lpBlob->cbSize;
                uintptr_t addrListOffset = DNS_REBIND_GET_REL_FROM_PTR(hp->h_addr_list);
                if (addrListOffset < blobSize) {
                    PCHAR* addrArray = (PCHAR*)DNS_REBIND_ABS_PTR(hp, addrListOffset);
                    DWORD out = 0;
                    SIZE_T addrLen = (hp->h_addrtype == AF_INET) ? 4 : 16;
                    SIZE_T maxEntries = 0;

                    if (addrListOffset < blobSize) {
                        SIZE_T remaining = (SIZE_T)(blobSize - addrListOffset);
                        maxEntries = remaining / sizeof(PCHAR);
                    }

                    for (SIZE_T idx = 0; idx < maxEntries; ++idx) {
                        PCHAR entryPtr = addrArray[idx];
                        if (!entryPtr)
                            break;

                        uintptr_t ipOffset = DNS_REBIND_GET_REL_FROM_PTR(entryPtr);
                        if (ipOffset == 0 || ipOffset + addrLen > blobSize)
                            break;

                        PCHAR ptr = (PCHAR)DNS_REBIND_ABS_PTR(hp, ipOffset);
                        IP_ADDRESS ip;
                        if (hp->h_addrtype == AF_INET)
                            DNS_Rebind_IPv4BytesToIpAddress((const BYTE*)ptr, &ip);
                        else
                            DNS_Rebind_IPv6ToIpAddress((const BYTE*)ptr, &ip);

                        if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, hp->h_addrtype)) {
                            ++filtered_hostent;
                            continue;
                        }

                        addrArray[out++] = entryPtr;
                        ++kept_hostent;
                    }

                    if (out < maxEntries)
                        addrArray[out] = NULL;
                }
            }
        }
    }

    if ((filtered_csaddr || filtered_hostent) && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
        DNS_TRACE_LOG(L"[DNS Rebind] Filtered WSAQUERYSETW for domain: %s (CSADDR filtered=%lu, kept=%lu; HOSTENT filtered=%lu, kept=%lu)",
                      domain, filtered_csaddr, kept_csaddr, filtered_hostent, kept_hostent);
    }
}

_FX void DNS_Rebind_SanitizeDnsRecordList(const WCHAR* domain, PDNS_RECORD* ppRecords)
{
    if (!domain || !ppRecords || !*ppRecords)
        return;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return;

    ULONG filteredA = 0;
    ULONG filteredAAAA = 0;
    WCHAR filtered_msg[512];
    filtered_msg[0] = L'\0';

    PDNS_RECORD prev = NULL;
    PDNS_RECORD rec = *ppRecords;
    while (rec) {
        PDNS_RECORD next = rec->pNext;
        BOOLEAN filtered = FALSE;

        if (rec->wType == DNS_TYPE_A) {
            IP_ADDRESS ip;
            DNS_Rebind_IPv4ToIpAddress(rec->Data.A.IpAddress, &ip);
            if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET)) {
                filtered = TRUE;
                ++filteredA;
                DNS_Rebind_AppendFilteredIpMsg(
                    filtered_msg,
                    (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                    AF_INET,
                    &ip);
            }
        }
        else if (rec->wType == DNS_TYPE_AAAA) {
            IP_ADDRESS ip;
            DNS_Rebind_IPv6ToIpAddress((const BYTE*)&rec->Data.AAAA.Ip6Address, &ip);
            if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET6)) {
                filtered = TRUE;
                ++filteredAAAA;
                DNS_Rebind_AppendFilteredIpMsg(
                    filtered_msg,
                    (SIZE_T)(sizeof(filtered_msg) / sizeof(filtered_msg[0])),
                    AF_INET6,
                    &ip);
            }
        }

        if (filtered) {
            if (prev)
                prev->pNext = next;
            else
                *ppRecords = next;
            rec->pNext = NULL;
            P_DnsRecordListFree freeRec = DNS_Rebind_GetDnsRecordListFree();
            if (freeRec)
                freeRec(rec, DnsFreeRecordList);
            else if (!DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT))
                DNS_DEBUG_LOG(L"[DNS Rebind] DnsRecordListFree not available while filtering %s", domain);
        } else {
            prev = rec;
        }

        rec = next;
    }

    if (filtered_msg[0] && DNS_TraceFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_FILTER)) {
        DNS_TRACE_LOG(L"[DNS Rebind] Filtered IP(s) for domain %s%s", domain, filtered_msg);
    }

    if ((filteredA || filteredAAAA) && !DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_DEFAULT)) {
        DNS_TRACE_LOG(L"[DNS Rebind] Filtered passthrough DNS_RECORDs for domain: %s (A=%lu, AAAA=%lu)",
                      domain, filteredA, filteredAAAA);
    }
}

//---------------------------------------------------------------------------
// DNS wire-format sanitizer (RFC 1035)
//---------------------------------------------------------------------------

static BOOLEAN DNS_Rebind_ParseWireForSanitize(
    BYTE* data,
    int data_len,
    const WCHAR* domain,
    BOOLEAN isTcp,
    BYTE** pDnsData,
    int* pDnsLen,
    DNS_WIRE_HEADER** pHeader,
    int* pQuestionOffset,
    USHORT* pAnswerCount,
    USHORT* pNsCount,
    USHORT* pAddCount,
    BOOLEAN* pHasLengthPrefix)
{
    if (!data || data_len < (int)sizeof(DNS_WIRE_HEADER) || !domain || !domain[0])
        return FALSE;

    if (!DNS_Rebind_IsEnabledForDomain(domain))
        return FALSE;

    BYTE* dns_data = data;
    int dns_len = data_len;
    BOOLEAN has_length_prefix = FALSE;
    if (isTcp && data_len > 2) {
        USHORT length_prefix;
        if (!DNS_WireReadU16(data, data_len, 0, &length_prefix))
            return FALSE;
        if (length_prefix == (USHORT)(data_len - 2)) {
            dns_data = data + 2;
            dns_len = data_len - 2;
            has_length_prefix = TRUE;
        } else {
            return FALSE;
        }
    }

    if (dns_len < (int)sizeof(DNS_WIRE_HEADER))
        return FALSE;

    DNS_WIRE_HEADER* header = (DNS_WIRE_HEADER*)dns_data;

    // Verify DNS response (QR=1)
    USHORT flags = _ntohs(header->Flags);
    if (((flags >> 15) & 0x1) != 1)
        return FALSE;

    // Only sanitize successful responses (rcode == 0)
    if ((flags & 0x000F) != 0)
        return FALSE;

    USHORT answer_count = _ntohs(header->AnswerRRs);
    USHORT ns_count = _ntohs(header->AuthorityRRs);
    USHORT add_count = _ntohs(header->AdditionalRRs);
    if (answer_count == 0 && ns_count == 0 && add_count == 0)
        return FALSE;

    int offset = (int)sizeof(DNS_WIRE_HEADER);

    // Skip question section (QNAME + QTYPE + QCLASS)
    USHORT question_count = _ntohs(header->Questions);
    for (USHORT q = 0; q < question_count; q++) {
        if (!DNS_WireSkipName(dns_data, dns_len, &offset))
            return FALSE;
        offset += 4;
        if (offset > dns_len)
            return FALSE;
    }

    if (pDnsData) *pDnsData = dns_data;
    if (pDnsLen) *pDnsLen = dns_len;
    if (pHeader) *pHeader = header;
    if (pQuestionOffset) *pQuestionOffset = offset;
    if (pAnswerCount) *pAnswerCount = answer_count;
    if (pNsCount) *pNsCount = ns_count;
    if (pAddCount) *pAddCount = add_count;
    if (pHasLengthPrefix) *pHasLengthPrefix = has_length_prefix;
    return TRUE;
}

typedef struct _DNS_REBIND_WIRE_WRITER {
    const BYTE* Input;
    int InputLen;
    BYTE* Output;
    int Capacity;
    int Used;
    USHORT* NameOffsets;
    int OffsetCount;
} DNS_REBIND_WIRE_WRITER;

static BOOLEAN DNS_Rebind_WriteWireBytes(DNS_REBIND_WIRE_WRITER* writer, const BYTE* bytes, int count)
{
    if (count < 0 || count > writer->Capacity - writer->Used)
        return FALSE;
    memcpy(writer->Output + writer->Used, bytes, (size_t)count);
    writer->Used += count;
    return TRUE;
}

static BOOLEAN DNS_Rebind_WriteWireName(DNS_REBIND_WIRE_WRITER* writer, int* offset, int field_end, BOOLEAN compress)
{
    BYTE name[255];
    int source_offsets[128];
    int name_len = 0, labels = 0, steps = 0;
    int cursor = *offset, consumed = -1;
    BOOLEAN terminated = FALSE;

    // Expand bytes, not text, preserving case and binary label contents.
    while (cursor >= 12 && cursor < writer->InputLen && ++steps <= writer->InputLen) {
        BYTE length = writer->Input[cursor];
        if ((length & 0xC0) == 0xC0) {
            if (cursor + 1 >= writer->InputLen)
                return FALSE;
            int target = ((length & 0x3F) << 8) | writer->Input[cursor + 1];
            if (target < 12 || target >= cursor)
                return FALSE;
            if (consumed < 0)
                consumed = cursor + 2;
            cursor = target;
            continue;
        }
        if ((length & 0xC0) != 0 || labels >= 128 ||
            length + 1 > writer->InputLen - cursor || length + 1 > 255 - name_len)
            return FALSE;
        source_offsets[labels++] = cursor;
        memcpy(name + name_len, writer->Input + cursor, length + 1);
        name_len += length + 1;
        cursor += length + 1;
        if (!length) {
            terminated = TRUE;
            if (consumed < 0)
                consumed = cursor;
            break;
        }
    }
    if (!terminated || !labels || name_len == 0 ||
        consumed < 0 || consumed > field_end)
        return FALSE;

    int start = writer->Used;
    int pos = 0;
    for (int i = 0; i < labels; ++i) {
        int old = source_offsets[i];
        USHORT mapped = old < writer->OffsetCount ? writer->NameOffsets[old] : 0xFFFF;
        if (compress && name_len - pos > 2 && mapped != 0xFFFF && mapped < writer->Used) {
            BYTE pointer[2] = { (BYTE)(0xC0 | (mapped >> 8)), (BYTE)mapped };
            if (!DNS_Rebind_WriteWireBytes(writer, pointer, 2))
                return FALSE;
            break;
        }
        if (old < writer->OffsetCount && mapped == 0xFFFF && writer->Used < 0x4000)
            writer->NameOffsets[old] = (USHORT)writer->Used;
        int count = name[pos] + 1;
        if (!DNS_Rebind_WriteWireBytes(writer, name + pos, count))
            return FALSE;
        pos += count;
    }
    if (*offset < writer->OffsetCount && writer->NameOffsets[*offset] == 0xFFFF && start < 0x4000)
        writer->NameOffsets[*offset] = (USHORT)start;
    *offset = consumed;
    return TRUE;
}

static BOOLEAN DNS_Rebind_WriteWireRdata(DNS_REBIND_WIRE_WRITER* writer, USHORT type, int offset, int end)
{
    int prefix = 0, names = 0, tail = 0;
    BOOLEAN compress = TRUE;
    switch (type) {
    case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12:
        names = 1;
        break;
    case 6: // SOA
        names = 2;
        tail = 20;
        break;
    case 14: // MINFO
        names = 2;
        break;
    case 15: // MX
        prefix = 2;
        names = 1;
        break;
    // Accept legacy compressed names, but do not generate RDATA compression
    // for types outside RFC 1035 (RFC 3597, section 4).
    case 17: // RP
        names = 2;
        compress = FALSE;
        break;
    case 18: case 21: // AFSDB, RT
        prefix = 2;
        names = 1;
        compress = FALSE;
        break;
    case 24: // SIG
        prefix = 18;
        names = 1;
        tail = -1;
        compress = FALSE;
        break;
    case 26: // PX
        prefix = 2;
        names = 2;
        compress = FALSE;
        break;
    case 30: // NXT
        names = 1;
        tail = -1;
        compress = FALSE;
        break;
    case 33: // SRV
        prefix = 6;
        names = 1;
        compress = FALSE;
        break;
    case 35: { // NAPTR
        int cursor = offset + 4;
        for (int i = 0; i < 3; ++i) {
            if (cursor >= end || writer->Input[cursor] + 1 > end - cursor)
                return FALSE;
            cursor += writer->Input[cursor] + 1;
        }
        prefix = cursor - offset;
        names = 1;
        compress = FALSE;
        break;
    }
    default:
        // Unknown RDATA is opaque; C0 bytes are not necessarily pointers.
        return DNS_Rebind_WriteWireBytes(writer, writer->Input + offset, end - offset);
    }
    if (prefix > end - offset || !DNS_Rebind_WriteWireBytes(writer, writer->Input + offset, prefix))
        return FALSE;
    offset += prefix;
    for (int i = 0; i < names; ++i) {
        if (!DNS_Rebind_WriteWireName(writer, &offset, end, compress))
            return FALSE;
    }
    if (tail >= 0 && end - offset != tail)
        return FALSE;
    return DNS_Rebind_WriteWireBytes(writer, writer->Input + offset, end - offset);
}

static BOOLEAN DNS_Rebind_RebuildWireResponse(BYTE* data, int data_len, const WCHAR* domain, int* new_len)
{
    int offset_count = data_len < 0x4000 ? data_len : 0x4000;
    BYTE* storage = (BYTE*)Dll_Alloc((SIZE_T)offset_count * sizeof(USHORT) + data_len);
    if (!storage)
        return FALSE;
    DNS_REBIND_WIRE_WRITER writer = { data, data_len, storage + offset_count * sizeof(USHORT),
        data_len, 0, (USHORT*)storage, offset_count };
    memset(writer.NameOffsets, 0xFF, (size_t)offset_count * sizeof(USHORT));
    BOOLEAN success = FALSE;
    const DNS_WIRE_HEADER* header = (const DNS_WIRE_HEADER*)data;
    int offset = sizeof(DNS_WIRE_HEADER);
    if (!DNS_Rebind_WriteWireBytes(&writer, data, offset))
        goto cleanup;
    for (USHORT i = 0; i < _ntohs(header->Questions); ++i) {
        if (!DNS_Rebind_WriteWireName(&writer, &offset, data_len, TRUE) || data_len - offset < 4 ||
            !DNS_Rebind_WriteWireBytes(&writer, data + offset, 4))
            goto cleanup;
        offset += 4;
    }
    ULONG count = (ULONG)_ntohs(header->AnswerRRs) + _ntohs(header->AuthorityRRs) + _ntohs(header->AdditionalRRs);
    for (ULONG i = 0; i < count; ++i) {
        int owner = offset;
        USHORT type, length;
        if (!DNS_WireSkipName(data, data_len, &offset) || data_len - offset < 10 ||
            !DNS_WireReadU16(data, data_len, offset, &type) ||
            !DNS_WireReadU16(data, data_len, offset + 8, &length) || length > data_len - offset - 10)
            goto cleanup;
        int rdata = offset + 10;
        int end = rdata + length;
        BOOLEAN filtered = FALSE;
        IP_ADDRESS ip;
        if (type == DNS_TYPE_A && length == 4) {
            DNS_Rebind_IPv4BytesToIpAddress(data + rdata, &ip);
            filtered = DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET);
        } else if (type == DNS_TYPE_AAAA && length == 16) {
            DNS_Rebind_IPv6ToIpAddress(data + rdata, &ip);
            filtered = DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET6);
        }
        if (!filtered) {
            int name_offset = owner;
            if (!DNS_Rebind_WriteWireName(&writer, &name_offset, rdata - 10, TRUE))
                goto cleanup;
            int output_header = writer.Used;
            if (!DNS_Rebind_WriteWireBytes(&writer, data + offset, 10))
                goto cleanup;
            int output_rdata = writer.Used;
            if (!DNS_Rebind_WriteWireRdata(&writer, type, rdata, end) ||
                writer.Used - output_rdata > 0xFFFF ||
                !DNS_WireWriteU16(writer.Output, writer.Capacity, output_header + 8, (USHORT)(writer.Used - output_rdata)))
                goto cleanup;
        }
        offset = end;
    }
    if (!DNS_Rebind_WriteWireBytes(&writer, data + offset, data_len - offset))
        goto cleanup;
    memcpy(data, writer.Output, (size_t)writer.Used);
    *new_len = writer.Used;
    success = TRUE;
cleanup:
    Dll_Free(storage);
    return success;
}

_FX BOOLEAN DNS_Rebind_SanitizeDnsWireResponse(
    BYTE* data,
    int data_len,
    const WCHAR* domain,
    BOOLEAN isTcp,
    ULONG* pFilteredA,
    ULONG* pFilteredAAAA,
    int* pNewLen)
{
    if (pFilteredA)
        *pFilteredA = 0;
    if (pFilteredAAAA)
        *pFilteredAAAA = 0;
    if (pNewLen)
        *pNewLen = data_len;

    BYTE* dns_data = NULL;
    int dns_len = 0;
    DNS_WIRE_HEADER* header = NULL;
    int offset = 0;
    USHORT answer_count = 0;
    USHORT ns_count = 0;
    USHORT add_count = 0;
    BOOLEAN has_length_prefix = FALSE;

    if (!DNS_Rebind_ParseWireForSanitize(
            data, data_len, domain, isTcp,
            &dns_data, &dns_len, &header, &offset,
            &answer_count, &ns_count, &add_count,
            &has_length_prefix))
        return FALSE;

    ULONG filteredA = 0;
    ULONG filteredAAAA = 0;

    typedef struct _DNS_REBIND_FILTERED_IP {
        ADDRESS_FAMILY af;
        IP_ADDRESS     ip;
    } DNS_REBIND_FILTERED_IP;

    // Capture a few filtered IPs for logging (avoid unbounded log spam).
    DNS_REBIND_FILTERED_IP filtered_ips[16];
    ULONG filtered_ip_count = 0;
    USHORT kept_answers = 0;
    USHORT kept_ns = 0;
    USHORT kept_add = 0;

    int read_offset = offset;

    // Sanitize A/AAAA RRs across all sections (Answer/Authority/Additional).
    // This prevents bypasses via glue records in Additional section.
    struct {
        USHORT count;
        USHORT* kept;
    } sections[3] = {
        { answer_count, &kept_answers },
        { ns_count, &kept_ns },
        { add_count, &kept_add },
    };

    for (int s = 0; s < 3; ++s) {
        for (USHORT i = 0; i < sections[s].count; ++i) {
            if (!DNS_WireSkipName(dns_data, dns_len, &read_offset))
                return FALSE;

            // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
            if (read_offset + 10 > dns_len)
                return FALSE;

            USHORT rr_type;
            if (!DNS_WireReadU16(dns_data, dns_len, read_offset, &rr_type))
                return FALSE;
            read_offset += 2;
            read_offset += 2; // CLASS
            read_offset += 4; // TTL
            USHORT rdlength;
            if (!DNS_WireReadU16(dns_data, dns_len, read_offset, &rdlength))
                return FALSE;
            read_offset += 2;

            if (read_offset + rdlength > dns_len)
                return FALSE;

            BOOLEAN filtered = FALSE;
            if (rr_type == DNS_TYPE_A && rdlength == 4) {
                IP_ADDRESS ip;
                DNS_Rebind_IPv4BytesToIpAddress(dns_data + read_offset, &ip);
                if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET)) {
                    filtered = TRUE;
                    filteredA++;

                    if (filtered_ip_count < (ULONG)(sizeof(filtered_ips) / sizeof(filtered_ips[0]))) {
                        filtered_ips[filtered_ip_count].af = AF_INET;
                        filtered_ips[filtered_ip_count].ip = ip;
                        filtered_ip_count++;
                    }
                }
            }
            else if (rr_type == DNS_TYPE_AAAA && rdlength == 16) {
                IP_ADDRESS ip;
                DNS_Rebind_IPv6ToIpAddress(dns_data + read_offset, &ip);
                if (DNS_Rebind_ShouldFilterIpForDomain(domain, &ip, AF_INET6)) {
                    filtered = TRUE;
                    filteredAAAA++;

                    if (filtered_ip_count < (ULONG)(sizeof(filtered_ips) / sizeof(filtered_ips[0]))) {
                        filtered_ips[filtered_ip_count].af = AF_INET6;
                        filtered_ips[filtered_ip_count].ip = ip;
                        filtered_ip_count++;
                    }
                }
            }

            int rr_end = read_offset + rdlength;
            if (!filtered) {
                (*sections[s].kept)++;
            }

            read_offset = rr_end;
        }
    }

    if (filteredA || filteredAAAA) {
        if (!DNS_Rebind_RebuildWireResponse(dns_data, dns_len, domain, &dns_len)) {
            // An exceptional allocation/capacity/format failure must not forward
            // unsafe addresses or a partially rebuilt message.
            header->Flags = _htons((_ntohs(header->Flags) & 0xFFF0) | 2); // SERVFAIL
            header->Questions = 0;
            kept_answers = kept_ns = kept_add = 0;
            dns_len = sizeof(DNS_WIRE_HEADER);
            DNS_TRACE_LOG(L"[DNS Rebind] Could not rebuild response for %s; returning SERVFAIL", domain);
        }
        header->AnswerRRs = _htons(kept_answers);
        header->AuthorityRRs = _htons(kept_ns);
        header->AdditionalRRs = _htons(kept_add);

        if (pNewLen) {
            if (has_length_prefix) {
                if (!DNS_WireWriteU16(data, data_len, 0, (USHORT)dns_len))
                    return FALSE;
                *pNewLen = dns_len + 2;
            } else {
                *pNewLen = dns_len;
            }
        }
    }

    if (pFilteredA)
        *pFilteredA = filteredA;
    if (pFilteredAAAA)
        *pFilteredAAAA = filteredAAAA;

    if (filteredA || filteredAAAA) {
        // Use a distinct suppression tag for raw-wire responses, so a prior API
        // log for the same domain (e.g. -type=A) doesn't suppress raw ANY logs.
        if (!DNS_ShouldSuppressLogTagged(domain, DNS_REBIND_LOG_TAG_WIRE)) {
            // Align raw wire-format filtering logs with other APIs: log filtered IPs once per response.
            WCHAR msg[1024];
            msg[0] = L'\0';
            for (ULONG i = 0; i < filtered_ip_count; ++i) {
                WCHAR ip_msg[128] = L"";
                extern void WSA_DumpIP(ADDRESS_FAMILY af, IP_ADDRESS* pIP, wchar_t* pStr);
                WSA_DumpIP(filtered_ips[i].af, &filtered_ips[i].ip, ip_msg);

                size_t len = wcslen(msg);
                size_t avail = (sizeof(msg) / sizeof(msg[0])) - len;
                if (avail <= 2)
                    break;

                // WSA_DumpIP output already includes a leading delimiter (e.g. "; IPv4: ...").
                Sbie_snwprintf(msg + len, avail, L"%s", ip_msg);
            }
            DNS_TRACE_LOG(L"[DNS Rebind] Filtered IP(s) for domain %s%s", domain, msg);

            DNS_TRACE_LOG(L"[DNS Rebind] Filtered raw DNS response for domain: %s (A=%lu, AAAA=%lu)",
                          domain, filteredA, filteredAAAA);
        }
        return TRUE;
    }

    return FALSE;
}

//---------------------------------------------------------------------------
// DnsRebindProtection Config Parsing Helper
//---------------------------------------------------------------------------

// Parse the action and optional Domain tag after process selection.
// Format: y|n[;Domain=domain_pattern]
// Special token: @nodot@ matches single-label names (no dots, trailing dot ignored)
// Returns TRUE if parsing succeeded, FALSE otherwise.
static BOOLEAN DNS_Rebind_ParseProtectionConfig(
    WCHAR* buf,
    WCHAR** pDomainOut,
    BOOLEAN* pEnabledOut)
{
    if (!buf || !pDomainOut || !pEnabledOut)
        return FALSE;

    *pDomainOut = NULL;
    *pEnabledOut = FALSE;

    const WCHAR* options = NULL;
    if (!Config_ParseTaggedBool(buf, pEnabledOut, &options))
        return FALSE;

    const WCHAR* domain = NULL;
    ULONG domain_len = 0;
    if (options && SbieDll_FindTagValuePtr(options, L"Domain", &domain, &domain_len, L'=', L';') && domain_len > 0) {
        ((WCHAR*)domain)[domain_len] = L'\0';
        *pDomainOut = (WCHAR*)domain;
    }

    return TRUE;
}
// Add a parsed rebind protection pattern to the list.
static BOOLEAN DNS_Rebind_AddPattern(const WCHAR* domain_pattern, BOOLEAN enabled, ULONG level)
{
    REBIND_PATTERN* pattern = (REBIND_PATTERN*)Dll_Alloc(sizeof(REBIND_PATTERN));
    if (!pattern)
        return FALSE;

    memset(pattern, 0, sizeof(*pattern));
    pattern->enabled = enabled;
    pattern->domain_pattern = Pattern_Create(Dll_Pool, domain_pattern ? domain_pattern : L"*", TRUE, level);
    if (!pattern->domain_pattern) {
        Dll_Free(pattern);
        return FALSE;
    }

    List_Insert_After(&DNS_RebindPatterns, NULL, pattern);

    if (enabled) {
        WCHAR tag_buf[256];
        Sbie_snwprintf(tag_buf, ARRAYSIZE(tag_buf), L"level=%lu;dom=%s",
                       level, domain_pattern ? domain_pattern : L"(all)");
        if (!DNS_ShouldSuppressLogTagged(tag_buf, DNS_REBIND_LOG_TAG_DEFAULT))
            DNS_TRACE_LOG(L"[DNS Rebind] Pattern added: level=%lu, domain=%s",
                          level, domain_pattern ? domain_pattern : L"(all)");
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// Initialize DNS rebind protection
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_Rebind_Init(void)
{
    LONG state = InterlockedCompareExchange(&DNS_Rebind_InitState, 0, 0);
    if (state == 2)
        return TRUE;

    if (InterlockedCompareExchange(&DNS_Rebind_InitState, 1, 0) != 0) {
        while (InterlockedCompareExchange(&DNS_Rebind_InitState, 0, 0) == 1)
            Sleep(0);
        return TRUE;
    }

    // Initialize pattern lists
    List_Init(&DNS_RebindPatterns);
    List_Init(&DNS_RebindFilteredIpRules);

    // Check if certificate is valid (requirement for DNS security features)
    if (!DNS_HasValidCertificate) {
        DNS_DEBUG_LOG(L"[DNS Rebind] Certificate required - disabled");
        InterlockedExchange(&DNS_Rebind_InitState, 2);
        return TRUE;  // Not an error - just disabled
    }

    // Load DNS Rebind Protection patterns from configuration (merge in order):
    //   1) Templates.ini [TemplateDnsRebindProtection]
    //   2) GlobalSettings
    //   3) Per-box settings
    // Later entries override earlier ones when specificity ties.
    DNS_Rebind_LoadProtectionFromSection(L"TemplateDnsRebindProtection");
    DNS_Rebind_LoadProtectionFromSection(L"GlobalSettings");
    DNS_Rebind_LoadProtectionFromSection(NULL);

    // Check if any patterns have protection enabled
    BOOLEAN has_enabled_pattern = FALSE;
    for (REBIND_PATTERN* p = (REBIND_PATTERN*)List_Head(&DNS_RebindPatterns); p; p = (REBIND_PATTERN*)List_Next(p)) {
        if (p->enabled) {
            has_enabled_pattern = TRUE;
            break;
        }
    }

    if (has_enabled_pattern) {
        DNS_TRACE_LOG(L"[DNS Rebind] Protection loaded with %d pattern(s)",
                      List_Count(&DNS_RebindPatterns));

        // Load FilterDnsIP rules:
        //   1) Always load defaults from Templates.ini template section
        //   2) Then load GlobalSettings overrides (if present)
        //   3) Finally load per-box overrides
        // This lets users disable a template entry with "...,n".
        DNS_Rebind_LoadFilteredIpRulesFromSection(L"TemplateDnsRebindProtection");
        DNS_Rebind_LoadFilteredIpRulesFromSection(L"GlobalSettings");
        DNS_Rebind_LoadFilteredIpRulesFromSection(NULL);

        if (List_Count(&DNS_RebindFilteredIpRules) > 0) {
            DNS_TRACE_LOG(L"[DNS Rebind] FilterDnsIP loaded with %d rule(s)",
                          List_Count(&DNS_RebindFilteredIpRules));
        } else {
            DNS_DEBUG_LOG(L"[DNS Rebind] No FilterDnsIP configured - rebind filtering disabled");
        }
    } else {
        DNS_DEBUG_LOG(L"[DNS Rebind] No enabled patterns - disabled");
    }

    DNS_Rebind_ProtectionEnabled = has_enabled_pattern;
    InterlockedExchange(&DNS_Rebind_InitState, 2);
    return TRUE;
}

//---------------------------------------------------------------------------
// Query initialized DNS rebind protection state
//---------------------------------------------------------------------------

_FX BOOLEAN DNS_Rebind_IsEnabled(void)
{
    return InterlockedCompareExchange(&DNS_Rebind_InitState, 0, 0) == 2 &&
           DNS_Rebind_ProtectionEnabled;
}

