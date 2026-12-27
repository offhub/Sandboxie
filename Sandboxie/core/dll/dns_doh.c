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
// DNS-over-HTTPS (DoH) Client Implementation
//
// RFC 8484 compliant DoH client using WinHTTP for secure DNS resolution.
// Uses DNS wire format (application/dns-message) per RFC 8484 Section 6.
//
// Design Goals:
//   - Minimal dependencies (WinHTTP only - no external JSON libraries)
//   - Re-entrancy safe: Dual protection via per-thread TLS flag + global query counter
//     (Prevents infinite loops when DoH server queries DNS, WinHTTP uses internal threads)
//   - Response caching (64-entry cache, 300-second default TTL)
//   - Thread-safe initialization with proper synchronization (interlocked atomics)
//   - RFC 8484 compliant: DNS wire format (application/dns-message) via POST
//   - Graceful fallback: Returns synthetic NOERROR+NODATA when DoH unavailable
//
// Concurrency Control (Browser Fix):
//   - Pending query coalescing: Multiple threads requesting same domain wait on single HTTP request
//   - Semaphore limits concurrent DoH queries to 16 (prevents DoH server hammering)
//   - 5-second HTTP timeouts prevent indefinite blocking
//   - Prevents browser freeze when multiple DNS Resolver threads query simultaneously
//
// Backend:
//   - Uses WinHTTP exclusively
//   - If WinHTTP.dll cannot be loaded, DoH is disabled (graceful failure)
//
// DNS Wire Format (RFC 1035):
//   - POST request with application/dns-message Content-Type
//   - Binary DNS query in request body (12-byte header + QNAME + QTYPE + QCLASS)
//   - Binary DNS response in response body (parsed directly from wire format)
//   - Supports all DoH providers (Cloudflare, Google, Quad9, etc.)
//
// Supported Query Types:
//   - DNS_TYPE_A (IPv4): Parsed from wire format Answer section
//   - DNS_TYPE_AAAA (IPv6): Parsed from wire format Answer section
//   - Other types: Pass through to system DNS (only A/AAAA synthesized from DoH)
//
// Configuration:
//   - Requires valid certificate(DNS_HasValidCertificate)
//   - Multi-server support: Up to 8 config lines with 16 repeated Server tags per line
//   - Round-robin load balancing across config lines AND servers within lines
//   - Failed server cooldown: 30 seconds (automatic failover)
//   - Per-process support: EncryptedDnsServer=[process,]Server=url format
//     * Process-specific configs have HIGHER priority than global configs
//     * Only the highest priority level is used (process-specific overrides global)
//     * Example: nslookup.exe will ONLY use its specific servers, not global ones
//   - Custom ports: https://host[:port][/path] (port defaults to 443; default path /dns-query only for DoH-based modes)
//   - IPv6 support: Use bracket notation https://[2606:4700:4700::1111]/dns-query
//   - URL Schemes:
//     * https://  - HTTP-only mode (DoH3 -> DoH2 -> DoH, skips DoH3 if StrictBindIP)
//     * httpx://  - HTTP-only mode with self-signed certificate allowed
//     * quic://   - DoQ only (DNS over QUIC)
//     * quicx://  - DoQ only with self-signed certificate
//     * auto://   - AUTO mode with all protocols (DoQ -> DoH3 -> DoH2 -> DoH, skips QUIC if StrictBindIP)
//     * autox://  - AUTO mode with self-signed certificate
//   - Protocol selection: Add ?mode=auto|doh|doh2|doh3|doq|dot
//   - OCSP control: Add ?ocsp=0 to disable OCSP revocation checking, ?ocsp=1 to enable (default: disabled)
//   - User-Agent control: Add ?agent=0 to disable User-Agent (default), ?agent=1 to enable "Sandboxie-DoH/1.0"
//
// Supported Providers:
//   - Cloudflare: https://1.1.1.1/dns-query, https://cloudflare-dns.com/dns-query
//   - Google: https://8.8.8.8/dns-query, https://dns.google/dns-query
//   - Quad9: https://9.9.9.9/dns-query, https://dns.quad9.net/dns-query
//   - Any RFC 8484 compliant server (signed or self-signed cert via httpx://)
//---------------------------------------------------------------------------

#define NOGDI
#include "dll.h"
#include "dns_doh.h"
#include "dns_doq.h"
#include "dns_filter.h"
#include "dns_logging.h"
#include "dns_rebind.h"    // For DNS_ENCDNS_LOG_TAG
#include "dns_wire.h"
#include "winhttp_defs.h"  // WinHTTP function pointers and constants
#include "common/str_util.h"

#include <windows.h>
#include <winhttp.h>
#include <wchar.h>

//---------------------------------------------------------------------------
// HTTP Backend Selection
//---------------------------------------------------------------------------

typedef enum _DOH_HTTP_BACKEND {
    DOH_BACKEND_NONE = 0,       // Not initialized
    DOH_BACKEND_WINHTTP,        // WinHTTP
    DOH_BACKEND_FAILED          // Backend failed to load, don't retry
} DOH_HTTP_BACKEND;

//---------------------------------------------------------------------------
// WinHTTP Function Pointers and Constants
//
// Moved to winhttp_defs.h for shared use across modules.
// See winhttp_defs.h for P_WinHttpOpen, P_WinHttpConnect, P_WinHttpOpenRequest,
// P_WinHttpSendRequest, P_WinHttpReceiveResponse, P_WinHttpQueryHeaders,
// P_WinHttpReadData, P_WinHttpCloseHandle, P_WinHttpSetOption,
// P_WinHttpSetTimeouts, P_WinHttpQueryOption typedefs and WINHTTP_* constants.
//---------------------------------------------------------------------------

//---------------------------------------------------------------------------
// Multi-Server Support Structures
// Supports up to 8 config lines (EncryptedDnsServer settings), each with up to 16 servers
// Round-robin load balancing across both lines and servers within lines
// Failed servers enter 30-second cooldown before retry
// Note: DOH_MAX_SERVERS_PER_LINE, DOH_MAX_CONFIG_LINES, DOH_SERVER_FAIL_COOLDOWN 
//       are defined in dns_doh.h
//---------------------------------------------------------------------------

// Protocol backoff tracking for AUTO mode
// Each protocol can fail independently and enter backoff
typedef struct _DOH_PROTOCOL_BACKOFF {
    ULONGLONG BackoffUntil;     // GetTickCount64() tick when protocol can retry (0 = available)
    ULONG FailCount;            // Number of consecutive failures (for incremental backoff)
    ULONG Generation;           // Concurrent attempts share one failure increment.
} DOH_PROTOCOL_BACKOFF;

typedef enum {
    ENCDNS_SKIPPED,
    ENCDNS_ATTEMPTED,
    ENCDNS_FORBIDDEN
} ENCDNS_ATTEMPT;

typedef struct _DOH_SERVER {
    WCHAR Url[512];             // Full URL for logging/debugging
    WCHAR Host[DOH_DOMAIN_MAX_LEN]; // Hostname extracted from URL
    WCHAR Path[DOH_DOMAIN_MAX_LEN]; // Request path (default: /dns-query for DoH/AUTO; empty for DoQ/DoT)
    INTERNET_PORT Port;         // Port from URL (default based on mode)
    INTERNET_PORT PortDoQ;      // Port for DoQ (853 by default, used in AUTO mode)
    ULONGLONG FailedUntil;      // GetTickCount64() tick when server can retry (0 = available)
    BOOLEAN SelfSigned;         // TRUE if httpx:// (self-signed cert), FALSE if https:// (signed cert)
    BOOLEAN DisableOCSP;        // TRUE to disable OCSP revocation checking
    BOOLEAN EnableAgent;        // TRUE to send User-Agent header (default: FALSE for privacy)
    CHAR Http3Mode;             // 0=HTTP/2 only (default), 1=HTTP/3 only, -1=auto (prefer HTTP/3, fallback to HTTP/2)
    ULONGLONG Http3FallbackUntil; // GetTickCount64() tick until HTTP/3 is skipped (incremental backoff)
    ULONG Http3FailCount;       // Number of consecutive HTTP/3 failures (for incremental backoff)
    ENCRYPTED_DNS_MODE ProtocolMode; // Protocol mode: DoH, DoH2, DoH3, DoQ, DoT, AUTO
    BOOLEAN HttpOnlyAuto;        // TRUE if AUTO should skip DoQ (https:// / httpx:// default)
    BOOLEAN ProtocolLocked;      // TRUE if configuration requires ONLY ProtocolMode (quic:// or explicit ?mode=... except auto)
    BOOLEAN StrictBindIpQuicDisable; // TRUE to disable QUIC protocols under StrictBindIP (default); set ?strict=0 to allow QUIC even with StrictBindIP
    
    // AUTO mode protocol backoff tracking
    // Each protocol has independent failure tracking for fallback chain: DoQ -> DoH3 -> DoH2 -> DoH
    DOH_PROTOCOL_BACKOFF AutoBackoff[5]; // Indexed by ENCRYPTED_DNS_MODE (0=DoH, 1=DoH2, 2=DoH3, 3=DoQ, 4=DoT)
} DOH_SERVER;

typedef struct _DOH_CONFIG_LINE {
    DOH_SERVER Servers[DOH_MAX_SERVERS_PER_LINE];
    ULONG ServerCount;          // Number of servers in this config line (1-16)
    ULONG CurrentServer;        // Round-robin index within this line
    ULONG Level;                // Config match level (0=process, 1=negated process, 2=global)
} DOH_CONFIG_LINE;

//---------------------------------------------------------------------------
// Global State - All access must be synchronized
//---------------------------------------------------------------------------

// Initialization state (interlocked access - prevents race during startup)
static volatile LONG g_DohInitStarted = 0;
static volatile LONG g_DohInitComplete = 0;

// Configuration (protected by g_DohConfigLock after loaded)
// g_DohConfigLines: Array of config lines (from multiple EncryptedDnsServer settings)
// g_DohConfigLineCount: Total number of loaded config lines (max 8)
// g_DohCurrentConfigLine: Round-robin pointer across config lines for load balancing
static DOH_CONFIG_LINE g_DohConfigLines[DOH_MAX_CONFIG_LINES];
static ULONG g_DohConfigLineCount = 0;
static ULONG g_DohCurrentConfigLine = 0;
static volatile LONG g_DohConfigured = 0;
static CRITICAL_SECTION g_DohConfigLock;
static volatile LONG g_DohConfigLockValid = 0;

// OS version for WinHTTP settings (Windows version detection)
static DWORD g_OsMajorVersion = 0;
static DWORD g_OsMinorVersion = 0;
static DWORD g_OsBuildNumber = 0;

// Connection pool for persistent HTTP connections (prevents connection spam)
// Cache connections per server to reuse them across multiple DNS queries
// Key: server:port (e.g., "cloudflare-dns.com:443")
// Value: HINTERNET connection handle
// NOTE: WinHTTP connection handles are NOT thread-safe for concurrent requests.
//       The InUse flag prevents multiple threads from using the same handle simultaneously.
// Note: DOH_MAX_POOL_CONNECTIONS defined in dns_doh.h

typedef struct _DOH_CONNECTION_POOL {
    WCHAR ServerKey[512];       // "host:port" for lookup/deduplication
    HINTERNET hConnect;         // Cached connection handle
    ULONGLONG LastUsed;         // GetTickCount64() for LRU eviction
    volatile LONG InUse;        // 1 if currently in use by a thread, 0 if available
    DWORD ProtocolMask;         // WINHTTP_PROTOCOL_FLAG_* mask used when creating/reusing this connection
} DOH_CONNECTION_POOL;

static DOH_CONNECTION_POOL g_DohConnPool[DOH_MAX_POOL_CONNECTIONS];
static ULONG g_DohConnPoolCount = 0;
static CRITICAL_SECTION g_DohConnPoolLock;
static volatile LONG g_DohConnPoolLockValid = 0;

// Connection pool statistics (for performance monitoring)
static volatile LONG g_DohConnPoolHits = 0;     // Reused existing connection
static volatile LONG g_DohConnPoolMisses = 0;   // Created new connection
static volatile LONG g_DohConnPoolEvictions = 0; // Evicted LRU connection

// Backend state (protected by g_DohLock)
// Session handle for persistent HTTP connections
static CRITICAL_SECTION g_DohLock;
static volatile LONG g_DohLockValid = 0;
static DOH_HTTP_BACKEND g_DohBackend = DOH_BACKEND_NONE;
static HINTERNET g_hWinHttpSession = NULL;

// WinHTTP function pointers
static P_WinHttpOpen __sys_WinHttpOpen = NULL;
static P_WinHttpConnect __sys_WinHttpConnect = NULL;
static P_WinHttpOpenRequest __sys_WinHttpOpenRequest = NULL;
static P_WinHttpSendRequest __sys_WinHttpSendRequest = NULL;
static P_WinHttpReceiveResponse __sys_WinHttpReceiveResponse = NULL;
static P_WinHttpQueryHeaders __sys_WinHttpQueryHeaders = NULL;
static P_WinHttpQueryOption __sys_WinHttpQueryOption = NULL;
static P_WinHttpReadData __sys_WinHttpReadData = NULL;
static P_WinHttpCloseHandle __sys_WinHttpCloseHandle = NULL;
static P_WinHttpSetOption __sys_WinHttpSetOption = NULL;
static P_WinHttpSetTimeouts __sys_WinHttpSetTimeouts = NULL;

// Cache state - Stores resolved DoH responses to reduce network round-trips
// Entries are keyed by domain and query type and expire according to their TTL.
// Cache capacity is shared by all encrypted DNS protocols in this process.
// Thread safety: Protected by g_DohCacheLock critical section
// Keep the fixed fields before RawResponse inline. Only the actual wire bytes
// are allocated separately, including for A/AAAA answers used by raw sockets.
C_ASSERT(FIELD_OFFSET(DOH_RESULT, RawResponseLen) + sizeof(DWORD) == sizeof(DOH_RESULT));

// RD and CD occupy the low word alongside DO. The high word holds the EDNS size.
static ULONG EncDns_QueryKey(BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options)
{
    ULONG flags = options && options->UseDnsFlags
        ? options->DnsFlags & (DNS_FLAG_RD | DNS_FLAG_CD) : DNS_FLAG_RD;
    ULONG payload = options ? options->EdnsPayloadSize : 0;
    if (dnssec_ok && !payload)
        payload = DNS_MAX_EDNS0_PAYLOAD;
    return (payload << 16) | flags | (dnssec_ok ? DNS_EDNS_FLAG_DO : 0);
}

typedef struct _DOH_CACHE_ENTRY {
    ULONG queryKey;
    WCHAR domain[DOH_DOMAIN_MAX_LEN];
    USHORT qtype;
    ULONGLONG storedAt;
    ULONGLONG expiry;           // Tick count when entry expires
    BYTE resultFields[FIELD_OFFSET(DOH_RESULT, RawResponse)];
    BYTE* rawResponse;
    DWORD rawResponseLen;
    BOOLEAN is_failure;          // TRUE if this is a cached failure (negative cache)
    BOOLEAN is_bind_failure;     // TRUE if failure caused by BindAdapter/BindAdapterIP being down
    BOOLEAN valid;              // Entry is populated and not expired
} DOH_CACHE_ENTRY;

static DOH_CACHE_ENTRY g_DohCache[DOH_CACHE_SIZE];
static CRITICAL_SECTION g_DohCacheLock;
static volatile LONG g_DohCacheLockValid = 0;

// Called under g_DohCacheLock. Readers copy the packet before releasing the lock.
static void EncDns_CacheInvalidate(DOH_CACHE_ENTRY* entry)
{
    entry->valid = FALSE;
    if (entry->rawResponse) {
        HeapFree(GetProcessHeap(), 0, entry->rawResponse);
        entry->rawResponse = NULL;
    }
    entry->rawResponseLen = 0;
}

// Global re-entrancy protection (for multi-threaded HTTP libraries)
// Problem: When user queries a domain, we make a DoH query to resolve the DoH server's hostname.
// If system tries to resolve the DoH server again from within the DoH query, we get infinite loop.
// Solution: Use global counter (g_DohActiveQueries) to detect cross-thread re-entrancy from WinHTTP
//           internal threads. Combined with per-thread TLS flag (dns_in_doh_query) for same-thread loops.
static volatile LONG g_DohActiveQueries = 0;

// Log suppression flag for StrictBindIP downgrade messages
// When StrictBindIP is active, QUIC protocols are disabled.
// We log this once at parse-time and runtime to avoid spam.
BOOLEAN g_LoggedStrictBindIPDowngrade = FALSE;

// Log suppression for StrictBindIP blocking protocol-locked QUIC modes.
// When user explicitly requests a QUIC-only mode (quic://, mode=doq, mode=doh3)
// we do NOT downgrade; this message explains why queries fail in that case.
static BOOLEAN g_LoggedStrictBindIPBlockedLocked = FALSE;

// Log suppression for StrictBindIP override (?strict=0).
// When StrictBindIP is active, QUIC protocols are usually skipped/blocked.
// If a server URL explicitly sets ?strict=0, we log once to make it obvious
// that QUIC is allowed despite StrictBindIP.
static BOOLEAN g_LoggedStrictBindIPStrictOverride = FALSE;

//---------------------------------------------------------------------------
// Pending Query Coalescing - Prevent multiple threads from hammering DoH server
//
// Problem: Some browsers use multiple DNS Resolver threads that query different domains simultaneously.
//          Each thread makes its own DoH HTTP request, causing many concurrent WinHTTP calls.
//          This hammers the DoH server and all threads block waiting for HTTP responses.
//
// Solution: Track pending queries by domain+type. When a thread requests a domain that's already
//           being queried, it WAITS on an event instead of making a duplicate HTTP request.
//           When the first query completes, it signals the event and all waiters read from cache.
//
// Concurrency: Use a semaphore to limit concurrent DoH requests (max 16) to avoid overwhelming
//              the DoH server. This is in ADDITION to coalescing - different domains still wait.
// Note: DOH_MAX_PENDING_QUERIES, DOH_MAX_CONCURRENT_QUERIES defined in dns_doh.h
//---------------------------------------------------------------------------

typedef struct _DOH_PENDING_QUERY {
    WCHAR Domain[DOH_DOMAIN_MAX_LEN];  // Domain being queried
    USHORT QType;               // Query type (A/AAAA)
    HANDLE Event;               // Event signaled when query completes
    ULONG QueryKey;
    ULONGLONG Deadline;         // Shared by all callers, including late arrivals.
    const DOH_RESULT* Publishing; // Owner's result during cache insertion, read only under the lock.
    DOH_RESULT* Result;         // Allocated only when a second caller joins.
    LONG References;            // Owner and attached waiters, under g_DohPendingLock.
    BOOLEAN Completed;
    BOOLEAN Valid;              // Entry is active
} DOH_PENDING_QUERY;

static DOH_PENDING_QUERY g_DohPendingQueries[DOH_MAX_PENDING_QUERIES];
static CRITICAL_SECTION g_DohPendingLock;
static volatile LONG g_DohPendingLockValid = 0;
static HANDLE g_DohQuerySemaphore = NULL;  // Limits concurrent DoH requests

//---------------------------------------------------------------------------
// External Functions
//---------------------------------------------------------------------------

extern ULONGLONG GetTickCount64(void);
extern BOOLEAN DNS_TraceFlag;
extern BOOLEAN DNS_DebugFlag;

#if !defined(_DNSDEBUG)
// Release builds: compile out debug-only logging paths.
// This keeps hot paths free of DNS_DebugFlag checks.
#undef DNS_DebugFlag
#define DNS_DebugFlag 0
#endif

// Encrypted DNS protocol helpers (from dns_encrypted.c)
extern const WCHAR* EncryptedDns_GetModeName(ENCRYPTED_DNS_MODE mode);
extern USHORT EncryptedDns_GetDefaultPort(ENCRYPTED_DNS_MODE mode);
extern BOOLEAN EncryptedDns_IsHttpBased(ENCRYPTED_DNS_MODE mode);
extern BOOLEAN EncryptedDns_IsQuicBased(ENCRYPTED_DNS_MODE mode);
extern BOOLEAN EncryptedDns_IsTlsBased(ENCRYPTED_DNS_MODE mode);
extern BOOLEAN EncryptedDns_WinHttpSupportsHttp3(void);
extern ENCRYPTED_DNS_MODE EncryptedDns_GetNextAutoProtocol(ENCRYPTED_DNS_MODE current);
extern ULONG EncryptedDns_GetBackoffMs(ULONG failCount);

//---------------------------------------------------------------------------
// Re-entrancy Protection (per-thread via TLS)
//---------------------------------------------------------------------------

static BOOLEAN EncDns_GetInQuery(void)
{
    THREAD_DATA *data = Dll_GetTlsData(NULL);
    return data ? data->dns_in_doh_query : FALSE;
}

static void EncDns_SetInQuery(BOOLEAN value)
{
    THREAD_DATA *data = Dll_GetTlsData(NULL);
    if (data)
        data->dns_in_doh_query = value;
}

//---------------------------------------------------------------------------
// OS Version Accessors (for EncryptedDns_WinHttpSupportsHttp3)
//---------------------------------------------------------------------------

_FX DWORD DoH_GetOsMajorVersion(void)
{
    return g_OsMajorVersion;
}

_FX DWORD DoH_GetOsMinorVersion(void)
{
    return g_OsMinorVersion;
}

_FX DWORD DoH_GetOsBuildNumber(void)
{
    return g_OsBuildNumber;
}

//---------------------------------------------------------------------------
// Protocol Selection Result Structure (for DoH_SelectProtocolMode)
//---------------------------------------------------------------------------

typedef struct _DOH_PROTOCOL_SELECTION {
    DWORD   ProtocolMask;           // WINHTTP_PROTOCOL_FLAG_HTTP2/HTTP3 mask
    BOOLEAN Http3Enabled;           // TRUE if HTTP/3 is enabled for this request
    BOOLEAN CanUseHttp3;            // TRUE if system supports HTTP/3
    BOOLEAN CanUseEnableProtocol;   // TRUE if WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL supported
    const WCHAR* DecisionReason;    // Human-readable reason for logging
} DOH_PROTOCOL_SELECTION;

//---------------------------------------------------------------------------
// Forward Declarations
//---------------------------------------------------------------------------

static BOOLEAN EncDns_ParseUrlToServer(const WCHAR* url, DOH_SERVER* server);
static BOOLEAN EncDns_LoadBackends(void);
static BOOLEAN EncDns_Request(const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ULONGLONG queryDeadline);
static BOOLEAN EncDns_RequestToServer(DOH_SERVER* server, const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ULONGLONG queryDeadline, ENCDNS_ATTEMPT* attempt);
static BOOLEAN DoH_HttpRequest_WinHttp(DOH_SERVER* server, CHAR http3Mode, const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ENCDNS_ATTEMPT* attempt);

// Helper functions for DoH_HttpRequest_WinHttp decomposition
static BOOLEAN DoH_SelectProtocolMode(DOH_SERVER* server, CHAR http3Mode, ULONGLONG now, DOH_PROTOCOL_SELECTION* result);
static void DoH_ConfigureSecurityOptions(HINTERNET hRequest, DOH_SERVER* server);
static void DoH_ValidateProtocolUsed(HINTERNET hRequest, DOH_SERVER* server, CHAR http3Mode,
    DOH_PROTOCOL_SELECTION* proto, BOOLEAN* result, DWORD* bytes_read, ULONGLONG now, DWORD* proto_used_out);
static BOOLEAN EncDns_ParseDnsResponse(const BYTE* response, int responseLen, const WCHAR* domain, USHORT qtype, DOH_RESULT* pResult, BOOLEAN* negative);
static BOOLEAN DoH_ParseJsonResponse(const WCHAR* json, DOH_RESULT* pResult);
static BOOLEAN EncDns_CacheLookup(const WCHAR* domain, USHORT qtype, ULONG queryKey, BOOLEAN logMiss, DOH_RESULT* pResult);
static void EncDns_CacheStore(const WCHAR* domain, USHORT qtype, ULONG queryKey, const DOH_RESULT* pResult, BOOLEAN is_failure, BOOLEAN is_bind_failure, BOOLEAN negative);

typedef struct _ENCDNS_VISITED {
    BOOLEAN tried[DOH_MAX_CONFIG_LINES][DOH_MAX_SERVERS_PER_LINE];
    BOOLEAN refused;
} ENCDNS_VISITED;

static DOH_SERVER* EncDns_SelectServer(ULONGLONG now, ENCDNS_VISITED* visited);

static void EncDns_CachePurgeFailures(BOOLEAN only_bind_failures);
static void EncDns_ResetAllServerFailures(void);
static void EncDns_CheckBindAdapterRecovery(void);

//---------------------------------------------------------------------------
// DoH_LogWinHttpProxyInfo (diagnostic)
//---------------------------------------------------------------------------

static void DoH_LogWinHttpProxyInfo(HINTERNET hInternet, const WCHAR* context)
{
    if ((!DNS_TraceFlag && !DNS_DebugFlag) || !hInternet || !__sys_WinHttpQueryOption)
        return;

    DWORD size = 0;
    __sys_WinHttpQueryOption(hInternet, WINHTTP_OPTION_PROXY, NULL, &size);
    DWORD err = GetLastError();
    if (err != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > (64 * 1024))
        return;

    BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf)
        return;

    if (__sys_WinHttpQueryOption(hInternet, WINHTTP_OPTION_PROXY, buf, &size)) {
        WINHTTP_PROXY_INFO* pi = (WINHTTP_PROXY_INFO*)buf;

        const WCHAR* access = L"unknown";
        switch (pi->dwAccessType) {
        case WINHTTP_ACCESS_TYPE_NO_PROXY:        access = L"no-proxy"; break;
        case WINHTTP_ACCESS_TYPE_DEFAULT_PROXY:   access = L"default"; break;
        case WINHTTP_ACCESS_TYPE_NAMED_PROXY:     access = L"named"; break;
        case WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: access = L"auto"; break;
        default: break;
        }

        WCHAR proxy[256];
        WCHAR bypass[256];
        proxy[0] = L'\0';
        bypass[0] = L'\0';

        if (pi->lpszProxy && pi->lpszProxy[0]) {
            wcsncpy(proxy, pi->lpszProxy, 255);
            proxy[255] = L'\0';
        }
        if (pi->lpszProxyBypass && pi->lpszProxyBypass[0]) {
            wcsncpy(bypass, pi->lpszProxyBypass, 255);
            bypass[255] = L'\0';
        }

        if (DNS_TraceFlag) {
            WCHAR msg[768];
            Sbie_snwprintf(msg, 768, L"[DoH] WinHTTP proxy (%s): access=%s proxy='%s' bypass='%s'",
                context ? context : L"?",
                access,
                proxy[0] ? proxy : L"(none)",
                bypass[0] ? bypass : L"(none)");
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
    }

    HeapFree(GetProcessHeap(), 0, buf);
}

//---------------------------------------------------------------------------
// Connection Pool Management - Prevent connection spam
//---------------------------------------------------------------------------

static void DoH_InitConnPool(void)
{
    if (InterlockedCompareExchange(&g_DohConnPoolLockValid, 1, 0) == 0) {
        InitializeCriticalSection(&g_DohConnPoolLock);
        g_DohConnPoolCount = 0;
        memset(g_DohConnPool, 0, sizeof(g_DohConnPool));
    }
}

static void DoH_CloseConnPool(void)
{
    if (InterlockedCompareExchange(&g_DohConnPoolLockValid, 0, 1) == 1) {
        EnterCriticalSection(&g_DohConnPoolLock);
        
        for (ULONG i = 0; i < g_DohConnPoolCount; i++) {
            if (g_DohConnPool[i].hConnect && __sys_WinHttpCloseHandle) {
                __sys_WinHttpCloseHandle(g_DohConnPool[i].hConnect);
            }
        }
        
        g_DohConnPoolCount = 0;
        memset(g_DohConnPool, 0, sizeof(g_DohConnPool));
        
        LeaveCriticalSection(&g_DohConnPoolLock);
        DeleteCriticalSection(&g_DohConnPoolLock);
    }
}

// Get or create cached connection for server
// Returns HINTERNET connection handle (valid until cleanup)
// Sets *pbIsPooled to TRUE if returned handle is in pool, FALSE if temporary
// Thread-safe: Holds pool lock during entire operation to prevent concurrent creation
static HINTERNET DoH_GetPooledConnection(const WCHAR* host, INTERNET_PORT port, DWORD protocolMask, BOOLEAN* pbIsPooled)
{
    if (!InterlockedCompareExchange(&g_DohConnPoolLockValid, 0, 0))
        return NULL;

    if (pbIsPooled)
        *pbIsPooled = FALSE;

    EnterCriticalSection(&g_DohConnPoolLock);

    // Build server key for lookup (include protocol mode)
    WCHAR serverKey[512];
    const WCHAR* protoTag = L"h2";
    if ((protocolMask & WINHTTP_PROTOCOL_MASK) == WINHTTP_PROTOCOL_FLAG_HTTP3) {
        protoTag = L"h3";
    } else if ((protocolMask & WINHTTP_PROTOCOL_MASK) == (WINHTTP_PROTOCOL_FLAG_HTTP2 | WINHTTP_PROTOCOL_FLAG_HTTP3)) {
        protoTag = L"h23";
    } else {
        protoTag = L"h2";
    }

    if (port == INTERNET_DEFAULT_HTTPS_PORT) {
        Sbie_snwprintf(serverKey, sizeof(serverKey) / sizeof(WCHAR), L"%s|%s", host, protoTag);
    } else {
        Sbie_snwprintf(serverKey, sizeof(serverKey) / sizeof(WCHAR), L"%s:%d|%s", host, port, protoTag);
    }
    _wcslwr(serverKey);  // Normalize to lowercase for comparison

    // Search for existing connection that is NOT currently in use
    // WinHTTP connection handles are NOT thread-safe for concurrent requests
    for (ULONG i = 0; i < g_DohConnPoolCount; i++) {
        if (_wcsicmp(g_DohConnPool[i].ServerKey, serverKey) == 0 && g_DohConnPool[i].ProtocolMask == protocolMask) {
            // Found matching connection - try to acquire it atomically
            if (InterlockedCompareExchange(&g_DohConnPool[i].InUse, 1, 0) == 0) {
                // Successfully acquired! Mark as in use, update LRU
                g_DohConnPool[i].LastUsed = GetTickCount64();
                HINTERNET hConn = g_DohConnPool[i].hConnect;
                if (pbIsPooled)
                    *pbIsPooled = TRUE;
                InterlockedIncrement(&g_DohConnPoolHits);
                LeaveCriticalSection(&g_DohConnPoolLock);
                
                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[DoH] Reusing pooled connection to %s:%d (%s) (pool: %d/%d, hits: %d)",
                        host, port, protoTag, g_DohConnPoolCount, DOH_MAX_POOL_CONNECTIONS, g_DohConnPoolHits);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                return hConn;
            }
            // Connection found but currently in use by another thread - skip it
        }
    }

    // No available connection - create new one after releasing lock to avoid blocking other threads
    HINTERNET hConnect = NULL;
    BOOLEAN created = FALSE;
    HINTERNET hSession = NULL;
    
    // Capture session handle before releasing lock
    if (!g_hWinHttpSession || !__sys_WinHttpConnect) {
        // Log why we're failing early
        WCHAR msg[256];
        Sbie_snwprintf(msg, 256, L"[DoH] GetPooledConnection failed: session=0x%p, func=0x%p", 
            g_hWinHttpSession, __sys_WinHttpConnect);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        LeaveCriticalSection(&g_DohConnPoolLock);
        return NULL;
    }
    hSession = g_hWinHttpSession;
    
    // Release lock before blocking network call to reduce contention
    LeaveCriticalSection(&g_DohConnPoolLock);
    
    // Create connection without holding lock (may block on network)
    hConnect = __sys_WinHttpConnect(hSession, host, port, 0);
    created = (hConnect != NULL);
    
    if (!created) {
        // Always log WinHttpConnect failures - this is a critical issue
        DWORD lastError = GetLastError();
        WCHAR msg[320];
        Sbie_snwprintf(msg, 320, L"[DoH] WinHttpConnect failed for %s:%d (error %lu, session=0x%p, func=0x%p)", 
            host, port, lastError, hSession, __sys_WinHttpConnect);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }
    
    // Re-acquire lock to insert into pool
    EnterCriticalSection(&g_DohConnPoolLock);

    if (created) {
        // Check if another thread already created a connection for the same server key
        // while we were outside the lock (TOCTOU race prevention)
        for (ULONG i = 0; i < g_DohConnPoolCount; i++) {
            if (_wcsicmp(g_DohConnPool[i].ServerKey, serverKey) == 0 && g_DohConnPool[i].InUse == 0) {
                // Another thread created a matching connection; close ours and use theirs
                g_DohConnPool[i].InUse = 1;
                g_DohConnPool[i].LastUsed = GetTickCount64();
                HINTERNET hExisting = g_DohConnPool[i].hConnect;
                LeaveCriticalSection(&g_DohConnPoolLock);
                if (__sys_WinHttpCloseHandle)
                    __sys_WinHttpCloseHandle(hConnect);
                if (pbIsPooled)
                    *pbIsPooled = TRUE;
                return hExisting;
            }
        }

        InterlockedIncrement(&g_DohConnPoolMisses);
        if (g_DohConnPoolCount < DOH_MAX_POOL_CONNECTIONS) {
            DOH_CONNECTION_POOL* pool = &g_DohConnPool[g_DohConnPoolCount++];
            wcscpy(pool->ServerKey, serverKey);
            pool->hConnect = hConnect;
            pool->LastUsed = GetTickCount64();
            pool->InUse = 1;  // Mark as in use immediately
            pool->ProtocolMask = protocolMask;
            if (pbIsPooled)
                *pbIsPooled = TRUE;

            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[DoH] Created and cached connection to %s:%d (%s) (pool: %d/%d, misses: %d)",
                    host, port, protoTag, g_DohConnPoolCount, DOH_MAX_POOL_CONNECTIONS, g_DohConnPoolMisses);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        } else {
            // Pool full - find LRU entry that is NOT in use
            ULONG lruIdx = 0;
            ULONGLONG oldestTime = ~0ULL;
            BOOLEAN foundAvailable = FALSE;

            for (ULONG i = 0; i < DOH_MAX_POOL_CONNECTIONS; i++) {
                if (g_DohConnPool[i].InUse == 0 && g_DohConnPool[i].LastUsed < oldestTime) {
                    lruIdx = i;
                    oldestTime = g_DohConnPool[i].LastUsed;
                    foundAvailable = TRUE;
                }
            }

            if (foundAvailable) {
                InterlockedIncrement(&g_DohConnPoolEvictions);
                // Close old connection
                if (g_DohConnPool[lruIdx].hConnect && __sys_WinHttpCloseHandle) {
                    __sys_WinHttpCloseHandle(g_DohConnPool[lruIdx].hConnect);
                }

                // Replace with new connection
                wcscpy(g_DohConnPool[lruIdx].ServerKey, serverKey);
                g_DohConnPool[lruIdx].hConnect = hConnect;
                g_DohConnPool[lruIdx].LastUsed = GetTickCount64();
                g_DohConnPool[lruIdx].InUse = 1;  // Mark as in use
                g_DohConnPool[lruIdx].ProtocolMask = protocolMask;
                if (pbIsPooled)
                    *pbIsPooled = TRUE;

                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[DoH] Evicted LRU connection, cached to %s (pool: %d/%d, evictions: %d)",
                        host, g_DohConnPoolCount, DOH_MAX_POOL_CONNECTIONS, g_DohConnPoolEvictions);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
            } else {
                // All connections in pool are in use - don't cache this one, just use it temporarily
                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[DoH] Pool full and all in use, using temporary connection to %s",
                        host);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                // hConnect will be returned but not cached - caller will close it after use
            }
        }
    }

    LeaveCriticalSection(&g_DohConnPoolLock);
    return hConnect;
}

//---------------------------------------------------------------------------
// DoH_ReleasePooledConnection - Release connection back to pool after use
// Thread-safe: Can be called concurrently from multiple threads
//---------------------------------------------------------------------------

static void DoH_ReleasePooledConnection(HINTERNET hConnect, BOOLEAN shouldClose)
{
    if (!hConnect || !InterlockedCompareExchange(&g_DohConnPoolLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohConnPoolLock);

    // Find the connection in the pool and mark as available
    for (ULONG i = 0; i < g_DohConnPoolCount; i++) {
        if (g_DohConnPool[i].hConnect == hConnect) {
            if (shouldClose) {
                // Close and remove from pool
                if (__sys_WinHttpCloseHandle) {
                    __sys_WinHttpCloseHandle(g_DohConnPool[i].hConnect);
                }
                
                // Shift remaining entries down
                for (ULONG j = i; j < g_DohConnPoolCount - 1; j++) {
                    g_DohConnPool[j] = g_DohConnPool[j + 1];
                }
                g_DohConnPoolCount--;
            } else {
                // Mark as available for reuse
                InterlockedExchange(&g_DohConnPool[i].InUse, 0);
            }
            LeaveCriticalSection(&g_DohConnPoolLock);
            return;
        }
    }

    // Connection not found in pool - it's a temporary connection, close it
    LeaveCriticalSection(&g_DohConnPoolLock);
    
    if (shouldClose && __sys_WinHttpCloseHandle) {
        __sys_WinHttpCloseHandle(hConnect);
    }
}

//---------------------------------------------------------------------------
// Pending Query Coalescing - Prevent parallel HTTP requests for same domain
//
// When multiple threads request the same domain simultaneously:
// 1. First thread creates pending entry and performs HTTP request
// 2. Other threads find pending entry and wait on its event
// 3. The owner publishes the result under the pending lock before signaling.
// 4. Waiters use their reference to read the shared result.
//---------------------------------------------------------------------------

static ULONGLONG EncDns_QueryDeadline(void)
{
    // WinHTTP limits resolve, connect, send and receive separately. DoQ has
    // separate connect and query waits. Bound large server lists to one minute.
    const DWORD http = 4 * DOH_HTTP_TIMEOUT_MS;
    const DWORD quic = DOQ_CONNECT_TIMEOUT_MS + DOQ_QUERY_TIMEOUT_MS;
    ULONGLONG budget = DOH_SEMAPHORE_TIMEOUT_MS;
    for (ULONG i = 0; i < g_DohConfigLineCount; ++i) {
        const DOH_CONFIG_LINE* line = &g_DohConfigLines[i];
        for (ULONG j = 0; j < line->ServerCount; ++j) {
            const DOH_SERVER* server = &line->Servers[j];
            if (server->ProtocolMode == ENCRYPTED_DNS_MODE_AUTO)
                budget += 3 * http + (server->HttpOnlyAuto ? 0 : quic);
            else
                budget += server->ProtocolMode == ENCRYPTED_DNS_MODE_DOQ ? quic : http;
        }
    }
    return GetTickCount64() + (budget < 60000 ? budget : 60000);
}

static DWORD EncDns_RemainingMs(ULONGLONG deadline)
{
    ULONGLONG now = GetTickCount64();
    return now < deadline ? (DWORD)(deadline - now) : 0;
}

static void EncDns_SetWaitFailure(const WCHAR* domain, USHORT qtype, ULONG queryKey, DOH_RESULT* result)
{
    // Raw socket callers need a wire error as well as the parsed status.
    memset(result, 0, sizeof(*result));
    result->ProtocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    result->Success = TRUE;
    result->Status = DNS_RCODE_SERVFAIL;
    USHORT flags = (USHORT)(DNS_FLAG_QR_RESPONSE | DNS_FLAG_RA | DNS_RCODE_SERVFAIL |
        (queryKey & (DNS_FLAG_RD | DNS_FLAG_CD)));
    result->RawResponseLen = DNS_WireBuildQuery(domain, qtype, 0, flags, FALSE, 0, 0,
        FALSE, result->RawResponse, sizeof(result->RawResponse));
}

// Find existing pending query or atomically create a new one.
// This merged find-or-create prevents a TOCTOU race where two threads both
// see no pending query and then both try to create one for the same domain.
//
// Returns: Pointer to pending query entry (existing or new)
//          *pCreated set to TRUE if caller created (and must perform HTTP request)
//          *pCreated set to FALSE if entry already existed (caller should wait)
//          NULL if table full or not initialized
static DOH_PENDING_QUERY* EncDns_FindOrCreatePendingQuery(const WCHAR* domain, USHORT qtype, ULONG queryKey, ULONGLONG deadline, BOOLEAN* pCreated)
{
    if (!InterlockedCompareExchange(&g_DohPendingLockValid, 0, 0))
        return NULL;

    *pCreated = FALSE;

    EnterCriticalSection(&g_DohPendingLock);

    // Search for existing pending query
    for (ULONG i = 0; i < DOH_MAX_PENDING_QUERIES; i++) {
        if (g_DohPendingQueries[i].Valid && !g_DohPendingQueries[i].Completed &&
            g_DohPendingQueries[i].QueryKey == queryKey &&
            g_DohPendingQueries[i].QType == qtype &&
            _wcsicmp(g_DohPendingQueries[i].Domain, domain) == 0) {
            DOH_PENDING_QUERY* pending = &g_DohPendingQueries[i];
            if (!pending->Result) {
                pending->Result = (DOH_RESULT*)HeapAlloc(GetProcessHeap(), 0, sizeof(DOH_RESULT));
                if (!pending->Result) {
                    LeaveCriticalSection(&g_DohPendingLock);
                    return NULL; // Resolve independently if we cannot share the result.
                }
            }
            ++pending->References;
            LeaveCriticalSection(&g_DohPendingLock);
            return &g_DohPendingQueries[i];
        }
    }

    // No existing entry, create one atomically (still holding lock)
    for (ULONG i = 0; i < DOH_MAX_PENDING_QUERIES; i++) {
        if (!g_DohPendingQueries[i].Valid) {
            // Create event for waiters (manual reset, initially unsignaled)
            HANDLE hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!hEvent) {
                LeaveCriticalSection(&g_DohPendingLock);
                return NULL;
            }

            wcsncpy(g_DohPendingQueries[i].Domain, domain, 255);
            g_DohPendingQueries[i].Domain[255] = L'\0';
            g_DohPendingQueries[i].QType = qtype;
            g_DohPendingQueries[i].Event = hEvent;
            g_DohPendingQueries[i].QueryKey = queryKey;
            g_DohPendingQueries[i].Deadline = deadline;
            g_DohPendingQueries[i].References = 1;
            g_DohPendingQueries[i].Completed = FALSE;
            g_DohPendingQueries[i].Valid = TRUE;
            *pCreated = TRUE;

            if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_ENCDNS_LOG_TAG)) {
                WCHAR msg[512];
                Sbie_snwprintf(msg, 512, L"[EncDns] Created pending query for %s (type %s)", domain, DNS_GetTypeName(qtype));
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }

            LeaveCriticalSection(&g_DohPendingLock);
            return &g_DohPendingQueries[i];
        }
    }

    if (DNS_DebugFlag) {
        SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Pending query table full");
    }

    LeaveCriticalSection(&g_DohPendingLock);
    return NULL;
}

// Complete pending query and signal all waiters
static void EncDns_CompletePendingQuery(DOH_PENDING_QUERY* pending, DOH_RESULT* result)
{
    EnterCriticalSection(&g_DohPendingLock);
    if (!pending->Publishing && !EncDns_RemainingMs(pending->Deadline))
        EncDns_SetWaitFailure(pending->Domain, pending->QType, pending->QueryKey, result);
    pending->Publishing = NULL;
    if (pending->Result)
        memcpy(pending->Result, result, sizeof(*result));
    pending->Completed = TRUE;
    LONG waiters = pending->References - 1;
    LeaveCriticalSection(&g_DohPendingLock);

    // The owner holds its reference through publication and signaling.
    SetEvent(pending->Event);
    if (DNS_DebugFlag) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, ARRAYSIZE(msg), L"[EncDns] Completed pending query for %s (waiters: %d)",
            pending->Domain, waiters);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }
}

static void EncDns_ReleaseWaiter(DOH_PENDING_QUERY* pending)
{
    EnterCriticalSection(&g_DohPendingLock);
    if (--pending->References == 0) {
        CloseHandle(pending->Event);
        if (pending->Result)
            HeapFree(GetProcessHeap(), 0, pending->Result);
        memset(pending, 0, sizeof(*pending));
    }
    LeaveCriticalSection(&g_DohPendingLock);
}

//---------------------------------------------------------------------------
// EncDns_ParseUrlToServer - Parse encrypted DNS server URL into server structure
//
// Supported URL schemes:
//   https://  - HTTP-only mode (DoH3 -> DoH2 -> DoH)
//   httpx://  - HTTP-only mode with self-signed certificate allowed
//   quic://   - DoQ only (DNS over QUIC, signed certificate)
//   quicx://  - DoQ only (self-signed certificate allowed)
//   auto://   - AUTO mode with all protocols (DoQ -> DoH3 -> DoH2 -> DoH, skips QUIC if StrictBindIP)
//   autox://  - AUTO mode with self-signed certificate
//
// Query parameters:
//   ?mode=auto|doh|doh2|doh3|doq|dot  - Protocol mode (overrides scheme detection)
//   ?ocsp=0|1     - OCSP revocation checking (0=disable, 1=enable)
//   ?agent=0|1    - User-Agent header (0=disable, 1=enable)
//   ?strict=0|1   - QUIC under StrictBindIP (default: 1). If 0, do NOT skip/downgrade QUIC protocols when StrictBindIP is active.
//
// Default ports by mode:
//   DoH/DoH2/DoH3: 443 (HTTPS)
//   DoQ/DoT: 853 (RFC 9250/7858)
//
// AUTO mode behavior:
//   - Default order: DoQ -> DoH3 -> DoH2 -> DoH
//   - Skips DoQ and DoH3 if StrictBindIP is active (QUIC UDP listener always binds to dual-mode wildcard address)
//   - Skips DoH3 if OS doesn't support HTTP/3 (Windows 10)
//   - Skips DoQ if msquic.dll not available
//---------------------------------------------------------------------------

typedef struct _ENCDNS_URL_OPTIONS {
    DOH_SERVER* Server;
    ENCRYPTED_DNS_MODE Mode;
    // Retain the first duplicate, matching SbieDll_FindTagValuePtr behavior.
    BOOLEAN ModeSeen;
    BOOLEAN OcspSeen;
    BOOLEAN AgentSeen;
    BOOLEAN StrictSeen;
} ENCDNS_URL_OPTIONS;

static BOOLEAN EncDns_ParseUrlOption(
    const WCHAR* name, ULONG name_len, const WCHAR* value, ULONG value_len, void* param)
{
    ENCDNS_URL_OPTIONS* options = (ENCDNS_URL_OPTIONS*)param;

    if (name_len == 4 && _wcsnicmp(name, L"mode", 4) == 0) {
        if (options->ModeSeen)
            return TRUE;
        options->ModeSeen = TRUE;

        if (value_len == 4 && _wcsnicmp(value, L"auto", 4) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_AUTO;
        else if (value_len == 4 && _wcsnicmp(value, L"doh3", 4) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_DOH3;
        else if (value_len == 4 && _wcsnicmp(value, L"doh2", 4) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_DOH2;
        else if (value_len == 3 && _wcsnicmp(value, L"doq", 3) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_DOQ;
        else if (value_len == 3 && _wcsnicmp(value, L"dot", 3) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_DOT;
        else if (value_len == 3 && _wcsnicmp(value, L"doh", 3) == 0)
            options->Mode = ENCRYPTED_DNS_MODE_DOH;
    } else if (name_len == 4 && _wcsnicmp(name, L"ocsp", 4) == 0) {
        if (options->OcspSeen)
            return TRUE;
        options->OcspSeen = TRUE;

        if (value_len == 1 && value[0] == L'0')
            options->Server->DisableOCSP = TRUE;
        else if (value_len == 1 && value[0] == L'1')
            options->Server->DisableOCSP = FALSE;
    } else if (name_len == 5 && _wcsnicmp(name, L"agent", 5) == 0) {
        if (options->AgentSeen)
            return TRUE;
        options->AgentSeen = TRUE;

        if (value_len == 1 && value[0] == L'1')
            options->Server->EnableAgent = TRUE;
        else if (value_len == 1 && value[0] == L'0')
            options->Server->EnableAgent = FALSE;
    } else if (name_len == 6 && _wcsnicmp(name, L"strict", 6) == 0) {
        if (options->StrictSeen)
            return TRUE;
        options->StrictSeen = TRUE;

        if (value_len == 1 && value[0] == L'0')
            options->Server->StrictBindIpQuicDisable = FALSE;
        else if (value_len == 1 && value[0] == L'1')
            options->Server->StrictBindIpQuicDisable = TRUE;
    }

    return TRUE;
}

static BOOLEAN EncDns_ParseUrlToServer(const WCHAR* url, DOH_SERVER* server)
{
    const WCHAR* p = url;
    const WCHAR* host_start;
    const WCHAR* path_start;
    SIZE_T host_len;
    BOOLEAN self_signed = FALSE;
    BOOLEAN explicit_port = FALSE;
    ENCRYPTED_DNS_MODE detected_mode = ENCRYPTED_DNS_MODE_DOH;

    if (!url || !*url || !server)
        return FALSE;

    memset(server, 0, sizeof(DOH_SERVER));

    // Initialize default values
    server->DisableOCSP = TRUE;   // Default: OCSP disabled
    server->EnableAgent = FALSE;  // Default: No User-Agent (privacy)
    server->Http3Mode = 0;        // Default: HTTP/2 only (for DoH)
    server->Http3FallbackUntil = 0;
    server->Http3FailCount = 0;
    server->ProtocolMode = ENCRYPTED_DNS_MODE_AUTO;  // Will be determined later
    server->HttpOnlyAuto = FALSE;
    server->ProtocolLocked = FALSE;
    server->StrictBindIpQuicDisable = TRUE;

    // Check URL scheme and detect initial mode
    // https:// and httpx:// use HTTP-only mode (DoH3 -> DoH2 -> DoH, skips DoH3 if StrictBindIP)
    // quic:// and quicx:// force DoQ mode explicitly
    // auto:// and autox:// request AUTO mode with all protocols (DoQ -> DoH3 -> DoH2 -> DoH)
    if (wcsncmp(p, L"https://", 8) == 0) {
        p += 8;
        self_signed = FALSE;
        detected_mode = ENCRYPTED_DNS_MODE_AUTO;  // HTTP-only fallback: DoH3 -> DoH2 -> DoH (skip DoQ)
        server->HttpOnlyAuto = TRUE;
    } else if (wcsncmp(p, L"httpx://", 8) == 0) {
        p += 8;
        self_signed = TRUE;
        detected_mode = ENCRYPTED_DNS_MODE_AUTO;  // HTTP-only fallback: DoH3 -> DoH2 -> DoH (skip DoQ)
        server->HttpOnlyAuto = TRUE;
    } else if (wcsncmp(p, L"quic://", 7) == 0) {
        p += 7;
        self_signed = FALSE;
        detected_mode = ENCRYPTED_DNS_MODE_DOQ;   // Explicit DoQ mode
        server->ProtocolLocked = TRUE;            // quic:// means DoQ only
    } else if (wcsncmp(p, L"quicx://", 8) == 0) {
        p += 8;
        self_signed = TRUE;
        detected_mode = ENCRYPTED_DNS_MODE_DOQ;   // Explicit DoQ mode
        server->ProtocolLocked = TRUE;            // quicx:// means DoQ only
    } else if (wcsncmp(p, L"auto://", 7) == 0) {
        p += 7;
        self_signed = FALSE;
        detected_mode = ENCRYPTED_DNS_MODE_AUTO;  // AUTO mode: DoQ -> DoH3 -> DoH2 -> DoH
    } else if (wcsncmp(p, L"autox://", 8) == 0) {
        p += 8;
        self_signed = TRUE;
        detected_mode = ENCRYPTED_DNS_MODE_AUTO;  // AUTO mode: DoQ -> DoH3 -> DoH2 -> DoH
    } else {
        if (DNS_TraceFlag) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, 512, L"[EncDns] Invalid URL scheme: %s", url);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        return FALSE;
    }
    server->SelfSigned = self_signed;

    // Extract hostname (handle IPv6 bracket notation: [IPv6]:port)
    host_start = p;
    if (*p == L'[') {
        // IPv6 address in brackets: https://[2606:4700:4700::1111]:443/dns-query
        p++;  // Skip opening bracket
        host_start = p;
        while (*p && *p != L']') {
            p++;
        }
        if (*p != L']') {
            if (DNS_TraceFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Invalid IPv6 URL (missing closing bracket)");
            }
            return FALSE;
        }
        host_len = p - host_start;
        p++;  // Skip closing bracket
    } else {
        // Regular hostname or IPv4: https://1.1.1.1:443/dns-query
        while (*p && *p != L':' && *p != L'/' && *p != L'?') {
            p++;
        }
        host_len = p - host_start;
    }
    
    if (host_len == 0 || host_len >= 256) {
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Invalid hostname length");
        }
        return FALSE;
    }
    wcsncpy(server->Host, host_start, host_len);
    server->Host[host_len] = L'\0';

    // Extract port (optional) - will be adjusted later if not specified
    if (*p == L':') {
        p++;
        server->Port = (INTERNET_PORT)wcstoul(p, (WCHAR**)&p, 10);
        if (server->Port != 0) {
            explicit_port = TRUE;
        }
    }

    // Extract path and query parameters
    // URL can be: https://host, https://host/, https://host/path, https://host/path?query, https://host?query
    const WCHAR* query_start = NULL;
    const WCHAR* path_end = p;
    
    // Find where path ends (either at '?' for query start, or end of string)
    while (*path_end && *path_end != L'?') {
        path_end++;
    }
    
    // Determine the path.
    // IMPORTANT: Only DoH-based modes need a default request path (/dns-query).
    // DoQ/DoT do not use HTTP paths, so we must not append /dns-query for them.
    BOOLEAN path_provided = FALSE;
    SIZE_T path_len = 0;
    if (*p == L'/') {
        // Path is explicitly provided (e.g., /dns-query or /)
        path_provided = TRUE;
        path_start = p;
        path_len = path_end - p;
    } else {
        // No explicit path (e.g., https://host, https://host?mode=doh2, quic://host)
        path_start = L"";
        path_len = 0;
    }
    
    if (path_len >= 256) {
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Path too long");
        }
        return FALSE;
    }
    wcsncpy(server->Path, path_start, path_len);
    server->Path[path_len] = L'\0';
    
    // Check for query parameters
    if (*path_end == L'?') {
        query_start = path_end + 1;  // Skip '?'
    }

    // Parse query parameters if present
    // Use -1 as sentinel to detect if mode was explicitly set by parameters
    ENCDNS_URL_OPTIONS url_options;
    memset(&url_options, 0, sizeof(url_options));
    url_options.Server = server;
    url_options.Mode = (ENCRYPTED_DNS_MODE)-1;
    if (query_start && *query_start)
        SbieDll_EnumTagValues(query_start, EncDns_ParseUrlOption, &url_options, L'=', L'&');

    // Determine final protocol mode
    // If mode= parameter was specified, it overrides the scheme detection
    // Mode == -1 means no valid mode parameter was specified
    if (url_options.Mode != (ENCRYPTED_DNS_MODE)-1) {
        detected_mode = url_options.Mode;
        // Explicit mode overrides scheme behavior.
        server->HttpOnlyAuto = FALSE;
        // Explicit mode locks protocol selection unless the user explicitly asked for AUTO.
        server->ProtocolLocked = (detected_mode != ENCRYPTED_DNS_MODE_AUTO);
    }
    server->ProtocolMode = detected_mode;

    // Apply default path for HTTP-based modes only.
    // - DoH/DoH2/DoH3/AUTO: if no path (or "/"), default to "/dns-query"
    // - DoQ/DoT: keep empty path when not provided
    {
        BOOLEAN http_based_mode = (
            server->ProtocolMode == ENCRYPTED_DNS_MODE_DOH ||
            server->ProtocolMode == ENCRYPTED_DNS_MODE_DOH2 ||
            server->ProtocolMode == ENCRYPTED_DNS_MODE_DOH3 ||
            server->ProtocolMode == ENCRYPTED_DNS_MODE_AUTO);

        if (http_based_mode) {
            if (!path_provided || (server->Path[0] == L'/' && server->Path[1] == L'\0')) {
                wcscpy(server->Path, L"/dns-query");
            }
        }
    }
    
    // Check if QUIC-based protocols should be skipped due to StrictBindIP.
    // Practical note: Even though WinHTTP's DoH3 behavior may vary by OS/build,
    // we treat DoH3 as QUIC-based here and skip it under StrictBindIP.
    extern BOOLEAN WSA_ShouldDisableQuicProtocols(void);
    BOOLEAN strictBindIpActive = WSA_ShouldDisableQuicProtocols();
    BOOLEAN strictBindIpQuicIncompatible = (server->StrictBindIpQuicDisable && strictBindIpActive);
    
    if (strictBindIpQuicIncompatible) {
        // Downgrade QUIC-based protocols to TCP alternatives only when the configuration
        // allows fallback. For quic:// and explicit ?mode=doq/doh3, we must NOT downgrade.
        if (!server->ProtocolLocked) {
            switch (server->ProtocolMode) {
                case ENCRYPTED_DNS_MODE_DOQ:
                case ENCRYPTED_DNS_MODE_DOH3:
                    // DoQ/DoH3 -> DoH2 (fallback to HTTP/2 over TCP)
                    server->ProtocolMode = ENCRYPTED_DNS_MODE_DOH2;
                    if (DNS_TraceFlag && !g_LoggedStrictBindIPDowngrade) {
                        SbieApi_MonitorPutMsg(MONITOR_DNS,
                            L"[EncDns] StrictBindIP detected - downgrading QUIC protocol to DoH2 (TCP)");
                        g_LoggedStrictBindIPDowngrade = TRUE;
                    }
                    break;
                case ENCRYPTED_DNS_MODE_AUTO:
                    // AUTO: runtime logic will skip DoQ and DoH3
                    if (DNS_TraceFlag && !g_LoggedStrictBindIPDowngrade) {
                        SbieApi_MonitorPutMsg(MONITOR_DNS,
                            L"[EncDns] StrictBindIP detected - AUTO mode will skip QUIC protocols (DoQ/DoH3)");
                        g_LoggedStrictBindIPDowngrade = TRUE;
                    }
                    break;
                default:
                    break;
            }
        }
    }
    
    // Map protocol mode to Http3Mode for backward compatibility
    switch (server->ProtocolMode) {
        case ENCRYPTED_DNS_MODE_DOH3:
            server->Http3Mode = 1;  // HTTP/3 only
            break;
        case ENCRYPTED_DNS_MODE_DOH2:
            server->Http3Mode = 0;  // HTTP/2 only
            break;
        case ENCRYPTED_DNS_MODE_DOH:
            server->Http3Mode = 0;  // Default to HTTP/2
            break;
        case ENCRYPTED_DNS_MODE_AUTO:
            server->Http3Mode = -1; // Auto mode will try all protocols
            break;
        case ENCRYPTED_DNS_MODE_DOQ:
        case ENCRYPTED_DNS_MODE_DOT:
            // Not HTTP-based, Http3Mode irrelevant
            server->Http3Mode = 0;
            break;
        default:
            break;
    }

    // Set default port if not explicitly specified
    if (!explicit_port) {
        server->Port = EncryptedDns_GetDefaultPort(server->ProtocolMode);
    }
    
    // AUTO uses a separate DoQ port even when the HTTPS endpoint specifies a port.
    server->PortDoQ = server->ProtocolMode == ENCRYPTED_DNS_MODE_DOQ
        ? server->Port : ENCRYPTED_DNS_DEFAULT_PORT_DOQ;

    // One-time trace when StrictBindIP is active but ?strict=0 explicitly allows QUIC.
    // Log after ports are finalized so the message shows meaningful ports.
    if (strictBindIpActive && !server->StrictBindIpQuicDisable) {
        if ((DNS_TraceFlag || DNS_DebugFlag) && !g_LoggedStrictBindIPStrictOverride) {
            WCHAR msg[512];
            if (server->PortDoQ && server->PortDoQ != server->Port) {
                Sbie_snwprintf(msg, 512,
                    L"[EncDns] StrictBindIP active but overridden by ?strict=0 (QUIC allowed). Server=%s:%u (DoQ port %u)",
                    server->Host, (ULONG)server->Port, (ULONG)server->PortDoQ);
            } else {
                Sbie_snwprintf(msg, 512,
                    L"[EncDns] StrictBindIP active but overridden by ?strict=0 (QUIC allowed). Server=%s:%u",
                    server->Host, (ULONG)server->Port);
            }
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            g_LoggedStrictBindIPStrictOverride = TRUE;
        }
    }

    // Store full URL
    if (wcslen(url) < 512) {
        wcscpy(server->Url, url);
    }

    if (DNS_DebugFlag) {
        WCHAR msg[768];
        const WCHAR* modeStr = EncryptedDns_GetModeName(server->ProtocolMode);
        if (server->ProtocolMode == ENCRYPTED_DNS_MODE_AUTO) {
            // Auto mode uses both DoH (port 443) and DoQ (port 853)
            Sbie_snwprintf(msg, 768, L"[EncDns] Parsed URL - Host: %s, PortDoH: %d, PortDoQ: %d, Path: %s, Mode: %s, CertMode: %s, OCSP: %s, Agent: %s",
                server->Host, server->Port, server->PortDoQ, server->Path, 
                modeStr,
                self_signed ? L"self-signed" : L"signed",
                server->DisableOCSP ? L"disabled" : L"enabled",
                server->EnableAgent ? L"enabled" : L"disabled");
        } else {
            Sbie_snwprintf(msg, 768, L"[EncDns] Parsed URL - Host: %s, Port: %d, Path: %s, Mode: %s, CertMode: %s, OCSP: %s, Agent: %s",
                server->Host, server->Port, server->Path, 
                modeStr,
                self_signed ? L"self-signed" : L"signed",
                server->DisableOCSP ? L"disabled" : L"enabled",
                server->EnableAgent ? L"enabled" : L"disabled");
        }
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// DoH_LoadWinHttpFunctions - Load WinHTTP function pointers
//---------------------------------------------------------------------------

static BOOLEAN DoH_LoadWinHttpFunctions(HMODULE hModule)
{
    if (!hModule)
        return FALSE;

    __sys_WinHttpOpen = (P_WinHttpOpen)GetProcAddress(hModule, "WinHttpOpen");
    __sys_WinHttpConnect = (P_WinHttpConnect)GetProcAddress(hModule, "WinHttpConnect");
    __sys_WinHttpOpenRequest = (P_WinHttpOpenRequest)GetProcAddress(hModule, "WinHttpOpenRequest");
    __sys_WinHttpSendRequest = (P_WinHttpSendRequest)GetProcAddress(hModule, "WinHttpSendRequest");
    __sys_WinHttpReceiveResponse = (P_WinHttpReceiveResponse)GetProcAddress(hModule, "WinHttpReceiveResponse");
    __sys_WinHttpQueryHeaders = (P_WinHttpQueryHeaders)GetProcAddress(hModule, "WinHttpQueryHeaders");
    __sys_WinHttpQueryOption = (P_WinHttpQueryOption)GetProcAddress(hModule, "WinHttpQueryOption");
    __sys_WinHttpReadData = (P_WinHttpReadData)GetProcAddress(hModule, "WinHttpReadData");
    __sys_WinHttpCloseHandle = (P_WinHttpCloseHandle)GetProcAddress(hModule, "WinHttpCloseHandle");
    __sys_WinHttpSetOption = (P_WinHttpSetOption)GetProcAddress(hModule, "WinHttpSetOption");
    __sys_WinHttpSetTimeouts = (P_WinHttpSetTimeouts)GetProcAddress(hModule, "WinHttpSetTimeouts");

    return __sys_WinHttpOpen && __sys_WinHttpConnect && __sys_WinHttpOpenRequest &&
           __sys_WinHttpSendRequest && __sys_WinHttpReceiveResponse && 
           __sys_WinHttpQueryHeaders && __sys_WinHttpReadData && __sys_WinHttpCloseHandle;
}

//---------------------------------------------------------------------------
// DoH_HasWinHttpFunctions - Check if WinHTTP functions are loaded
//---------------------------------------------------------------------------

static BOOLEAN DoH_HasWinHttpFunctions(void)
{
    return __sys_WinHttpOpen && __sys_WinHttpConnect && __sys_WinHttpOpenRequest &&
           __sys_WinHttpSendRequest && __sys_WinHttpReceiveResponse && 
           __sys_WinHttpQueryHeaders && __sys_WinHttpReadData && __sys_WinHttpCloseHandle;
}

//---------------------------------------------------------------------------
// EncDns_LoadBackends - Load encrypted DNS backends
//
// Thread-safe: Uses interlocked operations and critical sections
//---------------------------------------------------------------------------

static BOOLEAN EncDns_LoadBackends(void)
{
    HMODULE hModule;
    BOOLEAN hasWinHttp = FALSE;

    // Fast path: already initialized
    if (InterlockedCompareExchange(&g_DohInitComplete, 0, 0) != 0) {
        return g_DohBackend != DOH_BACKEND_NONE && g_DohBackend != DOH_BACKEND_FAILED;
    }

    // Try to become the initializer
    if (InterlockedCompareExchange(&g_DohInitStarted, 1, 0) != 0) {
        // Another thread is initializing, wait for completion
        while (InterlockedCompareExchange(&g_DohInitComplete, 0, 0) == 0) {
            Sleep(1);
        }
        return g_DohBackend != DOH_BACKEND_NONE && g_DohBackend != DOH_BACKEND_FAILED;
    }

    // We are the initializer - initialize critical sections first
    if (InterlockedCompareExchange(&g_DohLockValid, 1, 0) == 0) {
        InitializeCriticalSection(&g_DohLock);
    }
    if (InterlockedCompareExchange(&g_DohCacheLockValid, 1, 0) == 0) {
        InitializeCriticalSection(&g_DohCacheLock);
        memset(g_DohCache, 0, sizeof(g_DohCache));
    }
    
    // Initialize connection pool (may not have been done if DoH_Init was skipped)
    // This handles the case where WinHTTP wasn't loaded at EncryptedDns_Init time
    DoH_InitConnPool();
    if (InterlockedCompareExchange(&g_DohPendingLockValid, 1, 0) == 0) {
        InitializeCriticalSection(&g_DohPendingLock);
        memset(g_DohPendingQueries, 0, sizeof(g_DohPendingQueries));
        // Create semaphore to limit concurrent DoH queries (max 16)
        if (!g_DohQuerySemaphore) {
            g_DohQuerySemaphore = CreateSemaphoreW(NULL, DOH_MAX_CONCURRENT_QUERIES, DOH_MAX_CONCURRENT_QUERIES, NULL);
        }
    }

    EnterCriticalSection(&g_DohLock);

    // Try to load WinHTTP (the only supported backend)
    // Priority 1: Check if WinHTTP already loaded
    hModule = GetModuleHandleW(L"winhttp.dll");
    if (hModule && DoH_LoadWinHttpFunctions(hModule)) {
        hasWinHttp = TRUE;
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] WinHTTP.dll already loaded");
        }
    }

    // Priority 2: Try to load WinHTTP (if not already loaded)
    if (!hasWinHttp) {
        hModule = LoadLibraryW(L"winhttp.dll");
        if (hModule && DoH_LoadWinHttpFunctions(hModule)) {
            hasWinHttp = TRUE;
            if (DNS_TraceFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Loaded WinHTTP.dll");
            }
        }
    }

    // Set backend based on what's available
    if (hasWinHttp) {
        g_DohBackend = DOH_BACKEND_WINHTTP;
    } else {
        g_DohBackend = DOH_BACKEND_FAILED;
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] WinHTTP not available - DoH disabled");
        }
        // Don't mark init complete - allow retry later when backend might be available
        LeaveCriticalSection(&g_DohLock);
        InterlockedExchange(&g_DohInitStarted, 0);
        return FALSE;
    }

    LeaveCriticalSection(&g_DohLock);

    // Mark initialization complete only when successful
    InterlockedExchange(&g_DohInitComplete, 1);

    if (DNS_TraceFlag && hasWinHttp) {
        SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Initialized with WinHTTP backend");
    }

    return hasWinHttp;
}

//---------------------------------------------------------------------------
// DoH_EnsureSession - Ensure HTTP session is created
//---------------------------------------------------------------------------

static BOOLEAN DoH_EnsureSession(void)
{
    BOOLEAN result = FALSE;
    DWORD accessType;

    if (!InterlockedCompareExchange(&g_DohLockValid, 0, 0))
        return FALSE;

    EnterCriticalSection(&g_DohLock);

    if (g_DohBackend == DOH_BACKEND_WINHTTP) {
        if (!g_hWinHttpSession && DoH_HasWinHttpFunctions()) {
            // Use automatic proxy on Windows 8.1+ (6.3+)
            // Windows 8 (6.2) has issues with WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
            accessType = (g_OsMajorVersion > 6 || (g_OsMajorVersion == 6 && g_OsMinorVersion >= 3)) ? 
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY : WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
            
            // Use NULL User-Agent by default for privacy
            // Per-request User-Agent can be added via ?agent=1 parameter
            g_hWinHttpSession = __sys_WinHttpOpen(
                NULL,  // No User-Agent by default (privacy)
                accessType,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0
            );
            if (g_hWinHttpSession) {
                result = TRUE;
                
                // Configure TLS protocols based on OS version
                // TLS 1.3 only available on Windows 11+ (build 22000)
                if (__sys_WinHttpSetOption) {
                    DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;  // Always enable TLS 1.2
                    
                    if (Dll_OsBuild >= 22000) {
                        // Windows 11+: Add TLS 1.3 support
                        secureProtocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
                    }
                    if (g_OsMajorVersion == 6 && g_OsMinorVersion == 1) {
                        // Windows 7 (6.1): Also enable TLS 1.1 as fallback
                        secureProtocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1;
                    }
                    
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secureProtocols, sizeof(secureProtocols));

                    // Raise per-server connection caps to reduce queueing under burst traffic.
                    // HTTP/2 multiplexes effectively, but these caps help on fallback paths too.
                    {
                        DWORD maxConns = DOH_MAX_CONCURRENT_QUERIES;
                        __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &maxConns, sizeof(maxConns));
                        __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_MAX_CONNS_PER_1_0_SERVER, &maxConns, sizeof(maxConns));
                    }
                }

                // Windows 10 1903+ (build 18362): Disable WinHTTP's secure protocol fallback.
                // This prevents silent protocol downgrades during TLS negotiation.
                if (Dll_OsBuild >= 18362 && __sys_WinHttpSetOption) {
                    BOOL disableFallback = TRUE;
                    if (!__sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK, &disableFallback, sizeof(disableFallback))) {
                        if (DNS_DebugFlag) {
                            DWORD lastError = GetLastError();
                            WCHAR msg[256];
                            Sbie_snwprintf(msg, 256, L"[DoH] Warning: Failed to set WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK (err=%lu)", lastError);
                            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                        }
                    }
                }
                
                // Windows 8+ features (version 6.2+)
                if ((g_OsMajorVersion > 6 || (g_OsMajorVersion == 6 && g_OsMinorVersion >= 2)) && __sys_WinHttpSetOption) {
                    // Enable decompression (gzip/deflate)
                    DWORD decompressionFlags = WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_DECOMPRESSION, &decompressionFlags, sizeof(decompressionFlags));
                }
                
                // Configure HTTP protocol version (consolidated - set once based on highest capability)
                if (__sys_WinHttpSetOption) {
                    DWORD protocols = 0;
                    
                    if (Dll_OsBuild >= 26100) {
                        // Windows 11 24H2+: Allow HTTP/3 at session-level; select per-request.
                        protocols = WINHTTP_PROTOCOL_FLAG_HTTP2 | WINHTTP_PROTOCOL_FLAG_HTTP3;
                        
                        // Short HTTP/3 handshake timeout for fast fallback when QUIC is blocked
                        // QUIC uses UDP which is often blocked by firewalls; 500ms allows quick fallback to HTTP/2
                        DWORD http3Timeout = 500;  // 500ms for QUIC handshake
                        __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT, &http3Timeout, sizeof(http3Timeout));
                        
                        if (DNS_TraceFlag) {
                            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] HTTP/3 available (selected per-request)");
                        }
                    } else if (Dll_OsBuild >= 10240) {
                        // Windows 10+: HTTP/2 only
                        protocols = WINHTTP_PROTOCOL_FLAG_HTTP2;
                        
                        if (DNS_TraceFlag) {
                            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] HTTP/2 protocol enabled");
                        }
                    }
                    
                    if (protocols != 0) {
                        __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &protocols, sizeof(protocols));
                    }
                }
                
                // Windows 10 1809+ features (build 17763)
                if (Dll_OsBuild >= 17763 && __sys_WinHttpSetOption) {
                    // Enable IPv6 fast fallback (Happy Eyeballs v2) (RFC 8305)
                    DWORD ipv6FastFallback = TRUE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_IPV6_FAST_FALLBACK, &ipv6FastFallback, sizeof(ipv6FastFallback));
                    
                    // Disable stream queue for better HTTP/2 performance
                    DWORD disableStreamQueue = TRUE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_DISABLE_STREAM_QUEUE, &disableStreamQueue, sizeof(disableStreamQueue));
                }
                
                // Windows 10 1809+ (build 17763): TLS False Start for TLS 1.2
                // TLS False Start only benefits TLS 1.2 handshakes (TLS 1.3 has 0-RTT built-in)
                // Enable on Windows 10 1809+ but before Windows 11 where TLS 1.3 is primary
                if (Dll_OsBuild >= 17763 && Dll_OsBuild < 22000 && __sys_WinHttpSetOption) {
                    DWORD tlsFalseStart = TRUE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_TLS_FALSE_START, &tlsFalseStart, sizeof(tlsFalseStart));
                }
                
                // Windows 11+ features (build 22000)
                if (Dll_OsBuild >= 22000 && __sys_WinHttpSetOption) {
                    // Disable global pooling for better sandbox isolation
                    DWORD disableGlobalPooling = TRUE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_DISABLE_GLOBAL_POOLING, &disableGlobalPooling, sizeof(disableGlobalPooling));
                    
                    // Enable TCP Fast Open (RFC 7413) - helps cold-start latency
                    DWORD tcpFastOpen = TRUE;
                    __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_TCP_FAST_OPEN, &tcpFastOpen, sizeof(tcpFastOpen));
                }
                
                if (DNS_TraceFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[DoH] WinHTTP session created (Build: %d, Proxy: %s)", 
                        Dll_OsBuild,
                        (accessType == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY) ? L"auto" : L"default");
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
            } else {
                DWORD lastError = GetLastError();
                g_DohBackend = DOH_BACKEND_FAILED;
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[DoH] WinHTTP session creation failed (error %d)", lastError);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        } else if (g_hWinHttpSession) {
            result = TRUE;
        }
    }

    LeaveCriticalSection(&g_DohLock);
    return result;
}

//---------------------------------------------------------------------------
// EncryptedDns_Init
//
// Initialize encrypted DNS client module.
// This function always succeeds and returns TRUE.
// Actual backend loading is deferred until first query (lazy initialization).
//
// Parameters:
//   hWinHttp - Optional WinHTTP module handle (NULL = will load on demand)
//
// Returns: Always TRUE (initialization cannot fail)
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_Init(HMODULE hWinHttp)
{
    if (hWinHttp) {
        DoH_LoadWinHttpFunctions(hWinHttp);
    }
    DoH_InitConnPool();  // Initialize connection pool
    return TRUE;
}

//---------------------------------------------------------------------------
// DoH_Cleanup
//
// Cleanup DoH module and release all resources.
// Closes WinHTTP session, connection pool, and all critical sections.
// Safe to call even if DoH was never fully initialized.
//
// Thread Safety: Uses interlocked operations for cleanup state checks
// Resources Released:
//   - Connection pool (all cached HINTERNET handles)
//   - WinHTTP session handle
//   - Cache entries
//   - Pending query semaphore
//   - All critical sections (g_DohLock, g_DohCacheLock, g_DohConfigLock)
//---------------------------------------------------------------------------

_FX void DoH_Cleanup(void)
{
    // Close connection pool first (before closing sessions)
    DoH_CloseConnPool();

    if (InterlockedCompareExchange(&g_DohLockValid, 0, 0)) {
        EnterCriticalSection(&g_DohLock);
        
        if (g_hWinHttpSession && __sys_WinHttpCloseHandle) {
            __sys_WinHttpCloseHandle(g_hWinHttpSession);
            g_hWinHttpSession = NULL;
        }
        g_DohBackend = DOH_BACKEND_NONE;
        
        LeaveCriticalSection(&g_DohLock);
        DeleteCriticalSection(&g_DohLock);
        InterlockedExchange(&g_DohLockValid, 0);
    }

    if (InterlockedCompareExchange(&g_DohCacheLockValid, 0, 0)) {
        EnterCriticalSection(&g_DohCacheLock);
        for (int i = 0; i < DOH_CACHE_SIZE; ++i)
            EncDns_CacheInvalidate(&g_DohCache[i]);
        LeaveCriticalSection(&g_DohCacheLock);
        DeleteCriticalSection(&g_DohCacheLock);
        InterlockedExchange(&g_DohCacheLockValid, 0);
    }

    // Clean up pending query resources
    if (InterlockedCompareExchange(&g_DohPendingLockValid, 0, 0)) {
        EnterCriticalSection(&g_DohPendingLock);
        
        // Close all pending query event handles
        for (ULONG i = 0; i < DOH_MAX_PENDING_QUERIES; i++) {
            if (g_DohPendingQueries[i].Event) {
                CloseHandle(g_DohPendingQueries[i].Event);
                g_DohPendingQueries[i].Event = NULL;
            }
            if (g_DohPendingQueries[i].Result) {
                HeapFree(GetProcessHeap(), 0, g_DohPendingQueries[i].Result);
                g_DohPendingQueries[i].Result = NULL;
            }
            g_DohPendingQueries[i].Valid = FALSE;
        }
        
        LeaveCriticalSection(&g_DohPendingLock);
        DeleteCriticalSection(&g_DohPendingLock);
        InterlockedExchange(&g_DohPendingLockValid, 0);
    }
    
    // Close semaphore
    if (g_DohQuerySemaphore) {
        CloseHandle(g_DohQuerySemaphore);
        g_DohQuerySemaphore = NULL;
    }

    if (InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0)) {
        DeleteCriticalSection(&g_DohConfigLock);
        InterlockedExchange(&g_DohConfigLockValid, 0);
    }

    g_DohConfigLineCount = 0;
    g_DohCurrentConfigLine = 0;
    InterlockedExchange(&g_DohConfigured, 0);
    InterlockedExchange(&g_DohInitComplete, 0);
    InterlockedExchange(&g_DohInitStarted, 0);
}

//---------------------------------------------------------------------------
// EncDns_ParseServerConfigTag
//
// Parse repeated Server=<URL> tags using the common tagged-value enumerator.
//---------------------------------------------------------------------------

static BOOLEAN EncDns_ParseServerConfigTag(
    const WCHAR* name, ULONG name_len, const WCHAR* value, ULONG value_len, void* param)
{
    DOH_CONFIG_LINE* config_line = (DOH_CONFIG_LINE*)param;
    if (!config_line || name_len != 6 || _wcsnicmp(name, L"Server", 6) != 0)
        return TRUE;

    if (value_len == 0 || value_len >= ARRAYSIZE(config_line->Servers[0].Url) ||
        config_line->ServerCount >= DOH_MAX_SERVERS_PER_LINE) {
        return TRUE;
    }

    WCHAR url_buf[512];
    wmemcpy(url_buf, value, value_len);
    url_buf[value_len] = L'\0';
    if (EncDns_ParseUrlToServer(url_buf, &config_line->Servers[config_line->ServerCount]))
        config_line->ServerCount++;

    return config_line->ServerCount < DOH_MAX_SERVERS_PER_LINE;
}

//---------------------------------------------------------------------------
// DoH_LoadConfig
//
// Loads EncryptedDnsServer configuration from sandbox settings.
// Requires valid certificate (DNS_HasValidCertificate).
// Returns TRUE if any encrypted DNS servers were configured, FALSE otherwise.
//
// Thread Safety: Uses critical section to protect config structure
// Re-entrancy: Safe to call multiple times (early return if already configured)
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_LoadConfig(void)
{
    WCHAR conf_buf[1024];
    ULONG config_lines_found = 0;
    ULONG highest_level = (ULONG)-1;  // Track highest priority config level
    RTL_OSVERSIONINFOW osvi;

    if (InterlockedCompareExchange(&g_DohConfigured, 0, 0) != 0)
        return TRUE;

    // Check certificate validation - encrypted DNS requires a valid certificate
    extern BOOLEAN DNS_HasValidCertificate;
    if (!DNS_HasValidCertificate) {
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Disabled - no valid certificate");
        }
        return FALSE;
    }

    // Get OS version for WinHTTP/MsQuic backend selection
    // Use RtlGetVersion instead of GetVersionExW to get real OS version (not manifest version)
    // GetVersionExW returns 6.2 on Windows 10 without proper manifest, causing false Windows 7 detection
    typedef NTSTATUS (WINAPI *P_RtlGetVersion)(RTL_OSVERSIONINFOW*);
    P_RtlGetVersion pRtlGetVersion = (P_RtlGetVersion)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    osvi.dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);
    if (pRtlGetVersion && pRtlGetVersion(&osvi) == 0) {
        g_OsMajorVersion = osvi.dwMajorVersion;
        g_OsMinorVersion = osvi.dwMinorVersion;
        g_OsBuildNumber = osvi.dwBuildNumber;
    }

    // Initialize config lock
    if (InterlockedCompareExchange(&g_DohConfigLockValid, 1, 0) == 0) {
        InitializeCriticalSection(&g_DohConfigLock);
        memset(g_DohConfigLines, 0, sizeof(g_DohConfigLines));
    }

    EnterCriticalSection(&g_DohConfigLock);

    // Read EncryptedDnsServer configuration only for the current process
    // Iterate through all config lines
    for (ULONG index = 0; index < DOH_MAX_CONFIG_LINES; ++index) {
        NTSTATUS status = SbieApi_QueryConf(NULL, L"EncryptedDnsServer", index, conf_buf, sizeof(conf_buf) - 16 * sizeof(WCHAR));
        if (!NT_SUCCESS(status))
            break;

        // Check for per-process match
        ULONG level = (ULONG)-1;
        const WCHAR* value = Config_MatchImageAndGetValueTagged(conf_buf, Dll_ImageName, &level);
        if (!value)
            continue;

        if (DNS_DebugFlag) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, 512, L"[EncDns] Config line %d (level=%d): %s", config_lines_found, level, value);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }

        // Servers use repeated Server=<URL> tags.
        DOH_CONFIG_LINE* config_line = &g_DohConfigLines[config_lines_found];
        config_line->ServerCount = 0;
        config_line->CurrentServer = 0;
        config_line->Level = level;  // Store config match level for priority filtering

        SbieDll_EnumTagValues(value, EncDns_ParseServerConfigTag, config_line, L'=', L';');

        if (config_line->ServerCount > 0) {
            // Track highest priority level (lower level number = higher priority)
            if (level < highest_level) {
                highest_level = level;
            }
            config_lines_found++;
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[EncDns] Config line %d has %d server(s) at level %d", 
                    config_lines_found - 1, config_line->ServerCount, level);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
    }

    // Filter to only use highest priority config lines (lowest level number)
    // Example: If nslookup.exe has level=0 config and global level=2, use only level=0.
    ULONG final_count = 0;
    for (ULONG i = 0; i < config_lines_found; i++) {
        if (g_DohConfigLines[i].Level == highest_level) {
            if (i != final_count) {
                // Compact array - move higher priority configs to front
                g_DohConfigLines[final_count] = g_DohConfigLines[i];
            }
            final_count++;
        }
    }

    g_DohConfigLineCount = final_count;
    g_DohCurrentConfigLine = 0;

    if (DNS_DebugFlag && final_count > 0) {
        WCHAR msg[256];
        Sbie_snwprintf(msg, 256, L"[EncDns] Using %d config line(s) at priority level %d", 
            final_count, highest_level);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    LeaveCriticalSection(&g_DohConfigLock);

    if (config_lines_found > 0) {
        InterlockedExchange(&g_DohConfigured, 1);
        
        // Check if bind IP is configured to loopback - remote encrypted DNS will fail
        // Loopback interfaces cannot route to internet DNS servers (like 1.1.1.1)
        // However, local proxies (listening on 0.0.0.0 or 127.0.0.1) will still work
        if (WSA_IsBindIPLoopback()) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, 512, 
                L"[EncDns] WARNING: Sandbox uses loopback BindAdapter/BindAdapterIP (127.x.x.x or ::1). "
                L"Remote encrypted DNS servers (e.g., 1.1.1.1) will fail, but local proxies listening on 127.0.0.1 or 0.0.0.0 will work.");
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        
        return TRUE;
    }

    return FALSE;
}

//---------------------------------------------------------------------------
// DoH_IsEnabled
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_IsEnabled(void)
{
    return InterlockedCompareExchange(&g_DohConfigured, 0, 0) != 0;
}

//---------------------------------------------------------------------------
// DoH_GetServerUrl - Returns first server's URL for compatibility
//---------------------------------------------------------------------------

_FX const WCHAR* DoH_GetServerUrl(void)
{
    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return NULL;

    if (g_DohConfigLineCount > 0 && g_DohConfigLines[0].ServerCount > 0)
        return g_DohConfigLines[0].Servers[0].Url;
    
    return NULL;
}

//---------------------------------------------------------------------------
// DoH_GetServerHostname - Returns first server's hostname for compatibility
//---------------------------------------------------------------------------

_FX const WCHAR* DoH_GetServerHostname(void)
{
    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return NULL;

    if (g_DohConfigLineCount > 0 && g_DohConfigLines[0].ServerCount > 0) {
        const WCHAR* host = g_DohConfigLines[0].Servers[0].Host;
        if (host[0] != L'\0')
            return host;
    }
    
    return NULL;
}

//---------------------------------------------------------------------------
// DoH_IsServerHostname - Check if hostname matches any configured encrypted DNS server
//
// Purpose: Re-entrancy prevention - if user queries a domain and we resolve
// the encrypted DNS server's hostname internally, it would cause infinite loop.
// Solution: Exclude encrypted DNS server hostnames from filtering so they bypass
// the filter and use system DNS instead, preventing recursive queries.
//
// Returns: TRUE if hostname matches any encrypted DNS server (should be excluded from filtering)
//          FALSE otherwise (proceed with normal filtering)
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_IsServerHostname(const WCHAR* hostname)
{
    // Tag used with DNS_ShouldSuppressLogTagged(host, tag) to de-duplicate
    // repeated host checks across layers/threads.
    // "EDNS" = Encrypted DNS (host check: match)
    #define DNS_ENCDNS_LOG_TAG_HOSTCHECK 0x534E4445u /* 'EDNS' */
    // "EDNM" = Encrypted DNS (host check: no match)
    // Uses the queried hostname as key for per-domain suppression.
    #define DNS_ENCDNS_LOG_TAG_HOSTCHECK_NOMATCH 0x4D4E4445u /* 'EDNM' */

    if (!hostname || !*hostname)
        return FALSE;

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return FALSE;

    if (!InterlockedCompareExchange(&g_DohConfigured, 0, 0))
        return FALSE;

    EnterCriticalSection(&g_DohConfigLock);

    // Check all configured servers
    for (ULONG i = 0; i < g_DohConfigLineCount; i++) {
        DOH_CONFIG_LINE* line = &g_DohConfigLines[i];
        for (ULONG s = 0; s < line->ServerCount; s++) {
            if (_wcsicmp(hostname, line->Servers[s].Host) == 0) {
                if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(hostname, DNS_ENCDNS_LOG_TAG_HOSTCHECK)) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[EncDns] Server hostname match: %s", hostname);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                LeaveCriticalSection(&g_DohConfigLock);
                return TRUE;
            }
        }
    }

    // Use hostname as key for per-domain suppression (not a constant key)
    if (DNS_TraceFlag && !DNS_ShouldSuppressLogTagged(hostname, DNS_ENCDNS_LOG_TAG_HOSTCHECK_NOMATCH)) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[EncDns] No server hostname match for: %s (checked %u lines)", hostname, g_DohConfigLineCount);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    LeaveCriticalSection(&g_DohConfigLock);
    return FALSE;
}

//---------------------------------------------------------------------------
// DoH_IsQueryActive - Check if any encrypted DNS query is currently active (re-entrancy detection)
//
// Returns: TRUE if an encrypted DNS query is active (either on current thread or globally)
//          FALSE if safe to start new query
//
// Checks both:
//   1. Per-thread TLS flag (dns_in_doh_query): Detects same-thread recursion
//   2. Global counter (g_DohActiveQueries): Detects cross-thread recursion from WinHTTP internal threads
//
// If TRUE, caller should skip encrypted DNS and fall back to system DNS to prevent loops
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_IsQueryActive(void)
{
    // Check both TLS flag and global counter
    if (EncDns_GetInQuery())
        return TRUE;
    // Use != 0 instead of > 0 to avoid issues if counter wraps to negative
    if (InterlockedCompareExchange(&g_DohActiveQueries, 0, 0) != 0)
        return TRUE;
    return FALSE;
}

static BOOLEAN EncDns_SameEndpoint(const DOH_SERVER* a, const DOH_SERVER* b)
{
    if (a->Port != b->Port || wcscmp(a->Path, b->Path))
        return FALSE;
    if (!_wcsicmp(a->Host, b->Host))
        return TRUE;

    // Compressed and expanded IPv6 literals can name the same resolver.
    IP_ADDRESS left = {0}, right = {0};
    USHORT leftType, rightType;
    return NetFw_ParseIpLiteral(a->Host, &left, &leftType) &&
        NetFw_ParseIpLiteral(b->Host, &right, &rightType) &&
        leftType == rightType && !memcmp(left.Data, right.Data, sizeof(left.Data));
}

//---------------------------------------------------------------------------
// EncDns_SelectServer - Select a server using round-robin with failure awareness
//---------------------------------------------------------------------------

static DOH_SERVER* EncDns_SelectServer(ULONGLONG now, ENCDNS_VISITED* visited)
{
    ULONG start_line, start_server;
    ULONG attempts = 0;
    ULONG max_attempts;

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return NULL;

    if (g_DohConfigLineCount == 0)
        return NULL;

    EnterCriticalSection(&g_DohConfigLock);

    start_line = g_DohCurrentConfigLine;
    
    // Calculate maximum attempts (total servers across all lines)
    max_attempts = 0;
    for (ULONG i = 0; i < g_DohConfigLineCount; i++) {
        max_attempts += g_DohConfigLines[i].ServerCount;
    }

    // Try to find a working server
    while (attempts < max_attempts) {
        ULONG current_line_idx = g_DohCurrentConfigLine;
        DOH_CONFIG_LINE* line = &g_DohConfigLines[current_line_idx];
        
        if (line->ServerCount > 0) {
            start_server = line->CurrentServer;
            
            // Try servers in this line
            for (ULONG s = 0; s < line->ServerCount; s++) {
                ULONG server_idx = (start_server + s) % line->ServerCount;
                DOH_SERVER* server = &line->Servers[server_idx];
                // Round-robin cursors are shared, but retries belong to this lookup.
                if (visited->tried[current_line_idx][server_idx]) {
                    attempts++;
                    continue;
                }
                if (server->FailedUntil == 0 || now >= server->FailedUntil) {
                    visited->tried[current_line_idx][server_idx] = TRUE;
                    // Update within-line round-robin counter
                    line->CurrentServer = (server_idx + 1) % line->ServerCount;
                    // Advance to next config line for next query (round-robin across lines)
                    g_DohCurrentConfigLine = (current_line_idx + 1) % g_DohConfigLineCount;
                    LeaveCriticalSection(&g_DohConfigLock);
                    return server;
                }
                attempts++;
            }
        }
        
        // No available server in this line, try next line
        current_line_idx = (current_line_idx + 1) % g_DohConfigLineCount;
        
        // Avoid infinite loop if we've checked all lines
        if (current_line_idx == start_line && attempts > 0)
            break;
            
        // Update the line pointer for next iteration
        g_DohCurrentConfigLine = current_line_idx;
    }

    // Keep the cooldown fallback for ordinary failures only.
    if (!visited->refused && g_DohConfigLines[0].ServerCount > 0 && !visited->tried[0][0]) {
        visited->tried[0][0] = TRUE;
        LeaveCriticalSection(&g_DohConfigLock);
        return &g_DohConfigLines[0].Servers[0];
    }

    LeaveCriticalSection(&g_DohConfigLock);
    return NULL;
}

//---------------------------------------------------------------------------
// DoH_MarkServerFailed - Mark a server as failed for cooldown period
//---------------------------------------------------------------------------

_FX void DoH_MarkServerFailed(void* pServer, ULONGLONG now)
{
    DOH_SERVER* server = (DOH_SERVER*)pServer;
    if (!server)
        return;

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohConfigLock);
    
    server->FailedUntil = now + DOH_SERVER_FAIL_COOLDOWN;
    
    if (DNS_TraceFlag && !DNS_ShouldSuppressLogTagged(server->Host, DNS_ENCDNS_LOG_TAG)) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[DoH] Server %s marked failed, retry after %d seconds",
            server->Host, DOH_SERVER_FAIL_COOLDOWN / 1000);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    // Move to next server in this config line
    for (ULONG i = 0; i < g_DohConfigLineCount; i++) {
        DOH_CONFIG_LINE* line = &g_DohConfigLines[i];
        for (ULONG s = 0; s < line->ServerCount; s++) {
            if (&line->Servers[s] == server && line->ServerCount > 1) {
                line->CurrentServer = (s + 1) % line->ServerCount;
                break;
            }
        }
    }

    LeaveCriticalSection(&g_DohConfigLock);
}

//---------------------------------------------------------------------------
// DoH_MarkHttp3Failed - Apply incremental backoff for HTTP/3 failures
//
// When HTTP/3 (QUIC) fails, we apply incremental backoff to avoid constantly
// retrying HTTP/3 which can delay browsing. Backoff periods:
//   1st failure: 30 seconds
//   2nd failure: 60 seconds  
//   3rd failure: 120 seconds
//   4th+ failure: 300 seconds (5 minutes max)
//
// This allows occasional retry in case network conditions change (e.g., 
// firewall rules updated, different network, etc.)
//---------------------------------------------------------------------------

static void DoH_MarkHttp3Failed(DOH_SERVER* server, ULONGLONG now)
{
    if (!server || server->Http3Mode != -1)
        return;

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohConfigLock);
    
    // Increment fail count and calculate backoff
    server->Http3FailCount++;
    
    ULONG backoff_seconds;
    switch (server->Http3FailCount) {
        case 1:  backoff_seconds = 30;  break;   // 30 seconds
        case 2:  backoff_seconds = 60;  break;   // 1 minute
        case 3:  backoff_seconds = 120; break;   // 2 minutes
        default: backoff_seconds = 300; break;   // 5 minutes max
    }
    
    server->Http3FallbackUntil = now + (backoff_seconds * 1000);
    
    if (DNS_TraceFlag) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[DoH] HTTP/3 failed for %s (attempt %d), falling back to HTTP/2 for %d seconds",
            server->Host, server->Http3FailCount, backoff_seconds);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    LeaveCriticalSection(&g_DohConfigLock);
}

//---------------------------------------------------------------------------
// DoH_ResetHttp3Failures - Reset HTTP/3 backoff on successful connection
//---------------------------------------------------------------------------

static void DoH_ResetHttp3Failures(DOH_SERVER* server)
{
    if (!server || server->Http3Mode != -1)
        return;

    if (server->Http3FailCount == 0 && server->Http3FallbackUntil == 0)
        return;  // Already reset, no need to lock

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohConfigLock);
    
    if (server->Http3FailCount > 0 || server->Http3FallbackUntil > 0) {
        server->Http3FailCount = 0;
        server->Http3FallbackUntil = 0;
        
        if (DNS_DebugFlag) {
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[DoH] HTTP/3 backoff reset for %s", server->Host);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
    }

    LeaveCriticalSection(&g_DohConfigLock);
}

// Age only the caller's copy. The cache lifetime can differ from the wire TTL.
static void EncDns_AgeResult(DOH_RESULT* result, ULONG elapsed)
{
    if (!elapsed)
        return;

    result->TTL = result->TTL > elapsed ? result->TTL - elapsed : 0;
    BYTE* packet = result->RawResponse;
    int length = (int)result->RawResponseLen;
    if (length < (int)sizeof(DNS_WIRE_HEADER))
        return;

    const DNS_WIRE_HEADER* header = (const DNS_WIRE_HEADER*)packet;
    int offset = sizeof(*header);
    int questions = _ntohs(header->Questions);
    int records = _ntohs(header->AnswerRRs) + _ntohs(header->AuthorityRRs) + _ntohs(header->AdditionalRRs);
    for (int i = 0; i < questions; ++i) {
        if (!DNS_WireSkipName(packet, length, &offset) || offset + 4 > length)
            return;
        offset += 4;
    }

    for (int i = 0; i < records; ++i) {
        USHORT type, size;
        ULONG ttl;
        if (!DNS_WireSkipName(packet, length, &offset) ||
            !DNS_WireReadU16(packet, length, offset, &type) ||
            !DNS_WireReadU32(packet, length, offset + 4, &ttl) ||
            !DNS_WireReadU16(packet, length, offset + 8, &size) ||
            offset + 10 + size > length)
            return;

        // OPT uses this field for the extended RCODE, version and flags.
        if (type != DNS_TYPE_OPT) {
            ULONG remaining = _htonl(ttl > elapsed ? ttl - elapsed : 0);
            memcpy(packet + offset + 4, &remaining, sizeof(remaining));
        }
        offset += 10 + size;
    }
}

//---------------------------------------------------------------------------
// EncDns_CacheLookup
//---------------------------------------------------------------------------

static BOOLEAN EncDns_CacheLookup(const WCHAR* domain, USHORT qtype, ULONG queryKey, BOOLEAN logMiss, DOH_RESULT* pResult)
{
    ULONGLONG now;
    int i;

    if (!InterlockedCompareExchange(&g_DohCacheLockValid, 0, 0))
        return FALSE;

    EnterCriticalSection(&g_DohCacheLock);
    now = GetTickCount64();

    for (i = 0; i < DOH_CACHE_SIZE; i++) {
        if (g_DohCache[i].valid &&
            g_DohCache[i].qtype == qtype && g_DohCache[i].queryKey == queryKey &&
            _wcsicmp(g_DohCache[i].domain, domain) == 0) {
            
            if (now < g_DohCache[i].expiry) {
                const DOH_CACHE_ENTRY* entry = &g_DohCache[i];
                BOOLEAN is_failure = entry->is_failure;
                ULONG elapsed = (ULONG)((now - entry->storedAt) / 1000ULL);
                memcpy(pResult, entry->resultFields, sizeof(entry->resultFields));
                pResult->RawResponseLen = entry->rawResponseLen;
                if (entry->rawResponseLen)
                    memcpy(pResult->RawResponse, entry->rawResponse, entry->rawResponseLen);
                LeaveCriticalSection(&g_DohCacheLock);
                EncDns_AgeResult(pResult, elapsed);
                
                if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_ENCDNS_LOG_TAG)) {
                    WCHAR msg[512];
                    if (!is_failure && pResult->ProtocolUsed != ENCRYPTED_DNS_MODE_AUTO) {
                        Sbie_snwprintf(msg, 512, L"[EncDns] Cache HIT: %s (Type: %s, used=%s)",
                            domain, DNS_GetTypeName(qtype), EncryptedDns_GetModeName(pResult->ProtocolUsed));
                    } else {
                        Sbie_snwprintf(msg, 512, L"[EncDns] Cache HIT: %s (Type: %s)", domain, DNS_GetTypeName(qtype));
                    }
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                return TRUE;
            } else {
                EncDns_CacheInvalidate(&g_DohCache[i]);
            }
        }
    }

    LeaveCriticalSection(&g_DohCacheLock);

    if (logMiss && DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_ENCDNS_LOG_TAG)) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[EncDns] Cache MISS: %s (Type: %s)", domain, DNS_GetTypeName(qtype));
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    return FALSE;
}

//---------------------------------------------------------------------------
// DoH_BuildDnsQuery
//
// Builds a DNS query in wire format (RFC 1035).
// Creates binary DNS packet: 12-byte header + question section.
//
// Parameters:
//   domain      - Domain name to query (e.g., L"www.google.com")
//   qtype       - Query type (1=A, 28=AAAA)
//   buffer      - Output buffer for DNS query packet
//   bufferSize  - Size of output buffer
//   queryLen    - [OUT] Length of generated query
//
// Returns: TRUE on success, FALSE on error
//---------------------------------------------------------------------------

static BOOLEAN DoH_BuildDnsQuery(
    const WCHAR* domain,
    USHORT qtype,
    BYTE* buffer,
    int bufferSize,
    BOOLEAN do_flag,
    BOOLEAN use_query_flags,
    USHORT query_flags,
    USHORT edns_payload_size,
    int* queryLen)
{
    BOOLEAN include_edns;
    USHORT header_flags;
    int length;

    if (!domain || !buffer || !queryLen || bufferSize < 512)
        return FALSE;

    *queryLen = 0;

    // Flags: Standard query with recursion desired
    // Preserve RD/CD bits if provided by the caller.
    header_flags = DNS_FLAG_RD;
    if (use_query_flags) {
        header_flags = (USHORT)(query_flags & (DNS_FLAG_RD | DNS_FLAG_CD));
    }
    include_edns = (do_flag || edns_payload_size > 0);
    length = DNS_WireBuildQuery(
        domain,
        qtype,
        (USHORT)Dll_rand(),
        header_flags,
        include_edns,
        edns_payload_size,
        do_flag ? DNS_EDNS_FLAG_DO : 0,
        FALSE,
        buffer,
        bufferSize);
    if (length <= 0)
        return FALSE;
    *queryLen = length;

    if (DNS_DebugFlag) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[EncDns] Built DNS query: %s (Type: %s, Length: %d bytes)",
            domain, DNS_GetTypeName(qtype), *queryLen);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// EncDns_CacheStore
//---------------------------------------------------------------------------

static void EncDns_CacheStore(const WCHAR* domain, USHORT qtype, ULONG queryKey, const DOH_RESULT* pResult, BOOLEAN is_failure, BOOLEAN is_bind_failure, BOOLEAN negative)
{
    ULONGLONG now;
    ULONGLONG ttl_ms;
    int i;
    int oldest_idx = 0;
    ULONGLONG oldest_expiry = (ULONGLONG)-1;
    BOOLEAN found_empty = FALSE;

    if (!InterlockedCompareExchange(&g_DohCacheLockValid, 0, 0))
        return;

    if (negative && !pResult->TTL)
        return;

    // Prepare the new packet before replacing a usable entry. Allocation
    // failure skips caching without changing the caller's resolution result.
    DWORD length = pResult->RawResponseLen;
    if (length > sizeof(pResult->RawResponse))
        return;
    BYTE* packet = NULL;
    if (length) {
        packet = (BYTE*)HeapAlloc(GetProcessHeap(), 0, length);
        if (!packet)
            return;
        memcpy(packet, pResult->RawResponse, length);
    }

    now = GetTickCount64();

    EnterCriticalSection(&g_DohCacheLock);

    // Prefer an empty or expired entry, then the earliest expiry.
    for (i = 0; i < DOH_CACHE_SIZE; i++) {
        if (!g_DohCache[i].valid) {
            oldest_idx = i;
            found_empty = TRUE;
            break;
        }
        // Prefer expired entries over valid ones
        if (now >= g_DohCache[i].expiry) {
            if (!found_empty || g_DohCache[i].expiry < oldest_expiry) {
                oldest_expiry = g_DohCache[i].expiry;
                oldest_idx = i;
                found_empty = TRUE;  // Mark as found to avoid checking valid entries
            }
        }
    }

    // All entries are live.
    if (!found_empty) {
        oldest_expiry = (ULONGLONG)-1;
        for (i = 0; i < DOH_CACHE_SIZE; i++) {
            if (g_DohCache[i].expiry < oldest_expiry) {
                oldest_expiry = g_DohCache[i].expiry;
                oldest_idx = i;
            }
        }
    }

    DOH_CACHE_ENTRY* entry = &g_DohCache[oldest_idx];
    EncDns_CacheInvalidate(entry);
    wcsncpy(entry->domain, domain, ARRAYSIZE(entry->domain) - 1);
    entry->domain[ARRAYSIZE(entry->domain) - 1] = L'\0';
    entry->qtype = qtype;
    entry->queryKey = queryKey;
    ttl_ms = (ULONGLONG)pResult->TTL * 1000ULL;
    if (!negative && ttl_ms < 5000ULL) // Keep the existing positive-answer floor.
        ttl_ms = 5000ULL;
    if (ttl_ms > (ULONGLONG)604800000ULL) // 7 days safety cap
        ttl_ms = (ULONGLONG)604800000ULL;
    entry->storedAt = now;
    entry->expiry = now + ttl_ms;
    memcpy(entry->resultFields, pResult, sizeof(entry->resultFields));
    entry->rawResponse = packet;
    entry->rawResponseLen = length;
    entry->is_failure = is_failure;
    entry->is_bind_failure = is_bind_failure;
    entry->valid = TRUE;

    LeaveCriticalSection(&g_DohCacheLock);

    if (DNS_DebugFlag) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[EncDns] Cached: %s (Type: %s, TTL: %lu, effective: %llu ms)",
            domain, DNS_GetTypeName(qtype), pResult->TTL, ttl_ms);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }
}

static void EncDns_CachePurgeFailures(BOOLEAN only_bind_failures)
{
    if (!InterlockedCompareExchange(&g_DohCacheLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohCacheLock);
    for (int i = 0; i < DOH_CACHE_SIZE; i++) {
        if (!g_DohCache[i].valid)
            continue;
        if (!g_DohCache[i].is_failure)
            continue;
        if (only_bind_failures && !g_DohCache[i].is_bind_failure)
            continue;
        EncDns_CacheInvalidate(&g_DohCache[i]);
    }
    LeaveCriticalSection(&g_DohCacheLock);
}

static void EncDns_ResetAllServerFailures(void)
{
    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return;

    EnterCriticalSection(&g_DohConfigLock);
    for (ULONG line = 0; line < g_DohConfigLineCount; line++) {
        DOH_CONFIG_LINE* cfg = &g_DohConfigLines[line];
        for (ULONG s = 0; s < cfg->ServerCount; s++) {
            DOH_SERVER* server = &cfg->Servers[s];
            server->FailedUntil = 0;
            server->Http3FallbackUntil = 0;
            server->Http3FailCount = 0;
            for (int i = 0; i < 5; i++) {
                server->AutoBackoff[i].BackoffUntil = 0;
                server->AutoBackoff[i].FailCount = 0;
                server->AutoBackoff[i].Generation++;
            }
        }
    }
    LeaveCriticalSection(&g_DohConfigLock);
}

// Detect BindAdapter/BindAdapterIP down->up transitions and repair sticky state.
static void EncDns_CheckBindAdapterRecovery(void)
{
    static volatile LONG s_inited = 0;
    static BOOLEAN s_lastValid = TRUE;

    if (!WSA_IsBindIPEnabled())
        return;

    BOOLEAN nowValid = WSA_IsBindIPValid();
    if (InterlockedCompareExchange(&s_inited, 1, 0) == 0) {
        s_lastValid = nowValid;
        return;
    }

    if (!s_lastValid && nowValid) {
        EncDns_CachePurgeFailures(FALSE);
        EncDns_ResetAllServerFailures();
        if (DNS_TraceFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS,
                L"[EncDns] BindAdapter/BindAdapterIP is UP again - cleared failed-query cache and reset server fail/backoff state");
        }
    }

    s_lastValid = nowValid;
}

//---------------------------------------------------------------------------
// DoH_IsIPAddress
//
// Detects if a hostname is an IP address (IPv4 or IPv6).
// IPv6: Checks for bracket notation [address]
// IPv4: Validates structure (digits and exactly 3 dots)
//
// Returns: TRUE if hostname appears to be an IP address, FALSE otherwise
//---------------------------------------------------------------------------

static BOOLEAN DoH_IsIPAddress(const WCHAR* hostname)
{
    const WCHAR* p;
    int dotCount;
    
    if (!hostname || !hostname[0])
        return FALSE;
    
    // Check for IPv6 in brackets
    if (hostname[0] == L'[') {
        p = hostname;
        while (*p && *p != L']') p++;
        return *p == L']';
    }
    
    // Check if entire string consists only of digits and dots
    // (basic IPv4 detection - will have false positives like "1.2.3" but catches most cases)
    p = hostname;
    dotCount = 0;
    
    while (*p) {
        if (*p == L'.') {
            dotCount++;
        }
        else if (*p < L'0' || *p > L'9') {
            return FALSE; // Non-digit, non-dot character found
        }
        p++;
    }
    
    // Must have exactly 3 dots for IPv4 (e.g., 1.1.1.1)
    return dotCount == 3;
}

//---------------------------------------------------------------------------
// DoH_SelectProtocolMode
//
// Determines protocol selection (HTTP/2 vs HTTP/3) based on server config,
// OS capabilities, and backoff state.
//
// Parameters:
//   server - DoH server configuration
//   now    - Current tick count (for backoff checking)
//   result - [OUT] Protocol selection result
//
// Returns: TRUE if protocol selection succeeded, FALSE if HTTP/3 required but unavailable
//---------------------------------------------------------------------------

static BOOLEAN DoH_SelectProtocolMode(DOH_SERVER* server, CHAR http3Mode, ULONGLONG now, DOH_PROTOCOL_SELECTION* result)
{
    if (!result)
        return FALSE;

    // Advanced protocol controls via WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL exist on Win10 1607+ (build 14393).
    result->CanUseEnableProtocol = (Dll_OsBuild >= 14393 && __sys_WinHttpSetOption && g_hWinHttpSession);
    result->CanUseHttp3 = (Dll_OsBuild >= 26100 && result->CanUseEnableProtocol);

    // Default to HTTP/2
    result->ProtocolMask = WINHTTP_PROTOCOL_FLAG_HTTP2;
    result->Http3Enabled = FALSE;
    result->DecisionReason = L"http2";

    if (http3Mode == 1) {
        // HTTP/3 only: do not allow HTTP/2 fallback
        if (!result->CanUseHttp3) {
            if (DNS_TraceFlag) {
                WCHAR msg[256];
                const WCHAR* modeName = EncryptedDns_GetModeName(server->ProtocolMode);
                Sbie_snwprintf(msg, 256, L"[EncDns] mode=%s requires HTTP/3 for %s:%d, but HTTP/3 not supported on this OS/build",
                    modeName, server->Host, server->Port);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            return FALSE;
        }
        result->ProtocolMask = WINHTTP_PROTOCOL_FLAG_HTTP3;
        result->Http3Enabled = TRUE;
        result->DecisionReason = L"http3-only";
    } else if (http3Mode == -1) {
        // Auto: prefer HTTP/3, but respect backoff cooldown
        if (result->CanUseHttp3 && (server->Http3FallbackUntil == 0 || now >= server->Http3FallbackUntil)) {
            result->ProtocolMask = (WINHTTP_PROTOCOL_FLAG_HTTP2 | WINHTTP_PROTOCOL_FLAG_HTTP3);
            result->Http3Enabled = TRUE;
            result->DecisionReason = L"auto";
        } else {
            result->ProtocolMask = WINHTTP_PROTOCOL_FLAG_HTTP2;
            result->Http3Enabled = FALSE;
            result->DecisionReason = (server->Http3FallbackUntil > 0 && now < server->Http3FallbackUntil) ? L"auto-cooldown" : L"auto-no-http3";
        }
    } else {
        // Default: HTTP/2 only
        if (result->CanUseEnableProtocol) {
            result->ProtocolMask = WINHTTP_PROTOCOL_FLAG_HTTP2;
            result->Http3Enabled = FALSE;
            result->DecisionReason = L"http2";
        } else {
            // WinHTTP advanced protocol selection is unavailable; fall back to legacy HTTP (1.1 and prior).
            result->ProtocolMask = 0;
            result->Http3Enabled = FALSE;
            result->DecisionReason = L"http11";
        }
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// Helpers: readable protocol strings for logging
//---------------------------------------------------------------------------

static const WCHAR* DoH_GetHttpProtocolString(DWORD protoFlags)
{
    if ((protoFlags & WINHTTP_PROTOCOL_FLAG_HTTP3) != 0)
        return L"HTTP/3";
    if ((protoFlags & WINHTTP_PROTOCOL_FLAG_HTTP2) != 0)
        return L"HTTP/2";
    if (protoFlags == 0)
        return L"HTTP/1.1";
    return L"HTTP";
}

static const WCHAR* DoH_GetHttpProtocolMaskString(DWORD protoMask)
{
    if (protoMask == (WINHTTP_PROTOCOL_FLAG_HTTP2 | WINHTTP_PROTOCOL_FLAG_HTTP3))
        return L"HTTP/2+HTTP/3";
    return DoH_GetHttpProtocolString(protoMask);
}

//---------------------------------------------------------------------------
// Helpers: map WinHTTP protocol used flags to Encrypted DNS mode
//---------------------------------------------------------------------------

static ENCRYPTED_DNS_MODE EncDns_MapWinHttpProtoUsedToMode(DWORD protoUsed)
{
    if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP3) != 0)
        return ENCRYPTED_DNS_MODE_DOH3;
    if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP2) != 0)
        return ENCRYPTED_DNS_MODE_DOH2;
    return ENCRYPTED_DNS_MODE_DOH;
}

//---------------------------------------------------------------------------
// DoH_ConfigureSecurityOptions
//
// Configures WinHTTP security options including certificate validation,
// OCSP revocation checking, and timeouts.
//
// Parameters:
//   hRequest - WinHTTP request handle
//   server   - DoH server configuration
//---------------------------------------------------------------------------

static void DoH_ConfigureSecurityOptions(HINTERNET hRequest, DOH_SERVER* server)
{
    if (!__sys_WinHttpSetOption || !hRequest)
        return;

    DWORD security_flags = 0;
    
    // If using self-signed certificate (httpx://), disable certificate validation
    if (server->SelfSigned) {
        security_flags |= SECURITY_FLAG_IGNORE_UNKNOWN_CA | 
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID | 
                         SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    }
    
    // Windows 7 (6.1) and earlier don't correctly validate certificate CN for IP addresses
    // Ignore CN validation when connecting to IP-based DoH servers on Windows 7/Vista only
    if (g_OsMajorVersion > 0 && g_OsMajorVersion <= 6 && DoH_IsIPAddress(server->Host)) {
        security_flags |= SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
        if (DNS_DebugFlag) {
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[DoH] Windows %d: Ignoring certificate CN for IP address", g_OsMajorVersion);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
    }
    
    if (security_flags != 0) {
        if (!__sys_WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &security_flags, sizeof(security_flags))) {
            if (DNS_TraceFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Warning: Failed to set WinHTTP security flags");
            }
        }
    }
    
    // Control OCSP revocation checking
    // WinHTTP doesn't check revocation by default, so we only need to enable it explicitly if requested
    if (!server->DisableOCSP) {
        // Enable SSL revocation checking (only when ocsp=1)
        DWORD enable_revocation = WINHTTP_ENABLE_SSL_REVOCATION;
        if (!__sys_WinHttpSetOption(hRequest, WINHTTP_OPTION_ENABLE_FEATURE, &enable_revocation, sizeof(enable_revocation))) {
            if (DNS_DebugFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Warning: Failed to enable WinHTTP SSL revocation checking");
            }
        }
    }

    // Set HTTP timeouts to prevent indefinite blocking (5 seconds for DNS queries)
    if (__sys_WinHttpSetTimeouts) {
        // WinHttpSetTimeouts(hRequest, resolve, connect, send, receive) - all in milliseconds
        if (!__sys_WinHttpSetTimeouts(hRequest, 
                DOH_HTTP_TIMEOUT_MS,  // DNS name resolution timeout
                DOH_HTTP_TIMEOUT_MS,  // Connection timeout
                DOH_HTTP_TIMEOUT_MS,  // Send timeout
                DOH_HTTP_TIMEOUT_MS)) // Receive timeout
        {
            if (DNS_DebugFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Warning: Failed to set WinHTTP timeouts");
            }
        }
    }
}

//---------------------------------------------------------------------------
// DoH_ValidateProtocolUsed
//
// Validates that the correct HTTP protocol was used and handles fallback
// detection for HTTP/3 auto mode.
//
// Parameters:
//   hRequest   - WinHTTP request handle
//   server     - DoH server configuration
//   proto      - Protocol selection used for this request
//   result     - [IN/OUT] Request result (may be set to FALSE on validation failure)
//   bytes_read - [IN/OUT] Bytes read (may be reset to 0 on validation failure)
//   now        - Current tick count for backoff tracking
//---------------------------------------------------------------------------

static void DoH_ValidateProtocolUsed(HINTERNET hRequest, DOH_SERVER* server, CHAR http3Mode,
    DOH_PROTOCOL_SELECTION* proto, BOOLEAN* result, DWORD* bytes_read, ULONGLONG now, DWORD* proto_used_out)
{
    if (!hRequest || !__sys_WinHttpQueryOption || !server || !proto || !result || !bytes_read)
        return;

    DWORD protoUsed = 0xFFFFFFFF;
    DWORD protoUsedSize = sizeof(protoUsed);

    if (!__sys_WinHttpQueryOption(hRequest, WINHTTP_OPTION_HTTP_PROTOCOL_USED, &protoUsed, &protoUsedSize)) {
        if (DNS_DebugFlag) {
            DWORD lastError = GetLastError();
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[DoH] WinHttpQueryOption(WINHTTP_OPTION_HTTP_PROTOCOL_USED) failed (err=%lu)", lastError);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        return;
    }

    if (proto_used_out)
        *proto_used_out = protoUsed;

    // Auto mode: detect silent fallback from HTTP/3 to HTTP/2
    if (*result && http3Mode == -1 && proto->Http3Enabled) {
        if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP3) != 0) {
            if (DNS_TraceFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[DoH] HTTP protocol used for %s:%d: HTTP/3", server->Host, server->Port);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            DoH_ResetHttp3Failures(server);
        } else if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP2) != 0) {
            if (DNS_TraceFlag) {
                WCHAR msg[384];
                Sbie_snwprintf(msg, 384, L"[DoH] HTTP/3 failed (silent fallback) for %s:%d -> used HTTP/2 (likely UDP/443 blocked)",
                    server->Host, server->Port);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            DoH_MarkHttp3Failed(server, now);
        } else {
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[DoH] HTTP protocol used for %s:%d: 0x%lx", server->Host, server->Port, protoUsed);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
    }

    // DoH3-only mode: treat HTTP/2/1.1 fallback as failure
    if (*result && server->ProtocolMode == ENCRYPTED_DNS_MODE_DOH3 && http3Mode == 1) {
        if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP3) == 0) {
            if (DNS_TraceFlag) {
                WCHAR msg[384];
                const WCHAR* modeName = EncryptedDns_GetModeName(server->ProtocolMode);
                const WCHAR* usedProtoStr = DoH_GetHttpProtocolString(protoUsed);
                if (protoUsed == 0) {
                    Sbie_snwprintf(msg, 384, L"[EncDns] mode=%s requires HTTP/3 for %s:%d, but %s was used (proto=0x0 -> likely HTTP/1.1 over TLS/TCP or proxy); treating as failure",
                        modeName, server->Host, server->Port, usedProtoStr);
                } else {
                    Sbie_snwprintf(msg, 384, L"[EncDns] mode=%s requires HTTP/3 for %s:%d, but %s was used (proto=0x%lx); treating as failure",
                        modeName, server->Host, server->Port, usedProtoStr, protoUsed);
                }
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }

            DoH_LogWinHttpProxyInfo(hRequest, L"request");
            DoH_LogWinHttpProxyInfo(g_hWinHttpSession, L"session");

            *result = FALSE;
            *bytes_read = 0;
        }
    }

    // DoH2-only mode: treat HTTP/1.1 fallback as failure
    // Note: DoH (non-2) allows HTTP/1.1, so we must not fail those.
    if (*result && server->ProtocolMode == ENCRYPTED_DNS_MODE_DOH2 && http3Mode == 0 && proto->ProtocolMask == WINHTTP_PROTOCOL_FLAG_HTTP2) {
        if ((protoUsed & WINHTTP_PROTOCOL_FLAG_HTTP2) == 0) {
            if (DNS_TraceFlag) {
                WCHAR msg[384];
                const WCHAR* modeName = EncryptedDns_GetModeName(server->ProtocolMode);
                const WCHAR* usedProtoStr = DoH_GetHttpProtocolString(protoUsed);
                if (protoUsed == 0) {
                    Sbie_snwprintf(msg, 384, L"[EncDns] mode=%s requires HTTP/2 for %s:%d, but %s was used (proto=0x0 -> likely HTTP/1.1 over TLS/TCP or proxy); treating as failure",
                        modeName, server->Host, server->Port, usedProtoStr);
                } else {
                    Sbie_snwprintf(msg, 384, L"[EncDns] mode=%s requires HTTP/2 for %s:%d, but %s was used (proto=0x%lx); treating as failure",
                        modeName, server->Host, server->Port, usedProtoStr, protoUsed);
                }
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }

            DoH_LogWinHttpProxyInfo(hRequest, L"request");
            DoH_LogWinHttpProxyInfo(g_hWinHttpSession, L"session");

            *result = FALSE;
            *bytes_read = 0;
        }
    }
}

static void DoH_ReadDiagnosticHeader(HINTERNET request, DWORD header, WCHAR* text, DWORD capacity)
{
    DWORD bytes = capacity * sizeof(WCHAR);
    if (!__sys_WinHttpQueryHeaders(request, header, WINHTTP_HEADER_NAME_BY_INDEX,
            text, &bytes, WINHTTP_NO_HEADER_INDEX)) {
        text[0] = L'\0';
        return;
    }
    text[capacity - 1] = L'\0';
    // Keep server-supplied text on a single monitor line.
    for (WCHAR* p = text; *p; ++p) {
        if (*p < L' ' || *p == 0x7f)
            *p = L' ';
    }
}

static void DoH_LogHttpError(HINTERNET request, const DOH_SERVER* server,
    const WCHAR* domain, USHORT qtype, DWORD status)
{
    DWORD savedError = GetLastError();
    WCHAR reason[96], retry[96], version[32], msg[1024];
    DoH_ReadDiagnosticHeader(request, WINHTTP_QUERY_STATUS_TEXT, reason, ARRAYSIZE(reason));
    DoH_ReadDiagnosticHeader(request, WINHTTP_QUERY_RETRY_AFTER, retry, ARRAYSIZE(retry));
    DWORD protocol = 0, size = sizeof(protocol);
    const WCHAR* used = NULL;
    if (__sys_WinHttpQueryOption && __sys_WinHttpQueryOption(request,
            WINHTTP_OPTION_HTTP_PROTOCOL_USED, &protocol, &size)) {
        if (protocol & WINHTTP_PROTOCOL_FLAG_HTTP3) used = L"HTTP/3";
        else if (protocol & WINHTTP_PROTOCOL_FLAG_HTTP2) used = L"HTTP/2";
    }
    if (!used) {
        DoH_ReadDiagnosticHeader(request, WINHTTP_QUERY_VERSION, version, ARRAYSIZE(version));
        used = version[0] ? version : L"unknown";
    }
    Sbie_snwprintf(msg, ARRAYSIZE(msg),
        L"[DoH] HTTP status=%lu, protocol=%s, Retry-After=%s, reason=%s, server=%s:%u, query=%s (%s/%u)",
        status, used, retry[0] ? retry : L"unavailable", reason[0] ? reason : L"unavailable",
        server->Host, server->Port, domain, DNS_GetTypeName(qtype), qtype);
    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    SetLastError(savedError);
}
//---------------------------------------------------------------------------
// DoH_HttpRequest_WinHttp
//
// Sends DNS query using WinHTTP with DNS wire format (RFC 8484 Section 4.1).
// Uses POST method with Content-Type: application/dns-message.
//
// Parameters:
//   server       - DoH server configuration
//   domain       - Domain name to query
//   qtype        - Query type (1=A, 28=AAAA)
//   response     - [OUT] Buffer for binary DNS response
//   response_size- Size of response buffer
//   bytes_read   - [OUT] Number of bytes read
//
// Returns: TRUE on success (HTTP 200 with valid response), FALSE on error
//---------------------------------------------------------------------------

static BOOLEAN DoH_HttpRequest_WinHttp(DOH_SERVER* server, CHAR http3Mode, const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ENCDNS_ATTEMPT* attempt)
{
    HINTERNET hConnect = NULL;
    HINTERNET hRequest = NULL;
    DWORD status_code = 0;
    DWORD status_size = sizeof(DWORD);
    BOOLEAN result = FALSE;
    BYTE query_buffer[512];
    int query_len = 0;
    DWORD total_read = 0;
    DWORD chunk_read = 0;
    BOOLEAN isPooled = FALSE;
    DWORD protoUsed = 0;

    *bytes_read = 0;

    if (protocol_used_out)
        *protocol_used_out = ENCRYPTED_DNS_MODE_AUTO;

    if (!server || !DoH_HasWinHttpFunctions())
        return FALSE;

    // Build DNS query in wire format
    {
        USHORT query_flags = DNS_FLAG_RD;
        USHORT edns_payload = 0;
        BOOLEAN use_query_flags = FALSE;

        if (options) {
            query_flags = options->DnsFlags;
            edns_payload = options->EdnsPayloadSize;
            use_query_flags = options->UseDnsFlags;
        }

        if (!DoH_BuildDnsQuery(domain, qtype, query_buffer, sizeof(query_buffer),
                               dnssec_ok, use_query_flags, query_flags, edns_payload, &query_len)) {
            if (DNS_TraceFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[DoH] Failed to build DNS query");
            }
            return FALSE;
        }
    }

    if (!InterlockedCompareExchange(&g_DohLockValid, 0, 0))
        return FALSE;

    EnterCriticalSection(&g_DohLock);
    
    if (!g_hWinHttpSession) {
        LeaveCriticalSection(&g_DohLock);
        if (!DoH_EnsureSession())
            return FALSE;
        EnterCriticalSection(&g_DohLock);
    }

    // Protocol selection using helper function
    ULONGLONG now = GetTickCount64();
    DOH_PROTOCOL_SELECTION protoSelect;
    
    if (!DoH_SelectProtocolMode(server, http3Mode, now, &protoSelect)) {
        LeaveCriticalSection(&g_DohLock);
        return FALSE;
    }

    // Configure protocol selection at session level for compatibility with existing pooling.
    if (protoSelect.CanUseEnableProtocol) {
        __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &protoSelect.ProtocolMask, sizeof(protoSelect.ProtocolMask));
        if (protoSelect.Http3Enabled) {
            DWORD http3Timeout = 500;
            __sys_WinHttpSetOption(g_hWinHttpSession, WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT, &http3Timeout, sizeof(http3Timeout));
        }
    }

    if (DNS_TraceFlag) {
        const WCHAR* modeName = EncryptedDns_GetModeName(server->ProtocolMode);
        const WCHAR* protoStr = DoH_GetHttpProtocolMaskString(protoSelect.ProtocolMask);
        WCHAR msg[320];
        if (http3Mode == -1 && server->Http3FallbackUntil > 0 && now < server->Http3FallbackUntil) {
            ULONG remaining = (ULONG)((server->Http3FallbackUntil - now) / 1000);
            Sbie_snwprintf(msg, 320, L"[EncDns] Protocol decision for %s:%d: mode=%s selected=%s (%s, cooldown %us)",
                server->Host, server->Port, modeName, protoStr, protoSelect.DecisionReason, remaining);
        } else {
            Sbie_snwprintf(msg, 320, L"[EncDns] Protocol decision for %s:%d: mode=%s selected=%s (%s)",
                server->Host, server->Port, modeName, protoStr, protoSelect.DecisionReason);
        }
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    // Use pooled connection to prevent connection spam (keyed by protocol mask)
    hConnect = DoH_GetPooledConnection(server->Host, server->Port, protoSelect.ProtocolMask, &isPooled);
    LeaveCriticalSection(&g_DohLock);

    if (!hConnect) {
        // Log additional context for debugging connection failures
        WCHAR msg[320];
        Sbie_snwprintf(msg, 320, L"[DoH] Connection failed for %s:%d (proto=%s, pooled=%d)",
            server->Host, server->Port, 
            (protoSelect.ProtocolMask == WINHTTP_PROTOCOL_FLAG_HTTP3) ? L"h3" : L"h2",
            (int)isPooled);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        
        ULONGLONG errorNow = GetTickCount64();
        EncryptedDns_HandleQueryError(DOH_ERROR_CONNECT_FAILED, server, domain, errorNow);
        goto cleanup;
    }

    // Use POST method for DNS wire format
    hRequest = __sys_WinHttpOpenRequest(hConnect, L"POST", server->Path, NULL, 
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        ULONGLONG errorNow = GetTickCount64();
        EncryptedDns_HandleQueryError(DOH_ERROR_REQUEST_FAILED, server, domain, errorNow);
        goto cleanup;
    }

    // Protocol selection is primarily configured at session level above for pooling,
    // but enforce per-request settings where possible.
    if (__sys_WinHttpSetOption && hRequest) {
        // Ensure the request is constrained to the intended modern protocol set.
        if (protoSelect.CanUseEnableProtocol) {
            __sys_WinHttpSetOption(hRequest, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &protoSelect.ProtocolMask, sizeof(protoSelect.ProtocolMask));

            // Windows 10 1903+ (build 18362): optionally disallow legacy protocol fallback.
            if (Dll_OsBuild >= 18362) {
                BOOL requireModernProtocol = (http3Mode != -1) ? TRUE : FALSE;
                __sys_WinHttpSetOption(hRequest, WINHTTP_OPTION_HTTP_PROTOCOL_REQUIRED, &requireModernProtocol, sizeof(requireModernProtocol));
            }

            if (protoSelect.Http3Enabled) {
                DWORD http3Timeout = 500;
                __sys_WinHttpSetOption(hRequest, WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT, &http3Timeout, sizeof(http3Timeout));
            }
        }
    }

    // Configure security options (certificate validation, OCSP, timeouts)
    DoH_ConfigureSecurityOptions(hRequest, server);

    // Build request headers - include User-Agent only if explicitly enabled
    WCHAR headers[512];
    if (server->EnableAgent) {
        wcscpy(headers, L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\nConnection: Keep-Alive\r\nUser-Agent: Sandboxie-DoH/1.0\r\n");
    } else {
        wcscpy(headers, L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\nConnection: Keep-Alive\r\n");
    }

    // Send DNS query with wire format headers
    if (!__sys_WinHttpSendRequest(hRequest, 
            headers, 
            (DWORD)-1, query_buffer, query_len, query_len, 0)) {
        ULONGLONG errorNow = GetTickCount64();
        EncryptedDns_HandleQueryError(DOH_ERROR_SEND_FAILED, server, domain, errorNow);
        goto cleanup;
    }

    if (!__sys_WinHttpReceiveResponse(hRequest, NULL)) {
        ULONGLONG errorNow = GetTickCount64();
        EncryptedDns_HandleQueryError(DOH_ERROR_RECEIVE_FAILED, server, domain, errorNow);
        goto cleanup;
    }

    if (!__sys_WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size, WINHTTP_NO_HEADER_INDEX)) {
        if (DNS_TraceFlag || DNS_DebugFlag) {
            DWORD error = GetLastError();
            WCHAR msg[768];
            Sbie_snwprintf(msg, ARRAYSIZE(msg),
                L"[DoH] Cannot read HTTP status (WinHTTP error=%lu) from %s:%u for %s (%s)",
                error, server->Host, server->Port, domain, DNS_GetTypeName(qtype));
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            SetLastError(error);
        }
        goto cleanup;
    }

    if (status_code != 200) {
        ULONGLONG errorNow = GetTickCount64();
        if (DNS_TraceFlag || DNS_DebugFlag)
            DoH_LogHttpError(hRequest, server, domain, qtype, status_code);
        // Stop this endpoint for this lookup without penalizing other names.
        if (status_code == 403)
            *attempt = ENCDNS_FORBIDDEN;
        else
            EncryptedDns_HandleQueryError(DOH_ERROR_HTTP_STATUS, server, domain, errorNow);
        goto cleanup;
    }

    // Validate Content-Type is application/dns-message (RFC 8484 Section 6)
    // Prevents parsing non-DNS responses (e.g. HTML error pages) as wire format
    {
        WCHAR ctBuf[128];
        DWORD ctSize = sizeof(ctBuf);
        if (__sys_WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_TYPE,
                WINHTTP_HEADER_NAME_BY_INDEX, ctBuf, &ctSize, WINHTTP_NO_HEADER_INDEX)) {
            // Accept if Content-Type starts with "application/dns-message"
            if (_wcsnicmp(ctBuf, L"application/dns-message", 23) != 0) {
                ULONGLONG errorNow = GetTickCount64();
                EncryptedDns_HandleQueryError(DOH_ERROR_PARSE_FAILED, server, domain, errorNow);
                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[DoH] Rejected: unexpected Content-Type for %s", domain);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                goto cleanup;
            }
        }
        // If header query fails, proceed anyway (some servers may omit it)
    }

    // Read binary DNS response
    while (__sys_WinHttpReadData(hRequest, response + total_read, 
            response_size - total_read, &chunk_read) && chunk_read > 0) {
        total_read += chunk_read;
        if (total_read >= response_size) {
            ULONGLONG errorNow = GetTickCount64();
            EncryptedDns_HandleQueryError(DOH_ERROR_PARSE_FAILED, server, domain, errorNow);
            goto cleanup;
        }
    }

    if (total_read > 0) {
        *bytes_read = total_read;
        result = TRUE;

        if (DNS_DebugFlag) {
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[DoH] WinHTTP received %d bytes for %s", total_read, domain);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
    }

cleanup:
    // Validate that the correct HTTP protocol was used and handle fallback detection
    DoH_ValidateProtocolUsed(hRequest, server, http3Mode, &protoSelect, &result, bytes_read, now, &protoUsed);

    if (result && protocol_used_out && protoUsed != 0xFFFFFFFF) {
        *protocol_used_out = EncDns_MapWinHttpProtoUsedToMode(protoUsed);
    }

    if (hRequest)
        __sys_WinHttpCloseHandle(hRequest);
    
    // Release connection back to pool (or close if temporary)
    DoH_ReleasePooledConnection(hConnect, !isPooled);

    // Track explicit HTTP/3 attempt failures (auto mode only).
    if (!result && *attempt != ENCDNS_FORBIDDEN && http3Mode == -1 && protoSelect.Http3Enabled) {
        DoH_MarkHttp3Failed(server, now);
    }

    return result;
}

//---------------------------------------------------------------------------
// EncDns_TryProtocol - Try a specific protocol for a query
// 
// Helper function that attempts a query using a specific protocol mode.
// Returns TRUE on success, FALSE on failure.
//---------------------------------------------------------------------------

static BOOLEAN EncDns_TryProtocol(DOH_SERVER* server, ENCRYPTED_DNS_MODE mode,
    const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ENCDNS_ATTEMPT* attempt)
{
    // Note: DoQ_Query and DoQ_IsAvailable are declared in dns_doq.h
    // DoQ uses DOQ_SERVER struct and ENCRYPTED_DNS_RESULT, not raw response buffers
    // This integration requires conversion between the two interfaces
    
    if (protocol_used_out)
        *protocol_used_out = ENCRYPTED_DNS_MODE_AUTO;

    switch (mode) {
        case ENCRYPTED_DNS_MODE_DOQ:
            // DNS over QUIC (DoQ) - RFC 9250
            // Use MsQuic backend, port 853
            // Note: DoQ_Query uses DOQ_SERVER and ENCRYPTED_DNS_RESULT interfaces
            // which differ from the raw buffer interface used here.
            // DoQ integration requires building DOQ_SERVER and converting results.

            // StrictBindIP is incompatible with QUIC (wildcard UDP sockets).
            // In AUTO mode we skip QUIC higher up; here we only emit an explicit
            // trace when the configuration is protocol-locked to QUIC and thus cannot fallback.
            {
                extern BOOLEAN WSA_ShouldDisableQuicProtocols(void);
                if ((server ? server->StrictBindIpQuicDisable : TRUE) && WSA_ShouldDisableQuicProtocols()) {
                    if (server && server->ProtocolLocked && (DNS_TraceFlag || DNS_DebugFlag) && !g_LoggedStrictBindIPBlockedLocked) {
                        WCHAR msg[512];
                        Sbie_snwprintf(msg, 512,
                            L"[EncDns] StrictBindIP active - QUIC protocols disabled; DoQ-only requested (quic:// or ?mode=doq). Server=%s:%u",
                            server->Host, (ULONG)server->PortDoQ);
                        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                        g_LoggedStrictBindIPBlockedLocked = TRUE;
                    }
                    return FALSE;
                }
            }
            if (DNS_DebugFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Checking DoQ availability...");
            }
            
            if (!DoQ_IsAvailable()) {
                if (DNS_DebugFlag) {
                    SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] DoQ unavailable (MsQuic not loaded) - skipping");
                }
                // The AUTO loop owns protocol backoff.
                return FALSE;  // Skip this protocol, caller will try next
            }
            
            if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(server->Host, DNS_ENCDNS_LOG_TAG)) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] DoQ is available, proceeding...");
            }
            {
                DOQ_SERVER doqServer = { 0 };
                ENCRYPTED_DNS_RESULT doqResult = { 0 };
                
                // Build DOQ_SERVER from DOH_SERVER
                wcsncpy(doqServer.Host, server->Host, ENCRYPTED_DNS_DOMAIN_MAX_LEN - 1);
                doqServer.Port = server->PortDoQ;
                doqServer.SelfSigned = server->SelfSigned;
                doqServer.FailedUntil = 0;
                
                if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(server->Host, DNS_ENCDNS_LOG_TAG)) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[EncDns] Trying DoQ to %s:%d", server->Host, server->PortDoQ);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                
                // Call DoQ_Query which returns parsed result
                if (!DoQ_Query(&doqServer, domain, qtype, dnssec_ok, options, &doqResult)) {
                    if (DNS_DebugFlag) {
                        SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] DoQ query failed");
                    }
                    return FALSE;
                }

                if (protocol_used_out)
                    *protocol_used_out = ENCRYPTED_DNS_MODE_DOQ;
                
                // Use raw DNS response if available (supports all record types: A, AAAA, CNAME, TXT, MX, etc.)
                if (doqResult.RawResponseLen > 0 && doqResult.RawResponseLen <= response_size) {
                    memcpy(response, doqResult.RawResponse, doqResult.RawResponseLen);
                    *bytes_read = doqResult.RawResponseLen;
                    return TRUE;
                }
                
                // Fallback: Convert ENCRYPTED_DNS_RESULT to DNS wire format (A/AAAA only)
                // Build minimal DNS response: Header + Question + Answer(s)
                BYTE* ptr = response;
                DNS_WIRE_HEADER* header = (DNS_WIRE_HEADER*)ptr;
                ptr += sizeof(DNS_WIRE_HEADER);
                
                // DNS Header
                header->TransactionID = 0x1234;  // Arbitrary ID
                header->Flags = _htons(0x8180);  // Response, recursion desired/available, no error
                if (!doqResult.Success || doqResult.Status != 0) {
                    // Set RCODE from DNS status
                    USHORT flags = _ntohs(header->Flags);
                    flags = (flags & 0xFFF0) | (doqResult.Status & 0x000F);
                    header->Flags = _htons(flags);
                }
                header->Questions = _htons(1);
                header->AnswerRRs = _htons(doqResult.AnswerCount);
                header->AuthorityRRs = 0;
                header->AdditionalRRs = 0;
                
                // Question section (domain name + qtype + qclass)
                // Encode domain name in DNS format
                const WCHAR* label = domain;
                while (*label) {
                    const WCHAR* dot = wcschr(label, L'.');
                    size_t len = dot ? (dot - label) : wcslen(label);
                    if (len > 63 || (ptr - response) + len + 1 > response_size) {
                        return FALSE;  // Label too long or buffer full
                    }
                    *ptr++ = (BYTE)len;
                    for (size_t i = 0; i < len; i++) {
                        *ptr++ = (BYTE)label[i];
                    }
                    if (!dot) break;
                    label = dot + 1;
                }
                *ptr++ = 0;  // End of domain name
                
                // QTYPE and QCLASS
                {
                    USHORT qtype_net = _htons(qtype);
                    memcpy(ptr, &qtype_net, sizeof(qtype_net));
                }
                ptr += 2;
                {
                    USHORT qclass_net = _htons(1);  // IN class
                    memcpy(ptr, &qclass_net, sizeof(qclass_net));
                }
                ptr += 2;
                
                // Answer section
                for (USHORT i = 0; i < doqResult.AnswerCount; i++) {
                    // Name (compression pointer to question)
                    *ptr++ = 0xC0;
                    *ptr++ = 0x0C;  // Points to offset 12 (after header)
                    
                    // Type
                    {
                        USHORT type_net = _htons(doqResult.Answers[i].Type == AF_INET ? 1 : 28);
                        memcpy(ptr, &type_net, sizeof(type_net));
                    }
                    ptr += 2;
                    
                    // Class (IN)
                    {
                        USHORT class_net = _htons(1);
                        memcpy(ptr, &class_net, sizeof(class_net));
                    }
                    ptr += 2;
                    
                    // TTL
                    {
                        DWORD ttl_net = _htonl(doqResult.TTL);
                        memcpy(ptr, &ttl_net, sizeof(ttl_net));
                    }
                    ptr += 4;
                    
                    // RDLENGTH and RDATA
                    if (doqResult.Answers[i].Type == AF_INET) {
                        {
                            USHORT rdlength_net = _htons(4);
                            memcpy(ptr, &rdlength_net, sizeof(rdlength_net));
                        }
                        ptr += 2;
                        memcpy(ptr, &doqResult.Answers[i].IP.Data32[3], 4);
                        ptr += 4;
                    } else {  // AF_INET6
                        {
                            USHORT rdlength_net = _htons(16);
                            memcpy(ptr, &rdlength_net, sizeof(rdlength_net));
                        }
                        ptr += 2;
                        memcpy(ptr, doqResult.Answers[i].IP.Data, 16);
                        ptr += 16;
                    }
                }
                
                *bytes_read = (DWORD)(ptr - response);
                return TRUE;
            }
            
        case ENCRYPTED_DNS_MODE_DOH3:
            // DNS over HTTPS with HTTP/3 (QUIC)
            // On Windows 11 22H2+: Use WinHTTP with HTTP/3 flag
            // On Windows 10: Use MsQuic for HTTP/3 over QUIC (not yet implemented)

            // StrictBindIP is incompatible with QUIC-style wildcard UDP sockets.
            // When DoH3 is selected directly, we must fail (no implicit downgrade).
            {
                extern BOOLEAN WSA_ShouldDisableQuicProtocols(void);
                if ((server ? server->StrictBindIpQuicDisable : TRUE) && WSA_ShouldDisableQuicProtocols()) {
                    if (server && server->ProtocolLocked && (DNS_TraceFlag || DNS_DebugFlag) && !g_LoggedStrictBindIPBlockedLocked) {
                        WCHAR msg[512];
                        Sbie_snwprintf(msg, 512,
                            L"[EncDns] StrictBindIP active - QUIC protocols disabled; DoH3-only requested (?mode=doh3). Server=%s:%u",
                            server->Host, (ULONG)server->Port);
                        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                        g_LoggedStrictBindIPBlockedLocked = TRUE;
                    }
                    return FALSE;
                }
            }
            
            if (EncryptedDns_WinHttpSupportsHttp3()) {
                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[EncDns] Trying DoH3 (WinHTTP) to %s:%d", server->Host, server->Port);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                return DoH_HttpRequest_WinHttp(server, 1, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, protocol_used_out, attempt);
            } else {
                // Pre-Windows 11: Try MsQuic-based HTTP/3 (DoQ with HTTP/3 framing)
                // Note: This is a simplified approach - true HTTP/3 over MsQuic would need
                // full HTTP/3 framing. For now, fallback to next protocol.
                if (DNS_DebugFlag) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[EncDns] DoH3 unavailable (requires Windows 11 build 22000+, current: %d.%d.%d)",
                        g_OsMajorVersion, g_OsMinorVersion, g_OsBuildNumber);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                return FALSE;
            }
            
        case ENCRYPTED_DNS_MODE_DOH2:
            // DNS over HTTPS with HTTP/2 only
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[EncDns] Trying DoH2 to %s:%d", server->Host, server->Port);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            return DoH_HttpRequest_WinHttp(server, 0, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, protocol_used_out, attempt);
            
        case ENCRYPTED_DNS_MODE_DOH:
            // DNS over HTTPS (HTTP/1.1 or HTTP/2, auto-negotiated)
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[EncDns] Trying DoH to %s:%d", server->Host, server->Port);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            return DoH_HttpRequest_WinHttp(server, server->Http3Mode, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, protocol_used_out, attempt);
            
        case ENCRYPTED_DNS_MODE_DOT:
            // DNS over TLS - not yet implemented
            if (DNS_TraceFlag) {
                SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] DoT (DNS over TLS) not yet implemented");
            }
            return FALSE;
            
        default:
            return FALSE;
    }
}

//---------------------------------------------------------------------------
// EncDns_RequestToServer - Make request to a specific server
// 
// Dispatches to the appropriate backend based on protocol mode:
//   - DoH/DoH2/DoH3: Uses WinHTTP (HTTP-based)
//   - DoQ: Uses MsQuic (QUIC-based, RFC 9250)
//   - DoT: Not yet implemented
//   - AUTO: Tries DoQ -> DoH3 -> DoH2 -> DoH with fallback and backoff
//---------------------------------------------------------------------------

static BOOLEAN EncDns_RequestToServer(DOH_SERVER* server, const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ULONGLONG queryDeadline, ENCDNS_ATTEMPT* attempt)
{
    ENCRYPTED_DNS_MODE tryMode;
    
    if (!server)
        return FALSE;

    if (!InterlockedCompareExchange(&g_DohLockValid, 0, 0))
        return FALSE;

    if (protocol_used_out)
        *protocol_used_out = ENCRYPTED_DNS_MODE_AUTO;

    // One-time trace when StrictBindIP is active but ?strict=0 explicitly allows QUIC.
    // This is placed here (runtime) because network binding policy may not be initialized
    // yet at configuration-parse time.
    {
        extern BOOLEAN WSA_ShouldDisableQuicProtocols(void);
        if (!server->StrictBindIpQuicDisable && WSA_ShouldDisableQuicProtocols()) {
            if ((DNS_TraceFlag || DNS_DebugFlag) && !g_LoggedStrictBindIPStrictOverride) {
                WCHAR msg[512];
                if (server->PortDoQ && server->PortDoQ != server->Port) {
                    Sbie_snwprintf(msg, 512,
                        L"[EncDns] StrictBindIP active but overridden by ?strict=0 (QUIC allowed). Server=%s:%u (DoQ port %u)",
                        server->Host, (ULONG)server->Port, (ULONG)server->PortDoQ);
                } else {
                    Sbie_snwprintf(msg, 512,
                        L"[EncDns] StrictBindIP active but overridden by ?strict=0 (QUIC allowed). Server=%s:%u",
                        server->Host, (ULONG)server->Port);
                }
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                g_LoggedStrictBindIPStrictOverride = TRUE;
            }
        }
    }
    
    // Handle AUTO mode with fallback chain: DoQ -> DoH3 -> DoH2 -> DoH
    if (server->ProtocolMode == ENCRYPTED_DNS_MODE_AUTO) {
        if (DNS_DebugFlag) {
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[EncDns] AUTO mode for %s - trying protocols in order", domain);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        
        // Check if QUIC protocols should be skipped (StrictBindIP)
        extern BOOLEAN WSA_ShouldDisableQuicProtocols(void);
        BOOLEAN strictBindIpQuicIncompatible = (server->StrictBindIpQuicDisable && WSA_ShouldDisableQuicProtocols());
        
        // Log suppression: reuse parse-time flag for consistent logging
        extern BOOLEAN g_LoggedStrictBindIPDowngrade;
        
        // Try each protocol in order, skipping those in backoff.
        // - https:// / httpx:// default: HTTP-only fallback DoH3 -> DoH2 -> DoH (skip DoQ)
        // - auto:// / autox:// and explicit mode=auto: full fallback DoQ -> DoH3 -> DoH2 -> DoH
        const ENCRYPTED_DNS_MODE* protocols = NULL;
        int protocolCount = 0;
        static const ENCRYPTED_DNS_MODE protocols_http_only[] = {
            ENCRYPTED_DNS_MODE_DOH3,
            ENCRYPTED_DNS_MODE_DOH2,
            ENCRYPTED_DNS_MODE_DOH
        };
        static const ENCRYPTED_DNS_MODE protocols_full_auto[] = {
            ENCRYPTED_DNS_MODE_DOQ,
            ENCRYPTED_DNS_MODE_DOH3,
            ENCRYPTED_DNS_MODE_DOH2,
            ENCRYPTED_DNS_MODE_DOH
        };

        if (server->HttpOnlyAuto) {
            protocols = protocols_http_only;
            protocolCount = (int)(sizeof(protocols_http_only) / sizeof(protocols_http_only[0]));
        } else {
            protocols = protocols_full_auto;
            protocolCount = (int)(sizeof(protocols_full_auto) / sizeof(protocols_full_auto[0]));
        }

        for (int i = 0; i < protocolCount; i++) {
            tryMode = protocols[i];
            
            // Skip QUIC-based protocols (DoQ and DoH3) if StrictBindIP is active
            if (strictBindIpQuicIncompatible && (tryMode == ENCRYPTED_DNS_MODE_DOQ || tryMode == ENCRYPTED_DNS_MODE_DOH3)) {
                if (DNS_DebugFlag && !g_LoggedStrictBindIPDowngrade) {
                    WCHAR msg[256];
                    Sbie_snwprintf(msg, 256, L"[EncDns] Skipping QUIC protocols (StrictBindIP active - incompatible)");
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                    g_LoggedStrictBindIPDowngrade = TRUE;
                }
                continue;
            }
            
            // Check if this protocol is in backoff
            EnterCriticalSection(&g_DohConfigLock);
            DOH_PROTOCOL_BACKOFF* backoff = &server->AutoBackoff[tryMode];
            ULONGLONG protocolUntil = backoff->BackoffUntil;
            ULONG generation = backoff->Generation;
            LeaveCriticalSection(&g_DohConfigLock);
            if (protocolUntil > GetTickCount64()) {
                if (DNS_DebugFlag) {
                    ULONGLONG tick = GetTickCount64();
                    WCHAR msg[768];
                    Sbie_snwprintf(msg, ARRAYSIZE(msg),
                        L"[EncDns] Skipping %s for %s (%s) via %s: protocol backoff=%llu ms left",
                        EncryptedDns_GetModeName(tryMode), domain, DNS_GetTypeName(qtype),
                        server->Host, protocolUntil > tick ? protocolUntil - tick : 0);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
                continue;
            }
            
            if (DNS_DebugFlag) {
                USHORT actualPort = (tryMode == ENCRYPTED_DNS_MODE_DOQ) ? 
                    EncryptedDns_GetDefaultPort(tryMode) : server->Port;
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[EncDns] Attempting %s for %s (%s:%d)", 
                    EncryptedDns_GetModeName(tryMode), domain, server->Host, actualPort);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            
            if (!EncDns_RemainingMs(queryDeadline))
                return FALSE;
            // Try this protocol
            ENCRYPTED_DNS_MODE used = ENCRYPTED_DNS_MODE_AUTO;
            *attempt = ENCDNS_ATTEMPTED;
            if (EncDns_TryProtocol(server, tryMode, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, &used, attempt)) {
                // Success - clear backoff for this protocol
                EnterCriticalSection(&g_DohConfigLock);
                if (backoff->Generation == generation) {
                    backoff->Generation++;
                    backoff->BackoffUntil = 0;
                    backoff->FailCount = 0;
                }
                LeaveCriticalSection(&g_DohConfigLock);

                if (protocol_used_out)
                    *protocol_used_out = used;
                return TRUE;
            }
            
            if (*attempt == ENCDNS_FORBIDDEN)
                return FALSE;

            // Only the first failure from overlapping requests starts a new interval.
            EnterCriticalSection(&g_DohConfigLock);
            if (backoff->Generation != generation) {
                LeaveCriticalSection(&g_DohConfigLock);
                continue;
            }
            backoff->Generation++;
            ULONG failures = ++backoff->FailCount;
            ULONG delay = EncryptedDns_GetBackoffMs(failures);
            ULONGLONG deadline = GetTickCount64() + delay;
            backoff->BackoffUntil = deadline;
            ULONGLONG serverUntil = server->FailedUntil;
            LeaveCriticalSection(&g_DohConfigLock);

            if (DNS_DebugFlag) {
                ULONGLONG tick = GetTickCount64();
                WCHAR msg[768];
                Sbie_snwprintf(msg, ARRAYSIZE(msg),
                    L"[EncDns] %s failed for %s (%s) via %s: failures=%lu, protocol backoff=%lu ms (%llu ms left), server cooldown=%llu ms left",
                    EncryptedDns_GetModeName(tryMode), domain, DNS_GetTypeName(qtype), server->Host,
                    failures, delay, deadline > tick ? deadline - tick : 0,
                    serverUntil > tick ? serverUntil - tick : 0);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
        
        // All protocols failed
        return FALSE;
    }
    
    // Non-AUTO mode: dispatch directly to the specified protocol
    {
        ENCRYPTED_DNS_MODE used = ENCRYPTED_DNS_MODE_AUTO;
        *attempt = ENCDNS_ATTEMPTED;
        if (!EncDns_RemainingMs(queryDeadline))
            return FALSE;
        BOOLEAN ok = EncDns_TryProtocol(server, server->ProtocolMode, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, &used, attempt);
        if (ok && protocol_used_out)
            *protocol_used_out = used;
        return ok;
    }
}

//---------------------------------------------------------------------------
// EncDns_Request - Make request with multi-server failover
//---------------------------------------------------------------------------

static BOOLEAN EncDns_Request(const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, BYTE* response, DWORD response_size, DWORD* bytes_read, ENCRYPTED_DNS_MODE* protocol_used_out, ULONGLONG queryDeadline)
{
    ULONGLONG now = GetTickCount64();
    ULONG attempts = 0;
    ULONG max_attempts;
    ENCDNS_VISITED visited = {0};
    DOH_SERVER* server;

    if (protocol_used_out)
        *protocol_used_out = ENCRYPTED_DNS_MODE_AUTO;

    if (!InterlockedCompareExchange(&g_DohConfigLockValid, 0, 0))
        return FALSE;

    // Calculate maximum attempts
    max_attempts = 0;
    for (ULONG i = 0; i < g_DohConfigLineCount; i++) {
        max_attempts += g_DohConfigLines[i].ServerCount;
    }

    if (max_attempts == 0)
        return FALSE;

    // Try servers with failover
    while (attempts < max_attempts) {
        now = GetTickCount64();
        if (now >= queryDeadline)
            return FALSE;
        server = EncDns_SelectServer(now, &visited);
        if (!server)
            break;
        if (visited.refused && (DNS_TraceFlag || DNS_DebugFlag)) {
            WCHAR msg[768];
            Sbie_snwprintf(msg, ARRAYSIZE(msg), L"[EncDns] Failover after HTTP 403 for %s (%s): selected %s",
                domain, DNS_GetTypeName(qtype), server->Host);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        if (DNS_DebugFlag) {
            EnterCriticalSection(&g_DohConfigLock);
            ULONGLONG until = server->FailedUntil;
            LeaveCriticalSection(&g_DohConfigLock);
            ULONGLONG tick = GetTickCount64();
            if (until > tick) {
                WCHAR msg[768];
                Sbie_snwprintf(msg, ARRAYSIZE(msg),
                    L"[EncDns] Selected %s during server cooldown (%llu ms left) for %s (%s)",
                    server->Host, until - tick, domain, DNS_GetTypeName(qtype));
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
        // Note: In AUTO mode, individual protocols log their actual ports
        if (DNS_DebugFlag && server->ProtocolMode != ENCRYPTED_DNS_MODE_AUTO) {
            WCHAR msg[512];
            const WCHAR* modeName = EncryptedDns_GetModeName(server->ProtocolMode);
            Sbie_snwprintf(msg, 512, L"[EncDns] Trying server %s:%d (mode: %s)", server->Host, server->Port, modeName);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }

        ENCRYPTED_DNS_MODE used = ENCRYPTED_DNS_MODE_AUTO;
        ENCDNS_ATTEMPT attempt = ENCDNS_SKIPPED;
        if (EncDns_RequestToServer(server, domain, qtype, dnssec_ok, options, response, response_size, bytes_read, &used, queryDeadline, &attempt)) {
            if (protocol_used_out)
                *protocol_used_out = used;
            EnterCriticalSection(&g_DohConfigLock);
            server->FailedUntil = 0;
            LeaveCriticalSection(&g_DohConfigLock);
            if (DNS_DebugFlag) {
                WCHAR msg[768];
                Sbie_snwprintf(msg, ARRAYSIZE(msg), L"[EncDns] Success with %s for %s:%s via %s:%u",
                    EncryptedDns_GetModeName(used), domain, DNS_GetTypeName(qtype), server->Host,
                    (UINT)(used == ENCRYPTED_DNS_MODE_DOQ ? server->PortDoQ : server->Port));
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            // Round-robin advancement already happened in EncDns_SelectServer
            return TRUE;
        }

        if (!EncDns_RemainingMs(queryDeadline))
            return FALSE;
        if (attempt == ENCDNS_FORBIDDEN) {
            // A duplicate endpoint under another protocol must not retry the refusal.
            visited.refused = TRUE;
            for (ULONG i = 0; i < g_DohConfigLineCount; ++i) {
                const DOH_CONFIG_LINE* line = &g_DohConfigLines[i];
                for (ULONG j = 0; j < line->ServerCount; ++j) {
                    const DOH_SERVER* other = &line->Servers[j];
                    if (EncDns_SameEndpoint(server, other))
                        visited.tried[i][j] = TRUE;
                }
            }
        }
        // A pass skipped entirely due to protocol backoff cannot renew the cooldown.
        if (attempt == ENCDNS_ATTEMPTED)
            DoH_MarkServerFailed(server, GetTickCount64());
        attempts++;
    }

    // A refusal was already logged and does not mean the resolver is down.
    if (!visited.refused)
        EncryptedDns_HandleQueryError(DOH_ERROR_ALL_SERVERS_FAILED, NULL, domain, now);

    return FALSE;
}

// RFC 2308: use the smaller of the SOA TTL and MINIMUM. Without a usable
// authority SOA, deliver the negative answer without retaining it.
static ULONG EncDns_NegativeTtl(const BYTE* packet, int length, int offset, USHORT count, BOOLEAN* found)
{
    for (USHORT i = 0; i < count; ++i) {
        USHORT type, rrclass, size;
        ULONG ttl, minimum;
        if (!DNS_WireSkipName(packet, length, &offset) ||
            !DNS_WireReadU16(packet, length, offset, &type) ||
            !DNS_WireReadU16(packet, length, offset + 2, &rrclass) ||
            !DNS_WireReadU32(packet, length, offset + 4, &ttl) ||
            !DNS_WireReadU16(packet, length, offset + 8, &size))
            return 0;
        offset += 10;
        if (size > length - offset)
            return 0;
        int end = offset + size;
        if (type == DNS_TYPE_SOA && rrclass == DNS_CLASS_IN) {
            if (!DNS_WireSkipName(packet, end, &offset) ||
                !DNS_WireSkipName(packet, end, &offset) || end - offset != 20 ||
                !DNS_WireReadU32(packet, end, offset + 16, &minimum))
                return 0;
            *found = TRUE;
            return ttl < minimum ? ttl : minimum;
        }
        offset = end;
    }
    return 0;
}

//---------------------------------------------------------------------------
// EncDns_ParseDnsResponse
//
// Parses DNS wire format response (RFC 1035).
// Extracts IP addresses from answer section, handles name compression.
//
// Parameters:
//   response   - Binary DNS response packet
//   responseLen- Length of response
//   pResult    - [OUT] Parsed result with IP addresses and TTL
//
// Returns: TRUE on successful parse, FALSE on error
//---------------------------------------------------------------------------

static BOOLEAN EncDns_ParseDnsResponse(const BYTE* response, int responseLen, const WCHAR* domain, USHORT qtype, DOH_RESULT* pResult, BOOLEAN* negative)
{
    DNS_WIRE_HEADER* header;
    int offset;
    USHORT answerCount;
    USHORT questionCount;
    USHORT flags;
    USHORT qr;
    USHORT rcode;
    int i;
    WCHAR tempName[256];
    USHORT rtype, rclass, rdlength;
    ULONG ttl;
    int nameLen;
    BYTE* ip;
    BOOLEAN hasCname = FALSE;  // Track if we saw any CNAME records

    if (!response || responseLen < sizeof(DNS_WIRE_HEADER) || !pResult)
        return FALSE;

    ENCRYPTED_DNS_MODE savedProtocolUsed = pResult->ProtocolUsed;
    memset(pResult, 0, sizeof(DOH_RESULT));
    pResult->ProtocolUsed = savedProtocolUsed;
    pResult->TTL = DOH_DEFAULT_TTL;

    // Store raw DNS response for non-A/AAAA queries (TXT, MX, SRV, etc.)
    // This allows callers to parse any DNS record type from the wire format
    if (responseLen > 0 && responseLen <= ENCRYPTED_DNS_MAX_RAW_RESPONSE) {
        memcpy(pResult->RawResponse, response, responseLen);
        pResult->RawResponseLen = (DWORD)responseLen;
    }

    header = (DNS_WIRE_HEADER*)response;

    // Check if this is a response (QR bit = 1)
    flags = _ntohs(header->Flags);
    qr = (flags >> 15) & 0x1;
    if (qr != 1)
        return FALSE;

    // Extract response code (RCODE - last 4 bits of flags)
    rcode = flags & 0x000F;
    pResult->Status = (DNS_STATUS)rcode;

    // A completed DNS exchange can still carry a transient resolver error.
    if (rcode != 0 && rcode != DNS_RCODE_NXDOMAIN) {
        pResult->TTL = ENCRYPTED_DNS_FAILED_TTL;
        pResult->Success = TRUE;
        pResult->AnswerCount = 0;
        
        if (DNS_DebugFlag) {
            WCHAR msg[256];
            Sbie_snwprintf(msg, 256, L"[EncDns] DNS response code: %d", rcode);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        
        return TRUE;
    }

    questionCount = _ntohs(header->Questions);
    answerCount = _ntohs(header->AnswerRRs);

    BOOLEAN hasRequestedType = FALSE;
    ULONG aliasTtl = (ULONG)-1;

    // Skip question section
    offset = sizeof(DNS_WIRE_HEADER);
    for (i = 0; i < questionCount; i++) {
        nameLen = DNS_WireDecodeName(response, responseLen, offset, tempName, 256);
        if (nameLen <= 0)
            return FALSE;
        
        offset += nameLen;
        
        // Skip QTYPE (2) + QCLASS (2)
        if (offset + 4 > responseLen)
            return FALSE;
        offset += 4;
    }

    // Parse answer section
    BOOLEAN hasSoa = FALSE;
    for (i = 0; i < answerCount && pResult->AnswerCount < 32; i++) {
        // Parse name (may use compression)
        nameLen = DNS_WireDecodeName(response, responseLen, offset, tempName, 256);
        if (nameLen <= 0)
            return FALSE;
        
        offset += nameLen;

        // Check space for TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2)
        if (offset + 10 > responseLen)
            return FALSE;

        if (!DNS_WireReadU16(response, responseLen, offset, &rtype))
            return FALSE;
        offset += 2;

        if (!DNS_WireReadU16(response, responseLen, offset, &rclass))
            return FALSE;
        offset += 2;

        if (!DNS_WireReadU32(response, responseLen, offset, &ttl))
            return FALSE;
        offset += 4;

        if (!DNS_WireReadU16(response, responseLen, offset, &rdlength))
            return FALSE;
        offset += 2;

        // Check space for RDATA
        if (offset + rdlength > responseLen) {
            return FALSE;
        }

        if (rclass == DNS_CLASS_IN && rtype == DNS_TYPE_CNAME && ttl < aliasTtl)
            aliasTtl = ttl;
        if (rcode == DNS_RCODE_NXDOMAIN) {
            // NXDOMAIN may include a CNAME chain before the authority SOA.
            offset += rdlength;
            continue;
        }
        if (rclass == DNS_CLASS_IN && (rtype == qtype || qtype == DNS_TYPE_ANY))
            hasRequestedType = TRUE;

        // Store minimum TTL
        if (i == 0 || ttl < pResult->TTL) {
            pResult->TTL = ttl;
        }

        // Parse RDATA based on type
        if (rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlength == 4) {
            // IPv4 address - store in Data32[3] (last 4 bytes) per codebase convention
            pResult->Answers[pResult->AnswerCount].Type = AF_INET;
            memset(&pResult->Answers[pResult->AnswerCount].IP, 0, sizeof(IP_ADDRESS));
            memcpy(&pResult->Answers[pResult->AnswerCount].IP.Data32[3], response + offset, sizeof(DWORD));
            pResult->AnswerCount++;
            
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                ip = (BYTE*)(response + offset);
                Sbie_snwprintf(msg, 256, L"[EncDns] Parsed A record: %d.%d.%d.%d (TTL: %d)",
                    ip[0], ip[1], ip[2], ip[3], ttl);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
        else if (rtype == DNS_TYPE_AAAA && rclass == DNS_CLASS_IN && rdlength == 16) {
            // IPv6 address
            pResult->Answers[pResult->AnswerCount].Type = AF_INET6;
            memcpy(pResult->Answers[pResult->AnswerCount].IP.Data, response + offset, 16);
            pResult->AnswerCount++;
            
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                USHORT ip6_words[8];
                memcpy(ip6_words, response + offset, sizeof(ip6_words));
                Sbie_snwprintf(msg, 256, L"[EncDns] Parsed AAAA record: %04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x (TTL: %d)",
                    _ntohs(ip6_words[0]), _ntohs(ip6_words[1]), _ntohs(ip6_words[2]), _ntohs(ip6_words[3]),
                    _ntohs(ip6_words[4]), _ntohs(ip6_words[5]), _ntohs(ip6_words[6]), _ntohs(ip6_words[7]), ttl);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }
        else if (rtype == DNS_TYPE_CNAME && rclass == DNS_CLASS_IN) {
            // CNAME record - store for DNS response building
            hasCname = TRUE;
            
            // Decode the CNAME target
            WCHAR cnameTarget[256];
            int cnameLen = DNS_WireDecodeName(response, responseLen, offset, cnameTarget, 256);
            if (cnameLen > 0 && pResult->CnameTarget[0] == L'\0') {
                // Store CNAME info (owner name and target)
                wcsncpy(pResult->CnameOwner, tempName, 255);
                pResult->CnameOwner[255] = L'\0';
                wcsncpy(pResult->CnameTarget, cnameTarget, 255);
                pResult->CnameTarget[255] = L'\0';
                pResult->HasCname = TRUE;
            }
            
            if (DNS_DebugFlag) {
                if (cnameLen > 0) {
                    WCHAR msg[512];
                    Sbie_snwprintf(msg, 512, L"[EncDns] Found CNAME: %s -> %s (TTL: %d)",
                        tempName, cnameTarget, ttl);
                    SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
                }
            }
        }
        else if (rtype == DNS_TYPE_SOA && rclass == DNS_CLASS_IN) {
            // SOA record - indicates authoritative "no records of this type"
            // Don't follow CNAME if we see SOA (NODATA response per RFC 2308)
            hasSoa = TRUE;
            if (DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[EncDns] Found SOA record (NODATA) - TTL: %d", ttl);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            // Clear CNAME target if present - SOA means CNAME target has no records
            pResult->CnameTarget[0] = L'\0';
        }

        // Skip RDATA
        offset += rdlength;
    }

    if (rcode == DNS_RCODE_NXDOMAIN || (!hasRequestedType && i == answerCount)) {
        BOOLEAN found = FALSE;
        ULONG ttl = EncDns_NegativeTtl(response, responseLen, offset, _ntohs(header->AuthorityRRs), &found);
        if (rcode == DNS_RCODE_NXDOMAIN || !answerCount || found) {
            *negative = TRUE;
            pResult->AnswerCount = 0;
            pResult->TTL = ttl < aliasTtl ? ttl : aliasTtl;
            pResult->CnameTarget[0] = L'\0';
            pResult->Success = TRUE;
            return TRUE;
        }
    }
    // If we only got CNAME records (no A/AAAA, no SOA), mark it for CNAME following
    if (pResult->AnswerCount == 0 && hasCname && !hasSoa && pResult->CnameTarget[0] != L'\0') {
        pResult->IsCnameOnly = TRUE;
        pResult->Success = TRUE;  // Still a valid response, just needs CNAME following
        
        if (DNS_DebugFlag) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, 512, L"[EncDns] CNAME-only response, target: %s", pResult->CnameTarget);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        
        return TRUE;
    }

    pResult->Success = TRUE;

    if (DNS_DebugFlag && (!domain || !DNS_ShouldSuppressLogTagged(domain, DNS_ENCDNS_LOG_TAG))) {
        WCHAR msg[256];
        Sbie_snwprintf(msg, 256, L"[EncDns] Parsed %d answers from DNS response", pResult->AnswerCount);
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    return TRUE;
}

//---------------------------------------------------------------------------
// DoH_ParseJsonResponse (DEPRECATED - kept for compatibility)
//
// Parses JSON response from RFC 8484 DoH server using simple string parsing.
// JSON format (application/dns-json): {"Status": N, "Answer": [{...}, {...}]}
//
// Extracts:
//   - "Status" field: DNS response code (0=NOERROR, 3=NXDOMAIN, etc.)
//   - "Answer" array: DNS records with "data" field containing IP addresses
//     * IPv4: Parsed via inet_pton to SOCKADDR_IN IP format
//     * IPv6: Parsed via inet_pton to SOCKADDR_IN6 IP format
//     * Max 32 answers per response
//
// Returns: TRUE on successful parse (valid JSON structure)
//          FALSE on parse error (malformed JSON)
// Note: Status != 0 indicates error response (DNS failure); Success=TRUE with AnswerCount=0
//---------------------------------------------------------------------------

static BOOLEAN DoH_ParseJsonResponse(const WCHAR* json, DOH_RESULT* pResult)
{
    const WCHAR* p;
    WCHAR ip_str[64];

    if (!json || !pResult)
        return FALSE;

    ENCRYPTED_DNS_MODE savedProtocolUsed = pResult->ProtocolUsed;
    memset(pResult, 0, sizeof(DOH_RESULT));
    pResult->ProtocolUsed = savedProtocolUsed;
    pResult->TTL = DOH_DEFAULT_TTL;

    p = wcsstr(json, L"\"Status\"");
    if (p) {
        p = wcschr(p, L':');
        if (p) {
            p++;
            while (*p == L' ') p++;
            pResult->Status = (DNS_STATUS)wcstoul(p, NULL, 10);
        }
    }

    if (pResult->Status != 0) {
        pResult->Success = TRUE;
        return TRUE;
    }

    p = wcsstr(json, L"\"Answer\"");
    if (!p) {
        pResult->Success = TRUE;
        pResult->AnswerCount = 0;
        return TRUE;
    }

    p = wcschr(p, L'[');
    if (!p)
        return FALSE;
    p++;

    while (*p && *p != L']' && pResult->AnswerCount < 32) {
        const WCHAR* data_field = wcsstr(p, L"\"data\"");
        const WCHAR* next_obj = wcschr(p, L'}');
        
        if (!data_field || (next_obj && data_field > next_obj)) {
            p = next_obj ? next_obj + 1 : NULL;
            if (!p) break;
            continue;
        }

        const WCHAR* value_start = wcschr(data_field, L':');
        if (!value_start) break;
        value_start++;
        while (*value_start == L' ') value_start++;
        if (*value_start != L'"') {
            p = next_obj ? next_obj + 1 : NULL;
            if (!p) break;
            continue;
        }
        value_start++;

        const WCHAR* value_end = wcschr(value_start, L'"');
        if (!value_end || (value_end - value_start) >= 64) break;

        wcsncpy(ip_str, value_start, value_end - value_start);
        ip_str[value_end - value_start] = L'\0';

        USHORT* pType = &pResult->Answers[pResult->AnswerCount].Type;
        IP_ADDRESS* pIP = &pResult->Answers[pResult->AnswerCount].IP;

        if (NetFw_ParseIpLiteral(ip_str, pIP, pType)) {
            pResult->AnswerCount++;

            if (*pType == AF_INET && DNS_DebugFlag) {
                WCHAR msg[256];
                Sbie_snwprintf(msg, 256, L"[DoH] Parsed IPv4: %s", ip_str);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
        }

        p = value_end ? wcschr(value_end, L'}') : NULL;
        if (!p) break;
        p++;
    }

    pResult->Success = TRUE;
    return TRUE;
}

//---------------------------------------------------------------------------
// DoH_Query - Perform encrypted DNS query (DoH/DoH2/DoH3/DoQ)
//
// Input:
//   - domain: Domain name to resolve (e.g., "google.com")
//   - qtype: DNS query type (DNS_TYPE_A, DNS_TYPE_AAAA)
//   - pResult: Output structure to receive response
//
// Process:
//   1. Check if encrypted DNS is enabled (EncryptedDnsServer configured)
//   2. Check for re-entrancy (TLS flag + global counter)
//   3. Try cache lookup (avoid network round-trip for recent queries)
//   4. Check for pending query (same domain - coalesce with existing request)
//   5. Acquire semaphore (limit concurrent queries to prevent server hammering)
//   6. Select server using round-robin with failure detection
//   7. Make HTTPS request with proper URL parameters
//   8. Parse response and extract IP addresses
//   9. Cache successful response (300s TTL)
//  10. Signal pending waiters, release semaphore
//  11. Return uncached SERVFAIL on wait failure or deadline expiry
//
// Return: TRUE if query completed (success or graceful error)
//         FALSE if critical error (should not happen in normal operation)
//
// Note: Always returns pResult->Success=TRUE for graceful failure semantics
//---------------------------------------------------------------------------

_FX BOOLEAN DoH_Query(const WCHAR* domain, USHORT qtype, BOOLEAN dnssec_ok, const ENCRYPTED_DNS_QUERY_OPTIONS* options, DOH_RESULT* pResult)
{
    BYTE response[8192];
    DWORD bytes_read = 0;
    DOH_PENDING_QUERY* pending = NULL;
    BOOLEAN isQuerier = FALSE;  // TRUE if we're the thread making the HTTP request
    DWORD waitResult;
    ULONG queryKey = EncDns_QueryKey(dnssec_ok, options);
    BOOLEAN negative = FALSE;

    if (!domain || !pResult)
        return FALSE;

    memset(pResult, 0, sizeof(DOH_RESULT));
    pResult->ProtocolUsed = ENCRYPTED_DNS_MODE_AUTO;

    if (!DoH_IsEnabled())
        return FALSE;

    if (!EncDns_LoadBackends()) {
        pResult->Success = TRUE;
        pResult->Status = 0;
        pResult->AnswerCount = 0;
        pResult->TTL = ENCRYPTED_DNS_FAILED_TTL;
        EncDns_CacheStore(domain, qtype, queryKey, pResult, TRUE, FALSE, FALSE);
        return TRUE;
    }

    if (InterlockedCompareExchange(&g_DohLockValid, 0, 0)) {
        EnterCriticalSection(&g_DohLock);
        DOH_HTTP_BACKEND backend = g_DohBackend;
        LeaveCriticalSection(&g_DohLock);
        
        if (backend == DOH_BACKEND_FAILED) {
            pResult->Success = TRUE;
            pResult->Status = 0;
            pResult->AnswerCount = 0;
            pResult->TTL = ENCRYPTED_DNS_FAILED_TTL;
            EncDns_CacheStore(domain, qtype, queryKey, pResult, TRUE, FALSE, FALSE);
            return TRUE;
        }
    }

    // Check same-thread re-entrancy first (prevents infinite loops on same thread)
    if (EncDns_GetInQuery()) {
        if (DNS_DebugFlag) {
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Re-entrancy detected (TLS)");
        }
        return FALSE;
    }

    // BindAdapter/BindAdapterIP recovery handling:
    // - on down->up transition: clear cached failures and reset server fail/backoff state
    // This must run before cache lookup so cached failures don't block recovery.
    EncDns_CheckBindAdapterRecovery();

    // Check cache BEFORE doing any pending query logic
    if (EncDns_CacheLookup(domain, qtype, queryKey, TRUE, pResult))
        return TRUE;

    // While BindAdapter/BindAdapterIP is down, avoid attempting EncDns connections
    // and short-cache the failure to prevent query storms.
    if (WSA_IsBindIPEnabled() && !WSA_IsBindIPValid()) {
        pResult->Success = TRUE;
        pResult->Status = 0;
        pResult->AnswerCount = 0;
        pResult->TTL = ENCRYPTED_DNS_BIND_DOWN_TTL;
        EncDns_CacheStore(domain, qtype, queryKey, pResult, TRUE, TRUE, FALSE);
        return TRUE;
    }

    //
    // Pending Query Coalescing (atomic find-or-create):
    // Atomically check if another thread is already querying this domain+type.
    // If so, wait for it; otherwise create a new entry under the same lock
    // to prevent TOCTOU races between find and create.
    //
    ULONGLONG deadline = EncDns_QueryDeadline();
    pending = EncDns_FindOrCreatePendingQuery(domain, qtype, queryKey, deadline, &isQuerier);
    if (pending && !isQuerier) {
        // Another thread is already querying this domain - wait for it
        if (DNS_DebugFlag && !DNS_ShouldSuppressLogTagged(domain, DNS_ENCDNS_LOG_TAG)) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, 512, L"[EncDns] Waiting for pending query: %s (type %s)", domain, DNS_GetTypeName(qtype));
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }

        do {
            waitResult = WaitForSingleObject(pending->Event, EncDns_RemainingMs(pending->Deadline));
        } while (waitResult == WAIT_TIMEOUT && EncDns_RemainingMs(pending->Deadline));
        DWORD error = waitResult == WAIT_FAILED ? GetLastError() : 0;
        // The owner may have published just before the deadline but not signaled yet.
        EnterCriticalSection(&g_DohPendingLock);
        const DOH_RESULT* ready = pending->Completed ? pending->Result : pending->Publishing;
        BOOLEAN completed = ready != NULL;
        if (completed)
            memcpy(pResult, ready, sizeof(*pResult));
        LeaveCriticalSection(&g_DohPendingLock);
        if (completed) {
            EncDns_ReleaseWaiter(pending);
            return TRUE;
        }
        EncDns_ReleaseWaiter(pending);
        if (DNS_DebugFlag || DNS_TraceFlag) {
            WCHAR msg[512];
            Sbie_snwprintf(msg, ARRAYSIZE(msg), L"[EncDns] Pending query %s for %s (%s), error=%lu",
                waitResult == WAIT_TIMEOUT ? L"timed out" : L"wait failed", domain, DNS_GetTypeName(qtype), error);
            SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
        }
        EncDns_SetWaitFailure(domain, qtype, queryKey, pResult);
        return TRUE;
    }

    // A previous owner may have finished between lookup and registration.
    if (pending && EncDns_CacheLookup(domain, qtype, queryKey, FALSE, pResult)) {
        EncDns_CompletePendingQuery(pending, pResult);
        EncDns_ReleaseWaiter(pending);
        return TRUE;
    }
    //
    // Semaphore: Limit concurrent DoH requests to prevent server hammering.
    // Wait for semaphore slot before making HTTP request.
    //
    if (g_DohQuerySemaphore) {
        DWORD remaining = EncDns_RemainingMs(deadline);
        waitResult = WaitForSingleObject(g_DohQuerySemaphore,
            remaining < DOH_SEMAPHORE_TIMEOUT_MS ? remaining : DOH_SEMAPHORE_TIMEOUT_MS);
        if (waitResult != WAIT_OBJECT_0) {
            if (DNS_TraceFlag) {
                WCHAR msg[512];
                Sbie_snwprintf(msg, 512, L"[EncDns] Semaphore wait failed for %s (result=%lu)", domain, waitResult);
                SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
            }
            EncDns_SetWaitFailure(domain, qtype, queryKey, pResult);
            if (pending) {
                EncDns_CompletePendingQuery(pending, pResult);
                EncDns_ReleaseWaiter(pending);
            }
            return TRUE;
        }
    }

    EncDns_SetInQuery(TRUE);
    InterlockedIncrement(&g_DohActiveQueries);

    if (DNS_TraceFlag) {
        WCHAR msg[512];
        Sbie_snwprintf(msg, 512, L"[EncDns] Query: %s (Type: %s)", domain, DNS_GetTypeName(qtype));
        SbieApi_MonitorPutMsg(MONITOR_DNS, msg);
    }

    ENCRYPTED_DNS_MODE protocolUsed = ENCRYPTED_DNS_MODE_AUTO;
    BOOLEAN received = EncDns_Request(domain, qtype, dnssec_ok, options, response,
        sizeof(response), &bytes_read, &protocolUsed, deadline);
    pResult->ProtocolUsed = protocolUsed;
    BOOLEAN parsed = received && EncDns_ParseDnsResponse(response, (int)bytes_read, domain, qtype, pResult, &negative);
    if (!parsed) {
        memset(pResult, 0, sizeof(*pResult));
        pResult->ProtocolUsed = protocolUsed;
        pResult->Success = TRUE;
        pResult->TTL = ENCRYPTED_DNS_FAILED_TTL;
    }

    InterlockedDecrement(&g_DohActiveQueries);
    EncDns_SetInQuery(FALSE);
    if (g_DohQuerySemaphore) ReleaseSemaphore(g_DohQuerySemaphore, 1, NULL);

    // Synchronous transport calls can finish late. Never cache a late reply.
    if (pending)
        EnterCriticalSection(&g_DohPendingLock);
    BOOLEAN timely = EncDns_RemainingMs(deadline) != 0;
    if (pending) {
        // Keep the entry joinable until cache insertion finishes. A waiter at
        // its deadline can copy the committed result before the event is set.
        if (timely)
            pending->Publishing = pResult;
        LeaveCriticalSection(&g_DohPendingLock);
    }
    if (timely) {
        EncDns_CacheStore(domain, qtype, queryKey, pResult, !parsed || (pResult->Status != 0 && !negative), FALSE, negative);
    } else {
        if (!pending)
            EncDns_SetWaitFailure(domain, qtype, queryKey, pResult);
        if (DNS_TraceFlag || DNS_DebugFlag)
            SbieApi_MonitorPutMsg(MONITOR_DNS, L"[EncDns] Query deadline expired");
    }
    if (pending) {
        EncDns_CompletePendingQuery(pending, pResult);
        EncDns_ReleaseWaiter(pending);
    }

    return TRUE;
}
