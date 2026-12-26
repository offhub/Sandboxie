/*
 * Copyright 2026 David Xanatos, xanasoft.com
 *
 * This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */


//---------------------------------------------------------------------------
// File History
//---------------------------------------------------------------------------

#include "common\pattern.h"
#include <bcrypt.h>
#include "common/file_versioning_presets.h"


//---------------------------------------------------------------------------
// Defines
//---------------------------------------------------------------------------

#define FILE_HISTORY_DIR             L"FileHistory"
#define FILE_HISTORY_INDEX_DIR       L"Index"
#define FILE_HISTORY_DELTA_DIR       L"Deltas"
#define FILE_HISTORY_ARTIFACT_DIR    L"Artifacts"
#define FILE_HISTORY_BLOB_DIR        L"Blobs"
#define FILE_HISTORY_MARKER_SLOTS    4
#define FILE_HISTORY_COPY_BUFFER     (64 * 1024)
#define FILE_HISTORY_CAPTURE_ATTEMPTS 2
#define FILE_HISTORY_USAGE_SCAN_ATTEMPTS 2
#define FILE_HISTORY_COLLISION_ATTEMPTS 16
#define FILE_HISTORY_PUBLISH_ATTEMPTS 2
#define FILE_HISTORY_MUTEX_TIMEOUT_MS      1000
#define FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS FILE_HISTORY_MUTEX_TIMEOUT_MS
#define FILE_HISTORY_COUNTER_REDIRECTS 256
#define FILE_HISTORY_SHARING_RETRY_ATTEMPTS 3
#define FILE_HISTORY_SHARING_RETRY_DELAY_MS 10
#define FILE_HISTORY_CLOSE_QUEUE_LIMIT 64
#define FILE_HISTORY_CLOSE_RETRIES   8
#define FILE_HISTORY_CLOSE_POLL_MS   25
#define FILE_HISTORY_ULONG_MAX       ((ULONG)-1)
#define FILE_HISTORY_ULONGLONG_MAX   ((ULONGLONG)-1)
#define FILE_HISTORY_NOTICE_WARNING  0x00000001
#define FILE_HISTORY_NOTICE_LIMIT    0x00000002
#define FILE_HISTORY_SHA256_SIZE     32
#define FILE_HISTORY_SHA256_TEXT     65
#define FILE_HISTORY_BLOB_NONE       0
#define FILE_HISTORY_BLOB_MISSING    1
#define FILE_HISTORY_BLOB_MATCH      2
#define FILE_HISTORY_BLOB_EXISTING   3
#define FILE_HISTORY_BOX_ROOT        L"%BoxRoot%"


//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------

static LIST File_HistoryOptions;
static LIST File_HistoryExclusions;
static LIST File_HistoryVersionLimits;
static WCHAR *File_HistoryRoot = NULL;
static WCHAR *File_HistoryIndex = NULL;
static WCHAR *File_HistoryDeltas = NULL;
static WCHAR *File_HistoryArtifacts = NULL;
static WCHAR *File_HistoryBlobs = NULL;
static ULONG File_HistoryMaxVersionsTotal = 0;
static ULONG File_HistoryMaxVersionsPerFile = 0;
static ULONGLONG File_HistoryMaxSizeTotal = 0;
static ULONGLONG File_HistoryMaxFileSize = 0;
static BOOLEAN File_HistoryCaptureMigrated = FALSE;
static ULONG File_HistoryCoalesceMs = 1000;
static ULONG File_HistoryMaxDelayMs = 10000;
static ULONG File_HistoryShutdownWaitMs = 250;
static ULONG File_HistoryCheckpointMs = 0;
static LIST File_HistoryWriters;
static ULONGLONG File_HistoryNextWatchId = 0;
static FILE_HISTORY_CLOSE *File_HistoryChecking = NULL;
static CRITICAL_SECTION File_HistoryCloseLock;
static LIST File_HistoryCloseQueue;
static HANDLE File_HistoryCloseEvent = NULL;
// The worker keeps its slot until completion or a newer close for the same path.
static FILE_HISTORY_CLOSE *File_HistoryInFlight = NULL;
static ULONG File_HistoryCloseCount = 0;
static volatile LONG File_HistoryCloseWorkerRunning = FALSE;
static volatile LONG File_HistoryDraining = FALSE;
static volatile LONG File_HistoryWorkerId = 0;
static VOID (NTAPI *File_HistoryOriginalExit)(NTSTATUS);

struct _FILE_HISTORY_CLOSE {
    LIST_ELEM list_elem;
    HANDLE SourceHandle; // Owned by File_HistoryCaptureVerified; NULL while queued.
    HANDLE WriterHandle; // Numeric lookup key only, never retained or dereferenced.
    ULONGLONG WatchId;
    FILE_NETWORK_OPEN_INFORMATION OpenInfo;
    ULONGLONG FileId;
    LONGLONG CreationTime;
    ULONG FirstTicks;
    ULONG Ticks;
    ULONG Retries;
    WCHAR *CopyPath;
    WCHAR TruePath[1];
};
static BOOLEAN File_HistoryLogWarnings = TRUE;
static HANDLE File_HistoryNoticeHandle = NULL;
static volatile LONG *File_HistoryNoticeFlags = NULL;
static volatile LONG File_HistoryLocalNoticeFlags = 0;
typedef struct _FILE_HISTORY_USAGE_STATE {
    volatile LONG Initialized;
    ULONG Versions;
    ULONGLONG Size;
} FILE_HISTORY_USAGE_STATE;
C_ASSERT(FIELD_OFFSET(FILE_HISTORY_USAGE_STATE, Size) == 8);
C_ASSERT(sizeof(FILE_HISTORY_USAGE_STATE) == 16);
static HANDLE File_HistoryUsageHandle = NULL;
static FILE_HISTORY_USAGE_STATE *File_HistoryUsageState = NULL;
static volatile LONG File_HistorySequence = 0;

typedef struct _FILE_HISTORY_RENAME_ENTRY {
    LIST_ELEM List;
    WCHAR *Artifact;
    WCHAR *TruePath;
    WCHAR *CopyPath;
} FILE_HISTORY_RENAME_ENTRY;

typedef NTSTATUS (WINAPI *P_FileHistoryBCryptOpenAlgorithmProvider)(
    BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptGetProperty)(
    BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptCreateHash)(
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG,
    PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptHashData)(
    BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptFinishHash)(
    BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptDestroyHash)(
    BCRYPT_HASH_HANDLE);
typedef NTSTATUS (WINAPI *P_FileHistoryBCryptCloseAlgorithmProvider)(
    BCRYPT_ALG_HANDLE, ULONG);

typedef struct _FILE_HISTORY_HASH_CONTEXT {
    BCRYPT_HASH_HANDLE Hash;
    UCHAR *Object;
    P_FileHistoryBCryptHashData HashData;
    P_FileHistoryBCryptFinishHash FinishHash;
    P_FileHistoryBCryptDestroyHash DestroyHash;
} FILE_HISTORY_HASH_CONTEXT;

typedef struct _FILE_HISTORY_HASH_API {
    BCRYPT_ALG_HANDLE Algorithm;
    ULONG ObjectLength;
    P_FileHistoryBCryptCreateHash CreateHash;
    P_FileHistoryBCryptHashData HashData;
    P_FileHistoryBCryptFinishHash FinishHash;
    P_FileHistoryBCryptDestroyHash DestroyHash;
} FILE_HISTORY_HASH_API;

static FILE_HISTORY_HASH_API File_HistoryHashApi;

static _FX NTSTATUS File_HistoryQueryHandleIdentity(
    HANDLE Handle, FILE_INTERNAL_INFORMATION *Internal,
    FILE_NETWORK_OPEN_INFORMATION *Network,
    FILE_STANDARD_INFORMATION *Standard);
static _FX NTSTATUS File_HistoryQueryIdentity(
    const WCHAR *Path, FILE_INTERNAL_INFORMATION *Internal,
    FILE_NETWORK_OPEN_INFORMATION *Network,
    FILE_STANDARD_INFORMATION *Standard);
static _FX BOOLEAN File_HistoryQueryProcessCreationTime(
    HANDLE Process, ULONGLONG *CreationTime);
static _FX WCHAR *File_HistoryGetMetadataField(
    const WCHAR *Text, const WCHAR *Name, BOOLEAN Unescape);
static _FX WCHAR *File_HistoryGetCopyPathField(
    const WCHAR *Text, const WCHAR *Name);
static _FX WCHAR *File_HistorySetMetadataField(
    const WCHAR *Text, const WCHAR *Name, const WCHAR *Value);
static _FX WCHAR *File_HistoryAppendMetadataField(
    const WCHAR *Text, const WCHAR *Name, const WCHAR *Value);
static _FX BOOLEAN File_HistoryRenameFile(
    const WCHAR *OldTruePath, const WCHAR *NewTruePath,
    const WCHAR *NewCopyPath, const WCHAR *ExpectedArtifact);
static _FX WCHAR *File_HistoryGetMarkerCounter(const WCHAR *Marker);
static _FX NTSTATUS File_HistoryReadCounterVersions(
    const WCHAR *Counter, ULONG *Versions);
static _FX NTSTATUS File_HistoryResolveCounter(
    const WCHAR *Counter, WCHAR *Resolved, ULONG ResolvedLength,
    ULONG *Versions);
static _FX NTSTATUS File_HistoryWriteCounterRecord(
    const WCHAR *Counter, ULONG Versions, const WCHAR *Redirect);
static _FX NTSTATUS File_HistoryWriteCounterVersions(
    const WCHAR *Counter, ULONG Versions);
static _FX NTSTATUS File_HistorySetMarkerCounter(
    const WCHAR *Marker, const WCHAR *Counter);
static _FX VOID File_HistoryUpdatePendingPaths(
    const WCHAR *Artifact, const WCHAR *TruePath, const WCHAR *CopyPath);
static _FX HANDLE File_HistoryCreateLimitMutex(BOOLEAN *Abandoned);
static _FX NTSTATUS File_HistoryCheckLimits(
    const WCHAR *Marker, ULONG *Versions, BOOLEAN CheckFileLimit,
    ULONG FileLimit, ULONGLONG AdditionalSize, HANDLE *Mutex,
    const WCHAR **LimitName);
static _FX NTSTATUS File_HistoryUpdateMarkerVersions(
    const WCHAR *Marker, ULONG Versions);
static _FX NTSTATUS File_HistoryAdjustMarkerVersions(
    const WCHAR *TruePath, LONG Delta);
static _FX VOID File_HistoryApplyDeletionJournal(void);
static _FX VOID File_HistoryLogWarning(
    const WCHAR *Operation, NTSTATUS Status, const WCHAR *Path);
static _FX BOOLEAN File_HistoryCapture(
    const WCHAR *TruePath, const WCHAR *CopyPath, const WCHAR *Operation);
static _FX NTSTATUS File_HistoryCaptureEx(
    const WCHAR *TruePath, const WCHAR *CopyPath, const WCHAR *Operation,
    const FILE_HISTORY_CLOSE *ExpectedClose);


//---------------------------------------------------------------------------
// File_HistoryQueryLimit
//---------------------------------------------------------------------------


static _FX ULONGLONG File_HistoryQueryLimit(
    const WCHAR *Name, ULONGLONG Default)
{
    WCHAR text[64];
    WCHAR *ptr;
    ULONGLONG value = 0;
    ULONG digit;

    if (!NT_SUCCESS(SbieApi_QueryConfAsIs(
            NULL, Name, 0, text, sizeof(text))) || !text[0])
        return Default;

    for (ptr = text; *ptr; ++ptr) {
        if (*ptr < L'0' || *ptr > L'9')
            return Default;
        digit = *ptr - L'0';
        if (value > (FILE_HISTORY_ULONGLONG_MAX - digit) / 10)
            return FILE_HISTORY_ULONGLONG_MAX;
        value = value * 10 + digit;
    }

    return value;
}


//---------------------------------------------------------------------------
// File_HistoryHash
//---------------------------------------------------------------------------


static _FX VOID File_HistoryFreeHash(
    FILE_HISTORY_HASH_CONTEXT *Context)
{
    if (Context->Hash && Context->DestroyHash)
        Context->DestroyHash(Context->Hash);
    if (Context->Object)
        Dll_Free(Context->Object);
    memzero(Context, sizeof(FILE_HISTORY_HASH_CONTEXT));
}


static _FX BOOLEAN File_HistoryInitCrypto(void)
{
    WCHAR conf_buf[2048];
    FILE_HISTORY_HASH_API api;
    HMODULE module;
    P_FileHistoryBCryptOpenAlgorithmProvider open_algorithm;
    P_FileHistoryBCryptGetProperty get_property;
    P_FileHistoryBCryptCloseAlgorithmProvider close_provider;
    ULONG object_size;
    ULONG result_size;
    NTSTATUS status;

    if (!SbieApi_QueryConfBool(NULL, L"FileVersioning", TRUE) ||
            File_HistoryHashApi.Algorithm)
        return TRUE;
    if (!NT_SUCCESS(SbieApi_QueryConf(
            NULL, L"FileVersioningInclude", 0,
            conf_buf, sizeof(conf_buf) - 16 * sizeof(WCHAR))))
        return TRUE;

    memzero(&api, sizeof(api));
    module = GetModuleHandleW(L"bcrypt.dll");
    if (!module)
        module = LoadLibraryW(L"bcrypt.dll");
    if (!module)
        return FALSE;

    open_algorithm =
        (P_FileHistoryBCryptOpenAlgorithmProvider)GetProcAddress(
            module, "BCryptOpenAlgorithmProvider");
    get_property =
        (P_FileHistoryBCryptGetProperty)GetProcAddress(
            module, "BCryptGetProperty");
    api.CreateHash =
        (P_FileHistoryBCryptCreateHash)GetProcAddress(
            module, "BCryptCreateHash");
    api.HashData =
        (P_FileHistoryBCryptHashData)GetProcAddress(
            module, "BCryptHashData");
    api.FinishHash =
        (P_FileHistoryBCryptFinishHash)GetProcAddress(
            module, "BCryptFinishHash");
    api.DestroyHash =
        (P_FileHistoryBCryptDestroyHash)GetProcAddress(
            module, "BCryptDestroyHash");
    close_provider =
        (P_FileHistoryBCryptCloseAlgorithmProvider)GetProcAddress(
            module, "BCryptCloseAlgorithmProvider");
    if (!open_algorithm || !get_property ||
            !api.CreateHash || !api.HashData || !api.FinishHash ||
            !api.DestroyHash || !close_provider) {
        return FALSE;
    }

    status = open_algorithm(
        &api.Algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status))
        return FALSE;

    status = get_property(
        api.Algorithm, BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&object_size, sizeof(object_size), &result_size, 0);
    if (!NT_SUCCESS(status) || result_size != sizeof(object_size) ||
            !object_size) {
        close_provider(api.Algorithm, 0);
        return FALSE;
    }

    api.ObjectLength = object_size;
    File_HistoryHashApi = api;
    return TRUE;
}


static _FX BOOLEAN File_HistoryInitHash(
    FILE_HISTORY_HASH_CONTEXT *Context)
{
    NTSTATUS status;

    memzero(Context, sizeof(FILE_HISTORY_HASH_CONTEXT));
    if (!File_HistoryHashApi.Algorithm ||
            !File_HistoryHashApi.CreateHash) {
        return FALSE;
    }

    Context->HashData = File_HistoryHashApi.HashData;
    Context->FinishHash = File_HistoryHashApi.FinishHash;
    Context->DestroyHash = File_HistoryHashApi.DestroyHash;

    Context->Object = Dll_AllocTemp(File_HistoryHashApi.ObjectLength);
    if (!Context->Object) {
        File_HistoryFreeHash(Context);
        return FALSE;
    }
    status = File_HistoryHashApi.CreateHash(
        File_HistoryHashApi.Algorithm, &Context->Hash,
        Context->Object, File_HistoryHashApi.ObjectLength, NULL, 0, 0);
    if (!NT_SUCCESS(status)) {
        File_HistoryFreeHash(Context);
        return FALSE;
    }

    return TRUE;
}


static _FX BOOLEAN File_HistoryUpdateHash(
    FILE_HISTORY_HASH_CONTEXT *Context, const UCHAR *Data, ULONG Length)
{
    NTSTATUS status;

    if (!Context->Hash)
        return FALSE;
    status = Context->HashData(
        Context->Hash, (PUCHAR)Data, Length, 0);
    if (!NT_SUCCESS(status)) {
        File_HistoryFreeHash(Context);
        return FALSE;
    }
    return TRUE;
}


static _FX BOOLEAN File_HistoryFinishHash(
    FILE_HISTORY_HASH_CONTEXT *Context,
    UCHAR Hash[FILE_HISTORY_SHA256_SIZE])
{
    NTSTATUS status;

    if (!Context->Hash)
        return FALSE;
    status = Context->FinishHash(
        Context->Hash, Hash, FILE_HISTORY_SHA256_SIZE, 0);
    File_HistoryFreeHash(Context);
    return NT_SUCCESS(status);
}


static _FX VOID File_HistoryFormatHash(
    const UCHAR Hash[FILE_HISTORY_SHA256_SIZE],
    WCHAR Text[FILE_HISTORY_SHA256_TEXT])
{
    static const WCHAR hex[] = L"0123456789abcdef";
    ULONG index;

    for (index = 0; index < FILE_HISTORY_SHA256_SIZE; ++index) {
        Text[index * 2] = hex[Hash[index] >> 4];
        Text[index * 2 + 1] = hex[Hash[index] & 0x0F];
    }
    Text[FILE_HISTORY_SHA256_SIZE * 2] = L'\0';
}


//---------------------------------------------------------------------------
// File_HistoryHashPath
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryGetLogicalPath(const WCHAR *TruePath)
{
    WCHAR *reparsed_path;
    WCHAR *logical_path;
    const WCHAR *path;
    ULONG length;

    reparsed_path = File_TranslateTempLinks((WCHAR *)TruePath, FALSE);
    path = reparsed_path ? reparsed_path : TruePath;
    length = wcslen(path) + 64;
    logical_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!logical_path) {
        if (reparsed_path)
            Dll_Free(reparsed_path);
        return NULL;
    }

    wcscpy(logical_path, path);
    if (reparsed_path)
        Dll_Free(reparsed_path);
    SbieDll_TranslateNtToDosPath(logical_path);
    return logical_path;
}


static _FX BOOLEAN File_HistoryPathsEqual(
    const WCHAR *First, const WCHAR *Second)
{
    WCHAR *first_logical;
    WCHAR *second_logical;
    BOOLEAN equal;

    first_logical = File_HistoryGetLogicalPath(First);
    second_logical = File_HistoryGetLogicalPath(Second);
    if (first_logical && second_logical)
        equal = _wcsicmp(first_logical, second_logical) == 0;
    else
        equal = _wcsicmp(First, Second) == 0;

    if (first_logical)
        Dll_Free(first_logical);
    if (second_logical)
        Dll_Free(second_logical);
    return equal;
}


static _FX ULONGLONG File_HistoryHashPath(const WCHAR *Path)
{
    WCHAR *logical_path;
    const WCHAR *key;
    ULONGLONG hash;

    logical_path = File_HistoryGetLogicalPath(Path);
    key = logical_path ? logical_path : Path;
    hash = 1469598103934665603ULL;

    while (*key) {
        WCHAR c = *key++;
        if (c >= L'A' && c <= L'Z')
            c |= 0x20;
        hash ^= (ULONGLONG)(USHORT)c;
        hash *= 1099511628211ULL;
    }

    if (logical_path)
        Dll_Free(logical_path);
    return hash;
}


//---------------------------------------------------------------------------
// File_HistoryEscapeDosPath
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryEscapeDosPath(const WCHAR *NtPath)
{
    WCHAR *dos_path;
    WCHAR *escaped;

    dos_path = File_HistoryGetLogicalPath(NtPath);
    if (!dos_path)
        return NULL;

    escaped = File_JournalEscapeField_internal(dos_path);
    Dll_Free(dos_path);
    return escaped;
}


//---------------------------------------------------------------------------
// File_HistoryEscapeCopyPath
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryEscapeCopyPath(
    const WCHAR *NtPath, BOOLEAN DosPath)
{
    WCHAR *path;
    WCHAR *root;
    WCHAR *portable = NULL;
    WCHAR *escaped;
    ULONG path_length = (ULONG)wcslen(NtPath);
    ULONG root_length = (ULONG)wcslen(Dll_BoxFilePath);
    ULONG placeholder_length = RTL_NUMBER_OF(FILE_HISTORY_BOX_ROOT) - 1;
    ULONG length;

    path = Dll_AllocTemp((path_length + 64) * sizeof(WCHAR));
    root = Dll_AllocTemp((root_length + 64) * sizeof(WCHAR));
    if (!path || !root) {
        if (root)
            Dll_Free(root);
        if (path)
            Dll_Free(path);
        return NULL;
    }

    wcscpy(path, NtPath);
    wcscpy(root, Dll_BoxFilePath);
    if (DosPath &&
            (!SbieDll_TranslateNtToDosPath(path) ||
             !SbieDll_TranslateNtToDosPath(root))) {
        path[0] = L'\0';
    }

    root_length = (ULONG)wcslen(root);
    while (root_length && root[root_length - 1] == L'\\')
        --root_length;

    if (root_length &&
            _wcsnicmp(path, root, root_length) == 0 &&
            (path[root_length] == L'\0' || path[root_length] == L'\\')) {
        length = placeholder_length +
                 (ULONG)wcslen(path + root_length) + 1;
        portable = Dll_AllocTemp(length * sizeof(WCHAR));
        if (portable) {
            Sbie_snwprintf(portable, length, L"%s%s",
                FILE_HISTORY_BOX_ROOT, path + root_length);
        }
    }

    escaped = File_JournalEscapeField_internal(portable ? portable : path);
    if (portable)
        Dll_Free(portable);
    Dll_Free(root);
    Dll_Free(path);
    return escaped;
}


//---------------------------------------------------------------------------
// File_HistoryValidArtifact
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryValidArtifact(const WCHAR *Artifact)
{
    ULONG index;

    if (wcslen(Artifact) != 51)
        return FALSE;

    for (index = 0; index != 51; ++index) {
        WCHAR ch = Artifact[index];

        if (index == 16 || index == 33 || index == 42) {
            if (ch != L'-')
                return FALSE;
        }
        else if (!((ch >= L'0' && ch <= L'9') ||
                   (ch >= L'A' && ch <= L'F') ||
                   (ch >= L'a' && ch <= L'f'))) {
            return FALSE;
        }
    }

    return TRUE;
}


//---------------------------------------------------------------------------
// File_HistoryInitVersionLimits
//---------------------------------------------------------------------------


static _FX VOID File_HistoryInitVersionLimits(void)
{
    WCHAR text[2048];
    ULONG index = 0;

    // Do not use the image-qualified parser: commas belong to the path.
    for (; index < CONF_MAX_LINES; ++index) {
        WCHAR *ptr;
        ULONG value = 0;
        PATTERN *pat;
        NTSTATUS status = SbieApi_QueryConf(NULL, L"FileVersioningLimit",
            index, text, sizeof(text));

        if (status == STATUS_INSUFFICIENT_RESOURCES) {
            // An unavailable drive can prevent expansion without ending the rule list.
            status = SbieApi_QueryConfAsIs(NULL, L"FileVersioningLimit",
                index, text, sizeof(text));
            if (NT_SUCCESS(status))
                continue;
        }
        if (status == STATUS_BUFFER_TOO_SMALL)
            continue;
        if (!NT_SUCCESS(status))
            break;
        ptr = wcsrchr(text, L',');
        if (!ptr || ptr == text || !ptr[1])
            continue;
        *ptr++ = L'\0';
        for (; *ptr; ++ptr) {
            ULONG digit = *ptr - L'0';
            if (digit > 9 || value > (FILE_HISTORY_ULONG_MAX - digit) / 10)
                break;
            value = value * 10 + digit;
        }
        if (*ptr)
            continue;

        pat = Pattern_Create(Dll_Pool, text, TRUE, 0);
        if (pat) {
            *Pattern_Aux(pat) = (PVOID)(ULONG_PTR)value;
            List_Insert_After(&File_HistoryVersionLimits, NULL, pat);
        }
    }
}


//---------------------------------------------------------------------------
// File_HistoryMatches
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryMatches(const WCHAR *TruePath, ULONG *FileLimit)
{
    ULONG path_len;
    WCHAR *path_lwr;
    PATTERN *pat;
    BOOLEAN matched = FALSE;

    if (!File_HistoryRoot || !List_Head(&File_HistoryOptions))
        return FALSE;

    path_len = (wcslen(TruePath) + 1) * sizeof(WCHAR);
    path_lwr = Dll_AllocTemp(path_len);
    if (!path_lwr)
        return FALSE;

    memcpy(path_lwr, TruePath, path_len);
    _wcslwr(path_lwr);
    path_len = wcslen(path_lwr);

    pat = List_Head(&File_HistoryOptions);
    while (pat) {
        if (Pattern_Match(pat, path_lwr, path_len)) {
            matched = TRUE;
            break;
        }
        pat = List_Next(pat);
    }

    if (matched) {
        pat = List_Head(&File_HistoryExclusions);
        while (pat) {
            if (Pattern_Match(pat, path_lwr, path_len)) {
                matched = FALSE;
                break;
            }
            pat = List_Next(pat);
        }
    }

    if (matched && FileLimit) {
        *FileLimit = File_HistoryMaxVersionsPerFile;
        pat = List_Head(&File_HistoryVersionLimits);
        while (pat) {
            if (Pattern_Match(pat, path_lwr, path_len)) {
                *FileLimit = (ULONG)(ULONG_PTR)*Pattern_Aux(pat);
                break;
            }
            pat = List_Next(pat);
        }
    }

    Dll_Free(path_lwr);
    return matched;
}


//---------------------------------------------------------------------------
// File_HistoryCreateDirectory
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryCreateDirectory(const WCHAR *Path)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    HANDLE handle;
    NTSTATUS status;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, Secure_NormalSD);
    RtlInitUnicodeString(&objname, Path);

    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_VALID_FLAGS, FILE_OPEN_IF,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);

    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            handle, &iosb, &taginfo, sizeof(taginfo),
            FileAttributeTagInformation);
        if (NT_SUCCESS(status) &&
                (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            status = STATUS_ACCESS_DENIED;
        NtClose(handle);
    }

    return status;
}


//---------------------------------------------------------------------------
// File_HistoryDeleteFile
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryDeleteFile(const WCHAR *Path)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, Path);
    return __sys_NtDeleteFile(&objattrs);
}


static _FX NTSTATUS File_HistoryDeleteHandle(HANDLE Handle)
{
    FILE_DISPOSITION_INFORMATION disposition;
    IO_STATUS_BLOCK iosb;

    disposition.DeleteFileOnClose = TRUE;
    return __sys_NtSetInformationFile(
        Handle, &iosb, &disposition,
        sizeof(disposition), FileDispositionInformation);
}


//---------------------------------------------------------------------------
// File_HistoryRenamePath
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryRenameHandle(
    HANDLE Handle, const WCHAR *TargetPath, BOOLEAN Replace)
{
    IO_STATUS_BLOCK iosb;
    FILE_RENAME_INFORMATION *info;
    NTSTATUS status;
    ULONG path_len;
    ULONG info_len;

    path_len = wcslen(TargetPath) * sizeof(WCHAR);
    info_len = sizeof(FILE_RENAME_INFORMATION) + path_len;
    info = Dll_AllocTemp(info_len);
    if (!info)
        status = STATUS_INSUFFICIENT_RESOURCES;
    else {
        memzero(info, info_len);
        info->ReplaceIfExists = Replace;
        info->RootDirectory = NULL;
        info->FileNameLength = path_len;
        memcpy(info->FileName, TargetPath, path_len);
        status = __sys_NtSetInformationFile(
            Handle, &iosb, info, info_len, FileRenameInformation);
        Dll_Free(info);
    }

    return status;
}


static _FX NTSTATUS File_HistoryRenamePath(
    const WCHAR *SourcePath, const WCHAR *TargetPath, BOOLEAN Replace)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    HANDLE handle;
    NTSTATUS status;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, SourcePath);
    status = __sys_NtCreateFile(
        &handle, DELETE | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    status = File_HistoryRenameHandle(handle, TargetPath, Replace);
    NtClose(handle);
    return status;
}


static _FX NTSTATUS File_HistoryCreateHardLink(
    const WCHAR *SourcePath, const WCHAR *LinkPath)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_LINK_INFORMATION *info;
    HANDLE handle;
    NTSTATUS status;
    ULONG path_len;
    ULONG info_len;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, SourcePath);
    status = __sys_NtCreateFile(
        &handle, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    path_len = wcslen(LinkPath) * sizeof(WCHAR);
    info_len = sizeof(FILE_LINK_INFORMATION) + path_len;
    info = Dll_AllocTemp(info_len);
    if (!info)
        status = STATUS_INSUFFICIENT_RESOURCES;
    else {
        memzero(info, info_len);
        info->ReplaceIfExists = FALSE;
        info->RootDirectory = NULL;
        info->FileNameLength = path_len;
        memcpy(info->FileName, LinkPath, path_len);
        status = __sys_NtSetInformationFile(
            handle, &iosb, info, info_len, FileLinkInformation);
        Dll_Free(info);
    }

    NtClose(handle);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryWriteText
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryWriteText(
    const WCHAR *Path, const WCHAR *Text)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    HANDLE handle;
    NTSTATUS status;
    ULONG length;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, Secure_NormalSD);
    RtlInitUnicodeString(&objname, Path);

    status = __sys_NtCreateFile(
        &handle, FILE_GENERIC_WRITE | SYNCHRONIZE,
        &objattrs, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_VALID_FLAGS, FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    length = wcslen(Text) * sizeof(WCHAR);
    status = __sys_NtWriteFile(
        handle, NULL, NULL, NULL, &iosb, (void *)Text, length, NULL, NULL);
    if (NT_SUCCESS(status) && iosb.Information != length)
        status = STATUS_DISK_FULL;

    NtClose(handle);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryWriteTextAtomic
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryWriteTextAtomic(
    const WCHAR *Path, const WCHAR *Text, BOOLEAN Replace)
{
    WCHAR *temp_path;
    NTSTATUS status;
    ULONG length;

    length = wcslen(Path) + 32;
    temp_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!temp_path)
        return STATUS_INSUFFICIENT_RESOURCES;

    Sbie_snwprintf(temp_path, length, L"%s.tmp.%08X.%08X",
        Path, Dll_ProcessId, InterlockedIncrement(&File_HistorySequence));
    status = File_HistoryWriteText(temp_path, Text);
    if (!NT_SUCCESS(status)) {
        Dll_Free(temp_path);
        return status;
    }

    status = File_HistoryRenamePath(temp_path, Path, Replace);
    if (!NT_SUCCESS(status))
        File_HistoryDeleteFile(temp_path);
    Dll_Free(temp_path);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryReadText
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryReadText(
    const WCHAR *Path, WCHAR **Text)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_STANDARD_INFORMATION info;
    HANDLE handle;
    NTSTATUS status;
    ULONG length;
    WCHAR *text;

    *Text = NULL;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, Path);

    status = __sys_NtCreateFile(
        &handle, FILE_GENERIC_READ | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &info, sizeof(info), FileStandardInformation);
    if (!NT_SUCCESS(status) ||
            info.EndOfFile.QuadPart < 0 ||
            info.EndOfFile.QuadPart > 256 * 1024) {
        NtClose(handle);
        return NT_SUCCESS(status) ? STATUS_FILE_TOO_LARGE : status;
    }

    length = (ULONG)info.EndOfFile.QuadPart;
    text = Dll_AllocTemp(length + sizeof(WCHAR));
    if (!text) {
        NtClose(handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = __sys_NtReadFile(
        handle, NULL, NULL, NULL, &iosb, text, length, NULL, NULL);
    NtClose(handle);

    if (!NT_SUCCESS(status)) {
        Dll_Free(text);
        return status;
    }
    if (iosb.Information != length) {
        Dll_Free(text);
        return STATUS_END_OF_FILE;
    }

    text[iosb.Information / sizeof(WCHAR)] = L'\0';
    *Text = text;
    return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// File_HistoryBuildMarkerPath
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryBuildMarkerPath(
    const WCHAR *TruePath, ULONG Slot)
{
    WCHAR *path;
    ULONG length;

    length = wcslen(File_HistoryIndex) + 32;
    path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!path)
        return NULL;

    Sbie_snwprintf(path, length, L"%s\\%016I64X.%u.idx",
        File_HistoryIndex, File_HistoryHashPath(TruePath), Slot);
    return path;
}


static _FX WCHAR *File_HistoryBuildCounterPath(const WCHAR *Counter)
{
    WCHAR *path;
    ULONG length;

    if (!File_HistoryValidArtifact(Counter))
        return NULL;

    length = wcslen(File_HistoryIndex) + wcslen(Counter) + 16;
    path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!path)
        return NULL;

    Sbie_snwprintf(path, length, L"%s\\counter.%s.cnt",
        File_HistoryIndex, Counter);
    return path;
}


// Rename aliases use counter metadata so the quota does not reset when a
// marker moves between paths. Redirect records merge complete alias lineages
// without scanning and rewriting every marker.
static _FX NTSTATUS File_HistoryReadCounterVersions(
    const WCHAR *Counter, ULONG *Versions)
{
    return File_HistoryResolveCounter(Counter, NULL, 0, Versions);
}


static _FX NTSTATUS File_HistoryResolveCounter(
    const WCHAR *Counter, WCHAR *Resolved, ULONG ResolvedLength,
    ULONG *Versions)
{
    WCHAR current[80];
    WCHAR *path;
    ULONG depth;
    NTSTATUS status;

    if (!File_HistoryValidArtifact(Counter))
        return STATUS_INVALID_PARAMETER;
    wcscpy(current, Counter);

    for (depth = 0; depth != FILE_HISTORY_COUNTER_REDIRECTS; ++depth) {
        WCHAR *text = NULL;
        WCHAR *redirect;
        WCHAR *versions_text;
        WCHAR *version_end;
        ULONGLONG version_value;

        path = File_HistoryBuildCounterPath(current);
        if (!path)
            return STATUS_INVALID_PARAMETER;
        status = File_HistoryReadText(path, &text);
        Dll_Free(path);
        if (!NT_SUCCESS(status))
            return status;

        redirect = File_HistoryGetMetadataField(
            text, L"redirect", FALSE);
        if (redirect && *redirect) {
            if (!File_HistoryValidArtifact(redirect) ||
                    _wcsicmp(redirect, current) == 0) {
                Dll_Free(redirect);
                Dll_Free(text);
                return STATUS_INVALID_PARAMETER;
            }
            wcscpy(current, redirect);
            Dll_Free(redirect);
            Dll_Free(text);
            continue;
        }
        if (redirect)
            Dll_Free(redirect);

        versions_text = File_HistoryGetMetadataField(
            text, L"versions", FALSE);
        Dll_Free(text);
        if (!versions_text || !*versions_text) {
            if (versions_text)
                Dll_Free(versions_text);
            return STATUS_INVALID_PARAMETER;
        }

        version_end = NULL;
        version_value = _wcstoui64(versions_text, &version_end, 10);
        if (version_end == versions_text || *version_end != L'\0') {
            Dll_Free(versions_text);
            return STATUS_INVALID_PARAMETER;
        }
        if (version_value > FILE_HISTORY_ULONG_MAX)
            version_value = FILE_HISTORY_ULONG_MAX;
        if (Versions)
            *Versions = (ULONG)version_value;
        if (Resolved) {
            if (ResolvedLength <= wcslen(current)) {
                Dll_Free(versions_text);
                return STATUS_BUFFER_TOO_SMALL;
            }
            wcscpy(Resolved, current);
        }
        Dll_Free(versions_text);
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}


static _FX NTSTATUS File_HistoryWriteCounterRecord(
    const WCHAR *Counter, ULONG Versions, const WCHAR *Redirect)
{
    WCHAR *path;
    WCHAR text[96];
    NTSTATUS status;

    path = File_HistoryBuildCounterPath(Counter);
    if (!path || (Redirect && !File_HistoryValidArtifact(Redirect))) {
        if (path)
            Dll_Free(path);
        return STATUS_INVALID_PARAMETER;
    }

    if (Redirect) {
        Sbie_snwprintf(text, RTL_NUMBER_OF_V1(text),
            L"redirect=%s\r\n", Redirect);
    }
    else {
        Sbie_snwprintf(text, RTL_NUMBER_OF_V1(text),
            L"versions=%u\r\n", Versions);
    }
    status = File_HistoryWriteTextAtomic(path, text, TRUE);
    Dll_Free(path);
    return status;
}


static _FX NTSTATUS File_HistoryWriteCounterVersions(
    const WCHAR *Counter, ULONG Versions)
{
    WCHAR resolved[80];
    NTSTATUS status;

    status = File_HistoryResolveCounter(
        Counter, resolved, RTL_NUMBER_OF_V1(resolved), NULL);
    if (!NT_SUCCESS(status)) {
        if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                status != STATUS_OBJECT_PATH_NOT_FOUND &&
                status != STATUS_NO_SUCH_FILE) {
            return status;
        }
        wcscpy(resolved, Counter);
    }
    return File_HistoryWriteCounterRecord(resolved, Versions, NULL);
}


//---------------------------------------------------------------------------
// File_HistoryParseMarker
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryParseMarker(
    WCHAR *Text, const WCHAR *TruePath, WCHAR *Artifact, ULONG ArtifactLength,
    ULONG *Versions)
{
    WCHAR *artifact_end;
    WCHAR *path;
    WCHAR *path_end;
    WCHAR *unescaped_path;
    WCHAR *versions_text;
    WCHAR *version_end;
    ULONGLONG version_value;
    BOOLEAN matches;

    if (_wcsnicmp(Text, L"artifact=", 9) != 0)
        return FALSE;

    versions_text = File_HistoryGetMetadataField(
        Text, L"versions", FALSE);
    if (!versions_text || !*versions_text) {
        if (versions_text)
            Dll_Free(versions_text);
        return FALSE;
    }
    version_end = NULL;
    version_value = _wcstoui64(versions_text, &version_end, 10);
    if (version_end == versions_text || *version_end != L'\0') {
        Dll_Free(versions_text);
        return FALSE;
    }
    if (version_value > FILE_HISTORY_ULONG_MAX)
        version_value = FILE_HISTORY_ULONG_MAX;
    *Versions = (ULONG)version_value;
    Dll_Free(versions_text);

    artifact_end = wcschr(Text + 9, L'\n');
    if (!artifact_end)
        return FALSE;
    *artifact_end = L'\0';
    if (artifact_end > Text + 9 && artifact_end[-1] == L'\r')
        artifact_end[-1] = L'\0';

    path = artifact_end + 1;
    if (_wcsnicmp(path, L"path=", 5) != 0)
        return FALSE;
    path += 5;
    path_end = wcschr(path, L'\r');
    if (!path_end)
        path_end = wcschr(path, L'\n');
    if (path_end)
        *path_end = L'\0';

    unescaped_path = File_JournalUnescapeField_internal(path);
    if (!unescaped_path)
        return FALSE;
    matches = File_HistoryPathsEqual(unescaped_path, TruePath);
    Dll_Free(unescaped_path);
    if (!matches)
        return FALSE;
    if (!File_HistoryValidArtifact(Text + 9))
        return FALSE;

    wcsncpy(Artifact, Text + 9, ArtifactLength - 1);
    Artifact[ArtifactLength - 1] = L'\0';
    return TRUE;
}


//---------------------------------------------------------------------------
// File_HistoryFindMarker
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryFindMarker(
    const WCHAR *TruePath, WCHAR *Artifact, ULONG ArtifactLength,
    ULONG *Versions, BOOLEAN FindFree)
{
    WCHAR *first_free = NULL;
    ULONG slot;

    *Versions = 0;

    for (slot = 0; slot != FILE_HISTORY_MARKER_SLOTS; ++slot) {
        WCHAR *marker = File_HistoryBuildMarkerPath(TruePath, slot);
        WCHAR *text = NULL;
        WCHAR *counter = NULL;
        NTSTATUS status;

        if (!marker)
            break;

        status = File_HistoryReadText(marker, &text);
        if (NT_SUCCESS(status)) {
            counter = File_HistoryGetMetadataField(
                text, L"counter", FALSE);
            if (File_HistoryParseMarker(
                    text, TruePath, Artifact, ArtifactLength, Versions)) {
                if (counter) {
                    ULONG counter_versions;

                    if (NT_SUCCESS(File_HistoryReadCounterVersions(
                            counter, &counter_versions)))
                        *Versions = counter_versions;
                }
                if (counter)
                    Dll_Free(counter);
                Dll_Free(text);
                if (first_free)
                    Dll_Free(first_free);
                return marker;
            }
            if (counter)
                Dll_Free(counter);
            Dll_Free(text);
        }
        else if ((status == STATUS_OBJECT_NAME_NOT_FOUND ||
                  status == STATUS_OBJECT_PATH_NOT_FOUND) &&
                 FindFree && !first_free) {
            first_free = marker;
            marker = NULL;
        }

        if (marker)
            Dll_Free(marker);
    }

    return first_free;
}


//---------------------------------------------------------------------------
// File_HistoryUpdateMarkerVersions
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryUpdateMarkerVersions(
    const WCHAR *Marker, ULONG Versions)
{
    WCHAR versions_text[32];
    WCHAR *text = NULL;
    WCHAR *updated = NULL;
    WCHAR *counter;
    NTSTATUS status;

    counter = File_HistoryGetMarkerCounter(Marker);
    if (counter) {
        status = File_HistoryWriteCounterVersions(counter, Versions);
        Dll_Free(counter);
        return status;
    }

    status = File_HistoryReadText(Marker, &text);
    if (!NT_SUCCESS(status))
        return status;

    Sbie_snwprintf(versions_text, RTL_NUMBER_OF_V1(versions_text),
        L"%u", Versions);
    updated = File_HistorySetMetadataField(
        text, L"versions", versions_text);
    if (!updated) {
        Dll_Free(text);
        return STATUS_INVALID_PARAMETER;
    }

    status = File_HistoryWriteTextAtomic(Marker, updated, TRUE);
    Dll_Free(updated);
    Dll_Free(text);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryAdjustMarkerVersions
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryAdjustMarkerVersions(
    const WCHAR *TruePath, LONG Delta)
{
    WCHAR artifact[80];
    WCHAR *marker;
    ULONG versions;
    NTSTATUS status;

    marker = File_HistoryFindMarker(
        TruePath, artifact, RTL_NUMBER_OF_V1(artifact), &versions, FALSE);
    if (!marker)
        return STATUS_OBJECT_NAME_NOT_FOUND;

    if (Delta < 0) {
        ULONGLONG decrement = -(LONGLONG)Delta;

        if (versions != 0 && versions != FILE_HISTORY_ULONG_MAX) {
            if (decrement >= versions)
                versions = 0;
            else
                versions -= (ULONG)decrement;
        }
    }
    else if (Delta > 0 && versions != FILE_HISTORY_ULONG_MAX) {
        if ((ULONG)Delta > FILE_HISTORY_ULONG_MAX - versions)
            versions = FILE_HISTORY_ULONG_MAX;
        else
            versions += (ULONG)Delta;
    }

    status = File_HistoryUpdateMarkerVersions(marker, versions);
    Dll_Free(marker);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryCreateDeltaMutex
//---------------------------------------------------------------------------


static _FX HANDLE File_HistoryCreateDeltaMutexEx(DWORD Timeout)
{
    WCHAR *name;
    HANDLE mutex;
    DWORD wait_result;
    ULONG length;

    length = wcslen(Dll_BoxName) + 48;
    name = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!name)
        return NULL;

    Sbie_snwprintf(name, length,
        L"Sandboxie_FileHistoryDelta_%s", Dll_BoxName);
    mutex = CreateMutex(NULL, FALSE, name);
    Dll_Free(name);
    if (!mutex)
        return NULL;

    wait_result = WaitForSingleObject(mutex, Timeout);
    if (wait_result != WAIT_OBJECT_0 && wait_result != WAIT_ABANDONED) {
        CloseHandle(mutex);
        return NULL;
    }
    return mutex;
}


static _FX HANDLE File_HistoryCreateDeltaMutex(void)
{
    return File_HistoryCreateDeltaMutexEx(INFINITE);
}


//---------------------------------------------------------------------------
// File_HistoryCreateMutex
//---------------------------------------------------------------------------


static _FX HANDLE File_HistoryCreateMutexEx(
    const WCHAR *TruePath, DWORD Timeout)
{
    WCHAR *name;
    HANDLE mutex;
    DWORD wait_result;
    ULONG length;

    length = wcslen(Dll_BoxName) + 40;
    name = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!name)
        return NULL;

    Sbie_snwprintf(name, length, L"Sandboxie_FileHistory_%s_%016I64X",
        Dll_BoxName, File_HistoryHashPath(TruePath));
    mutex = CreateMutex(NULL, FALSE, name);
    Dll_Free(name);
    if (!mutex)
        return NULL;

    wait_result = WaitForSingleObject(mutex, Timeout);
    if (wait_result != WAIT_OBJECT_0 && wait_result != WAIT_ABANDONED) {
        if (wait_result == WAIT_TIMEOUT)
            File_HistoryLogWarning(
                L"File-history mutex", STATUS_TIMEOUT, TruePath);
        CloseHandle(mutex);
        return NULL;
    }

    return mutex;
}


static _FX HANDLE File_HistoryCreateMutex(const WCHAR *TruePath)
{
    return File_HistoryCreateMutexEx(
        TruePath, FILE_HISTORY_MUTEX_TIMEOUT_MS);
}


//---------------------------------------------------------------------------
// File_HistoryReleaseMutex
//---------------------------------------------------------------------------


static _FX VOID File_HistoryReleaseMutex(HANDLE Mutex)
{
    if (Mutex) {
        ReleaseMutex(Mutex);
        CloseHandle(Mutex);
    }
}


//---------------------------------------------------------------------------
// File_HistoryCreateLimitMutex
//---------------------------------------------------------------------------


static _FX HANDLE File_HistoryCreateLimitMutexEx(
    BOOLEAN *Abandoned, DWORD Timeout)
{
    WCHAR *name;
    HANDLE mutex;
    DWORD wait_result;
    ULONG length;

    if (Abandoned)
        *Abandoned = FALSE;

    length = wcslen(Dll_BoxName) + 40;
    name = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!name)
        return NULL;

    Sbie_snwprintf(name, length, L"Sandboxie_FileHistoryLimit_%s",
        Dll_BoxName);
    mutex = CreateMutex(NULL, FALSE, name);
    Dll_Free(name);
    if (!mutex)
        return NULL;

    wait_result = WaitForSingleObject(mutex, Timeout);
    if (wait_result != WAIT_OBJECT_0 && wait_result != WAIT_ABANDONED) {
        CloseHandle(mutex);
        return NULL;
    }
    if (wait_result == WAIT_ABANDONED && Abandoned)
        *Abandoned = TRUE;

    return mutex;
}


static _FX HANDLE File_HistoryCreateLimitMutex(BOOLEAN *Abandoned)
{
    return File_HistoryCreateLimitMutexEx(
        Abandoned, FILE_HISTORY_MUTEX_TIMEOUT_MS);
}


//---------------------------------------------------------------------------
// File_HistoryCreateMutexPair
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryCreateMutexPair(
    const WCHAR *OldTruePath, const WCHAR *NewTruePath,
    HANDLE *OldMutex, HANDLE *NewMutex)
{
    ULONGLONG old_hash = File_HistoryHashPath(OldTruePath);
    ULONGLONG new_hash = File_HistoryHashPath(NewTruePath);

    *OldMutex = NULL;
    *NewMutex = NULL;

    if (old_hash <= new_hash) {
        *OldMutex = File_HistoryCreateMutexEx(
            OldTruePath, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
        if (*OldMutex)
            *NewMutex = File_HistoryCreateMutexEx(
                NewTruePath, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
    }
    else {
        *NewMutex = File_HistoryCreateMutexEx(
            NewTruePath, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
        if (*NewMutex)
            *OldMutex = File_HistoryCreateMutexEx(
                OldTruePath, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
    }

    if (!*OldMutex || !*NewMutex) {
        File_HistoryReleaseMutex(*NewMutex);
        File_HistoryReleaseMutex(*OldMutex);
        *OldMutex = NULL;
        *NewMutex = NULL;
        return FALSE;
    }

    return TRUE;
}


//---------------------------------------------------------------------------
// File_HistoryInitNotices
//---------------------------------------------------------------------------


static _FX VOID File_HistoryInitNotices(void)
{
    WCHAR *name;
    ULONG length;

    length = wcslen(Dll_BoxName) + 96;
    name = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!name)
        return;

    Sbie_snwprintf(name, length,
        L"Sandboxie_FileHistoryNotice_%s_%08X",
        Dll_BoxName, Dll_SessionId);
    File_HistoryNoticeHandle = CreateFileMapping(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(LONG), name);

    if (File_HistoryNoticeHandle) {
        File_HistoryNoticeFlags = MapViewOfFile(
            File_HistoryNoticeHandle, FILE_MAP_ALL_ACCESS,
            0, 0, sizeof(LONG));
        if (!File_HistoryNoticeFlags) {
            CloseHandle(File_HistoryNoticeHandle);
            File_HistoryNoticeHandle = NULL;
        }
    }

    Sbie_snwprintf(name, length,
        L"Sandboxie_FileHistoryUsageV1_%s_%08X",
        Dll_BoxName, Dll_SessionId);
    File_HistoryUsageHandle = CreateFileMapping(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
        sizeof(FILE_HISTORY_USAGE_STATE), name);
    if (File_HistoryUsageHandle) {
        File_HistoryUsageState = MapViewOfFile(
            File_HistoryUsageHandle, FILE_MAP_ALL_ACCESS,
            0, 0, sizeof(FILE_HISTORY_USAGE_STATE));
        if (!File_HistoryUsageState) {
            CloseHandle(File_HistoryUsageHandle);
            File_HistoryUsageHandle = NULL;
        }
    }
    Dll_Free(name);
}


//---------------------------------------------------------------------------
// File_HistoryClaimNotice
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryClaimNotice(LONG Notice)
{
    volatile LONG *flags = File_HistoryNoticeFlags
        ? File_HistoryNoticeFlags : &File_HistoryLocalNoticeFlags;
    LONG old_flags;

    while (1) {
        old_flags = InterlockedCompareExchange(flags, 0, 0);
        if (old_flags & Notice)
            return FALSE;
        if (InterlockedCompareExchange(
                flags, old_flags | Notice, old_flags) == old_flags)
            return TRUE;
    }
}


//---------------------------------------------------------------------------
// File_HistoryGetUsageState
//---------------------------------------------------------------------------


static _FX FILE_HISTORY_USAGE_STATE *File_HistoryGetUsageState(void)
{
    return File_HistoryUsageState;
}


//---------------------------------------------------------------------------
// File_HistoryInvalidateUsage
//---------------------------------------------------------------------------


static _FX VOID File_HistoryInvalidateUsage(void)
{
    FILE_HISTORY_USAGE_STATE *state = File_HistoryGetUsageState();

    if (state)
        InterlockedExchange(&state->Initialized, 0);
}


//---------------------------------------------------------------------------
// File_HistoryLogWarning
//---------------------------------------------------------------------------


static _FX VOID File_HistoryLogWarning(
    const WCHAR *Operation, NTSTATUS Status, const WCHAR *Path)
{
    if (!File_HistoryLogWarnings)
        return;
    if (!File_HistoryClaimNotice(FILE_HISTORY_NOTICE_WARNING))
        return;

    if (Path) {
        SbieApi_Log(2228,
            L"%S failed with status %08X. The application operation "
            L"continued. Further file-history warnings are suppressed for "
            L"this sandbox session. First affected path: %S",
            Operation, Status, Path);
    }
    else {
        SbieApi_Log(2228,
            L"%S failed with status %08X. Further file-history warnings "
            L"are suppressed for this sandbox session.",
            Operation, Status);
    }
}


//---------------------------------------------------------------------------
// File_HistoryLogLimit
//---------------------------------------------------------------------------


static _FX VOID File_HistoryLogLimit(const WCHAR *Path, const WCHAR *LimitName)
{
    if (!File_HistoryLogWarnings)
        return;
    if (!File_HistoryClaimNotice(FILE_HISTORY_NOTICE_LIMIT))
        return;

    SbieApi_Log(2229,
        L"New evidence is being skipped because the %S limit was reached. "
        L"Existing evidence is retained and the application operation "
        L"continues. Further limit notices are suppressed for this sandbox "
        L"session. First affected path: %S",
        LimitName, Path);
}


//---------------------------------------------------------------------------
// File_HistoryUsageReached
//---------------------------------------------------------------------------


static _FX const WCHAR *File_HistoryUsageReached(
    ULONG Versions, ULONGLONG Size,
    ULONG MaxVersions, ULONGLONG MaxSize,
    ULONGLONG AdditionalSize)
{
    if (MaxVersions && Versions >= MaxVersions)
        return L"total version count";
    if (MaxSize && (Size >= MaxSize || AdditionalSize > MaxSize - Size))
        return L"total history size";
    return NULL;
}


//---------------------------------------------------------------------------
// File_HistoryCommitUsage
//---------------------------------------------------------------------------


static _FX VOID File_HistoryCommitUsage(ULONGLONG AdditionalSize)
{
    FILE_HISTORY_USAGE_STATE *state = File_HistoryGetUsageState();

    if (!state ||
            InterlockedCompareExchange(&state->Initialized, 0, 0) != 1)
        return;

    if (AdditionalSize && state->Versions != FILE_HISTORY_ULONG_MAX)
        ++state->Versions;
    if (FILE_HISTORY_ULONGLONG_MAX - state->Size < AdditionalSize)
        state->Size = FILE_HISTORY_ULONGLONG_MAX;
    else
        state->Size += AdditionalSize;
}


//---------------------------------------------------------------------------
// File_HistoryAddDirectoryUsage
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryAddDirectoryUsage(
    const WCHAR *Path, ULONG *Versions, ULONGLONG *Size,
    ULONG MaxVersions)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    FILE_DIRECTORY_INFORMATION *info;
    HANDLE handle;
    NTSTATUS status;
    BOOLEAN restart = TRUE;
    ULONG info_len;

    if (MaxVersions && *Versions >= MaxVersions)
        return STATUS_QUOTA_EXCEEDED;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, Path);
    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (!NT_SUCCESS(status) ||
            (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        NtClose(handle);
        return NT_SUCCESS(status) ? STATUS_ACCESS_DENIED : status;
    }

    info_len = 4096;
    info = Dll_AllocTemp(info_len);
    if (!info) {
        NtClose(handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    while (1) {
        ULONG name_len;
        ULONGLONG file_size;

        status = __sys_NtQueryDirectoryFile(
            handle, NULL, NULL, NULL, &iosb,
            info, info_len, FileDirectoryInformation,
            TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(status))
            break;

        name_len = info->FileNameLength / sizeof(WCHAR);
        if ((info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                name_len < 4 ||
                _wcsnicmp(info->FileName + name_len - 4, L".bin", 4) != 0) {
            continue;
        }

        file_size = info->EndOfFile.QuadPart > 0
                  ? (ULONGLONG)info->EndOfFile.QuadPart : 0;
        if (file_size && *Versions != FILE_HISTORY_ULONG_MAX)
            ++*Versions;
        if (FILE_HISTORY_ULONGLONG_MAX - *Size < file_size)
            *Size = FILE_HISTORY_ULONGLONG_MAX;
        else
            *Size += file_size;

        if (MaxVersions && *Versions >= MaxVersions) {
            status = STATUS_QUOTA_EXCEEDED;
            break;
        }
    }

    Dll_Free(info);
    NtClose(handle);
    return status == STATUS_NO_MORE_FILES ? STATUS_SUCCESS : status;
}


//---------------------------------------------------------------------------
// File_HistoryQueryUsage
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryQueryUsage(
    ULONG *Versions, ULONGLONG *Size)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    FILE_DIRECTORY_INFORMATION *info;
    HANDLE handle;
    NTSTATUS status;
    BOOLEAN restart = TRUE;
    ULONG info_len;

    *Versions = 0;
    *Size = 0;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, File_HistoryArtifacts);
    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (!NT_SUCCESS(status) ||
            (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        NtClose(handle);
        return NT_SUCCESS(status) ? STATUS_ACCESS_DENIED : status;
    }

    info_len = 4096;
    info = Dll_AllocTemp(info_len);
    if (!info) {
        NtClose(handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    while (1) {
        WCHAR artifact[80];
        WCHAR *artifact_path;
        ULONG name_len;
        ULONG length;

        status = __sys_NtQueryDirectoryFile(
            handle, NULL, NULL, NULL, &iosb,
            info, info_len, FileDirectoryInformation,
            TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(status))
            break;

        name_len = info->FileNameLength / sizeof(WCHAR);
        if (!(info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                name_len >= RTL_NUMBER_OF_V1(artifact)) {
            continue;
        }

        wmemcpy(artifact, info->FileName, name_len);
        artifact[name_len] = L'\0';
        if (!File_HistoryValidArtifact(artifact))
            continue;

        length = wcslen(File_HistoryArtifacts) + name_len + 2;
        artifact_path = Dll_AllocTemp(length * sizeof(WCHAR));
        if (!artifact_path) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        Sbie_snwprintf(artifact_path, length, L"%s\\%s",
            File_HistoryArtifacts, artifact);
        status = File_HistoryAddDirectoryUsage(
            artifact_path, Versions, Size, 0);
        Dll_Free(artifact_path);
        if (!NT_SUCCESS(status))
            break;
    }

    Dll_Free(info);
    NtClose(handle);
    return status == STATUS_NO_MORE_FILES ? STATUS_SUCCESS : status;
}


//---------------------------------------------------------------------------
// File_HistoryCheckLimits
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryCheckLimits(
    const WCHAR *Marker, ULONG *Versions, BOOLEAN CheckFileLimit,
    ULONG FileLimit, ULONGLONG AdditionalSize, HANDLE *Mutex,
    const WCHAR **LimitName)
{
    HANDLE mutex;
    NTSTATUS status;
    FILE_HISTORY_USAGE_STATE *usage_state;
    ULONG versions;
    ULONGLONG size;
    ULONG usage_attempts = 0;
    BOOLEAN abandoned;

    *Mutex = NULL;
    versions = 0;
    size = 0;
    if (!AdditionalSize)
        return STATUS_SUCCESS;
    if (File_HistoryMaxFileSize &&
            AdditionalSize > File_HistoryMaxFileSize) {
        *LimitName = L"individual file size";
        return STATUS_FILE_TOO_LARGE;
    }

    if (!CheckFileLimit &&
            !File_HistoryMaxVersionsTotal &&
            !File_HistoryMaxSizeTotal &&
            !File_HistoryGetUsageState())
        return STATUS_SUCCESS;

    mutex = File_HistoryCreateLimitMutex(&abandoned);
    if (!mutex)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (CheckFileLimit && Marker) {
        WCHAR *counter = File_HistoryGetMarkerCounter(Marker);

        if (counter) {
            ULONG current_versions;

            if (NT_SUCCESS(File_HistoryReadCounterVersions(
                    counter, &current_versions))) {
                *Versions = current_versions;
            }
            Dll_Free(counter);
        }
        if (FileLimit && *Versions >= FileLimit) {
            *LimitName = L"per-file version count";
            File_HistoryReleaseMutex(mutex);
            return STATUS_QUOTA_EXCEEDED;
        }
    }

    // Build aggregate usage once per box and session.
    // Captures update it under this mutex; pending removals invalidate it.
    usage_state = File_HistoryGetUsageState();
    if (abandoned && usage_state)
        InterlockedExchange(&usage_state->Initialized, 0);
    if (!usage_state) {
        status = File_HistoryQueryUsage(&versions, &size);
    }
    else {
        while (1) {
            if (InterlockedCompareExchange(
                    &usage_state->Initialized, 0, 0) == 1) {
                versions = usage_state->Versions;
                size = usage_state->Size;
                status = STATUS_SUCCESS;
                break;
            }

            // Publish the scan only if no removal invalidated it.
            InterlockedExchange(&usage_state->Initialized, -1);
            status = File_HistoryQueryUsage(&versions, &size);
            if (!NT_SUCCESS(status)) {
                InterlockedCompareExchange(
                    &usage_state->Initialized, 0, -1);
                break;
            }

            usage_state->Versions = versions;
            usage_state->Size = size;
            if (InterlockedCompareExchange(
                    &usage_state->Initialized, 1, -1) == -1)
                break;
            if (++usage_attempts >= FILE_HISTORY_USAGE_SCAN_ATTEMPTS)
                break;
        }
    }
    if (NT_SUCCESS(status)) {
        *LimitName = File_HistoryUsageReached(versions, size,
            File_HistoryMaxVersionsTotal,
            File_HistoryMaxSizeTotal, AdditionalSize);
        if (*LimitName)
            status = STATUS_QUOTA_EXCEEDED;
    }

    if (!NT_SUCCESS(status)) {
        File_HistoryReleaseMutex(mutex);
        return status;
    }

    *Mutex = mutex;
    return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// File_HistoryTrackCreated
//---------------------------------------------------------------------------


static _FX VOID File_HistoryTrackCreatedEx(
    const WCHAR *TruePath, const WCHAR *CopyPath, HANDLE FileHandle,
    const WCHAR *Origin)
{
    FILE_INTERNAL_INFORMATION internal;
    FILE_BASIC_INFORMATION basic;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    IO_STATUS_BLOCK iosb;
    WCHAR artifact[80];
    WCHAR *marker;
    WCHAR *artifact_path;
    WCHAR *text;
    WCHAR *escaped_true = NULL;
    WCHAR *escaped_dos = NULL;
    WCHAR *escaped_copy = NULL;
    WCHAR *escaped_copy_dos = NULL;
    WCHAR *escaped_image = NULL;
    WCHAR *counter;
    WCHAR *updated;
    HANDLE mutex;
    FILETIME now;
    NTSTATUS status;
    ULONG length;
    ULONG versions;

    if (!File_HistoryMatches(TruePath, NULL))
        return;

    mutex = File_HistoryCreateMutex(TruePath);
    if (!mutex)
        return;

    marker = File_HistoryFindMarker(
        TruePath, artifact, RTL_NUMBER_OF_V1(artifact), &versions, TRUE);
    if (!marker) {
        File_HistoryReleaseMutex(mutex);
        return;
    }
    counter = File_HistoryGetMarkerCounter(marker);

    status = __sys_NtQueryInformationFile(
        FileHandle, &iosb, &internal, sizeof(internal),
        FileInternalInformation);
    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            FileHandle, &iosb, &taginfo, sizeof(taginfo),
            FileAttributeTagInformation);
    }
    if (NT_SUCCESS(status) &&
            (taginfo.FileAttributes &
             (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        status = STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            FileHandle, &iosb, &basic, sizeof(basic),
            FileBasicInformation);
    }
    if (!NT_SUCCESS(status)) {
        Dll_Free(marker);
        if (counter)
            Dll_Free(counter);
        File_HistoryReleaseMutex(mutex);
        return;
    }

    GetSystemTimeAsFileTime(&now);
    Sbie_snwprintf(artifact, RTL_NUMBER_OF_V1(artifact),
        L"%016I64X-%016I64X-%08X-%08X",
        internal.IndexNumber.QuadPart,
        ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime,
        Dll_ProcessId, InterlockedIncrement(&File_HistorySequence));

    length = wcslen(File_HistoryArtifacts) + wcslen(artifact) + 2;
    artifact_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!artifact_path) {
        Dll_Free(marker);
        if (counter)
            Dll_Free(counter);
        File_HistoryReleaseMutex(mutex);
        return;
    }
    Sbie_snwprintf(artifact_path, length, L"%s\\%s",
        File_HistoryArtifacts, artifact);

    status = File_HistoryCreateDirectory(artifact_path);
    if (NT_SUCCESS(status)) {
        escaped_true = File_JournalEscapeField_internal(TruePath);
        escaped_dos = File_HistoryEscapeDosPath(TruePath);
        escaped_copy = File_HistoryEscapeCopyPath(CopyPath, FALSE);
        escaped_copy_dos = File_HistoryEscapeCopyPath(CopyPath, TRUE);
        escaped_image = File_JournalEscapeField_internal(Dll_ImageName);
        if (escaped_true && escaped_dos && escaped_copy &&
                escaped_copy_dos && escaped_image) {
            length = wcslen(artifact) + wcslen(escaped_true) +
                     wcslen(escaped_dos) + wcslen(escaped_copy) +
                     wcslen(escaped_copy_dos) +
                     wcslen(escaped_image) +
                     (counter ? wcslen(counter) + 32 : 0) + 160;
            text = Dll_AllocTemp(length * sizeof(WCHAR));
        }
        else
            text = NULL;
        if (text) {
            Sbie_snwprintf(text, length,
                L"artifact=%s\r\npath=%s\r\ndos_path=%s\r\n"
                L"copy_path=%s\r\ncopy_dos_path=%s\r\n"
                L"created=%016I64X\r\npid=%u\r\nimage=%s\r\n"
                L"versions=%u\r\n",
                artifact, escaped_true, escaped_dos,
                escaped_copy, escaped_copy_dos,
                basic.CreationTime.QuadPart, Dll_ProcessId, escaped_image,
                versions);
            if (counter) {
                updated = File_HistoryAppendMetadataField(
                    text, L"counter", counter);
                Dll_Free(text);
                text = updated;
            }
            if (text) {
                updated = File_HistoryAppendMetadataField(
                    text, L"origin", Origin);
                Dll_Free(text);
                text = updated;
            }
            if (text)
                status = File_HistoryWriteTextAtomic(
                    marker, text, TRUE);
            else
                status = STATUS_INSUFFICIENT_RESOURCES;
            Dll_Free(text);
        }
        else
            status = STATUS_INSUFFICIENT_RESOURCES;
        if (escaped_true)
            Dll_Free(escaped_true);
        if (escaped_dos)
            Dll_Free(escaped_dos);
        if (escaped_copy)
            Dll_Free(escaped_copy);
        if (escaped_copy_dos)
            Dll_Free(escaped_copy_dos);
        if (escaped_image)
            Dll_Free(escaped_image);
    }

    if (!NT_SUCCESS(status))
        File_HistoryLogWarning(L"Tracking metadata", status, TruePath);

    Dll_Free(artifact_path);
    Dll_Free(marker);
    if (counter)
        Dll_Free(counter);
    File_HistoryReleaseMutex(mutex);
}


static _FX VOID File_HistoryTrackCreated(
    const WCHAR *TruePath, const WCHAR *CopyPath, HANDLE FileHandle)
{
    File_HistoryTrackCreatedEx(TruePath, CopyPath, FileHandle, L"created");
}


//---------------------------------------------------------------------------
// File_HistoryTrackMigrated
//---------------------------------------------------------------------------


static _FX VOID File_HistoryTrackMigrated(
    const WCHAR *TruePath, const WCHAR *CopyPath, BOOLEAN ContentMigrated)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    HANDLE handle = NULL;
    NTSTATUS status;

    if (!File_HistoryCaptureMigrated || !File_HistoryMatches(TruePath, NULL))
        return;

    RtlInitUnicodeString(&objname, CopyPath);
    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, Secure_NormalSD);
    status = __sys_NtCreateFile(
        &handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return;

    File_HistoryTrackCreatedEx(TruePath, CopyPath, handle,
        ContentMigrated ? L"migrated-content" : L"migrated-empty");
    __sys_NtClose(handle);
    if (File_HistoryCaptureMigrated && ContentMigrated)
        File_HistoryCapture(TruePath, CopyPath, L"migrate");
}


//---------------------------------------------------------------------------
// File_HistoryCopyFile
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistorySameGenerationInfo(
    const FILE_NETWORK_OPEN_INFORMATION *First,
    const FILE_NETWORK_OPEN_INFORMATION *Second)
{
    return First->EndOfFile.QuadPart == Second->EndOfFile.QuadPart &&
           First->LastWriteTime.QuadPart == Second->LastWriteTime.QuadPart &&
           First->ChangeTime.QuadPart == Second->ChangeTime.QuadPart &&
           First->FileAttributes == Second->FileAttributes;
}


static _FX BOOLEAN File_HistoryHashHandle(
    HANDLE Source, const FILE_NETWORK_OPEN_INFORMATION *ExpectedInfo,
    UCHAR Hash[FILE_HISTORY_SHA256_SIZE])
{
    FILE_NETWORK_OPEN_INFORMATION current_info;
    FILE_NETWORK_OPEN_INFORMATION final_info;
    FILE_HISTORY_HASH_CONTEXT hash_context;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER offset;
    UCHAR *buffer = NULL;
    NTSTATUS status;
    BOOLEAN hashing;

    memzero(&hash_context, sizeof(hash_context));
    hashing = File_HistoryInitHash(&hash_context);
    if (!hashing)
        return FALSE;

    status = __sys_NtQueryInformationFile(
        Source, &iosb, &current_info, sizeof(current_info),
        FileNetworkOpenInformation);
    if (!NT_SUCCESS(status))
        goto finish;
    if (!File_HistorySameGenerationInfo(ExpectedInfo, &current_info)) {
        status = STATUS_RETRY;
        goto finish;
    }

    if (current_info.EndOfFile.QuadPart > 0) {
        buffer = Dll_AllocTemp(FILE_HISTORY_COPY_BUFFER);
        if (!buffer) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto finish;
        }
    }

    offset.QuadPart = 0;
    while ((ULONGLONG)offset.QuadPart <
            (ULONGLONG)current_info.EndOfFile.QuadPart) {
        ULONGLONG remaining =
            current_info.EndOfFile.QuadPart - offset.QuadPart;
        ULONG length = remaining > FILE_HISTORY_COPY_BUFFER
                     ? FILE_HISTORY_COPY_BUFFER : (ULONG)remaining;

        status = __sys_NtReadFile(
            Source, NULL, NULL, NULL, &iosb,
            buffer, length, &offset, NULL);
        if (!NT_SUCCESS(status))
            goto finish;
        if (!iosb.Information) {
            status = STATUS_END_OF_FILE;
            goto finish;
        }

        length = (ULONG)iosb.Information;
        if (!File_HistoryUpdateHash(&hash_context, buffer, length)) {
            status = STATUS_UNSUCCESSFUL;
            hashing = FALSE;
            goto finish;
        }
        offset.QuadPart += length;
    }

    status = __sys_NtQueryInformationFile(
        Source, &iosb, &final_info, sizeof(final_info),
        FileNetworkOpenInformation);
    if (!NT_SUCCESS(status) ||
            !File_HistorySameGenerationInfo(&current_info, &final_info)) {
        status = STATUS_RETRY;
        goto finish;
    }

    if (hashing && !File_HistoryFinishHash(&hash_context, Hash)) {
        status = STATUS_UNSUCCESSFUL;
        hashing = FALSE;
    }

finish:
    if (buffer)
        Dll_Free(buffer);
    File_HistoryFreeHash(&hash_context);
    return NT_SUCCESS(status) && hashing;
}


static _FX NTSTATUS File_HistoryCopyFile(
    const WCHAR *SourcePath, const WCHAR *TargetPath,
    FILE_NETWORK_OPEN_INFORMATION *SourceInfo,
    UCHAR Hash[FILE_HISTORY_SHA256_SIZE], BOOLEAN *HashValid,
    const FILE_HISTORY_CLOSE *ExpectedClose)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_BASIC_INFORMATION basic;
    FILE_NETWORK_OPEN_INFORMATION expected_info;
    FILE_NETWORK_OPEN_INFORMATION current_info;
    FILE_NETWORK_OPEN_INFORMATION final_info;
    LARGE_INTEGER offset;
    HANDLE source = ExpectedClose ? ExpectedClose->SourceHandle : NULL;
    HANDLE target = NULL;
    NTSTATUS status;
    UCHAR *buffer;
    FILE_HISTORY_HASH_CONTEXT hash_context;
    BOOLEAN hashing;

    *HashValid = FALSE;
    memzero(&hash_context, sizeof(hash_context));
    expected_info = *SourceInfo;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, Secure_NormalSD);

    //
    // Empty files never need a source open.  Skipping the open entirely
    // avoids sharing violations when the application holds the file with
    // ShareMode: None (exclusive), which is common for temporary/scratch
    // files created by Chrome and similar applications.
    //
    if (SourceInfo->EndOfFile.QuadPart == 0 && !ExpectedClose) {
        FILE_NETWORK_OPEN_INFORMATION verify_info;

        RtlInitUnicodeString(&objname, TargetPath);
        status = __sys_NtCreateFile(
            &target, FILE_GENERIC_WRITE | SYNCHRONIZE,
            &objattrs, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_VALID_FLAGS, FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
            FILE_OPEN_REPARSE_POINT, NULL, 0);
        if (!NT_SUCCESS(status)) {
            File_HistoryDeleteFile(TargetPath);
            return status;
        }

        //
        // The source may have been written between the initial
        // NtQueryFullAttributesFile in File_HistoryCapture and
        // this fast path.  Re-query to detect a generation change.
        //
        RtlInitUnicodeString(&objname, SourcePath);
        status = __sys_NtQueryFullAttributesFile(&objattrs, &verify_info);
        if (!NT_SUCCESS(status) ||
                !File_HistorySameGenerationInfo(SourceInfo, &verify_info)) {
            NtClose(target);
            File_HistoryDeleteFile(TargetPath);
            return NT_SUCCESS(status) ? STATUS_RETRY : status;
        }
        *SourceInfo = verify_info;

        {
            NTSTATUS attr_status;

            basic.CreationTime = SourceInfo->CreationTime;
            basic.LastAccessTime = SourceInfo->LastAccessTime;
            basic.LastWriteTime = SourceInfo->LastWriteTime;
            basic.ChangeTime = SourceInfo->ChangeTime;
            basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            attr_status = __sys_NtSetInformationFile(
                target, &iosb, &basic, sizeof(basic),
                FileBasicInformation);
            if (!NT_SUCCESS(attr_status))
                File_HistoryLogWarning(
                    L"Preserving file attributes",
                    attr_status, SourcePath);
        }

        // SHA-256 of the empty string
        static const UCHAR empty_hash[FILE_HISTORY_SHA256_SIZE] = {
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
            0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
            0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
            0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
        };
        memcpy(Hash, empty_hash, FILE_HISTORY_SHA256_SIZE);
        *HashValid = TRUE;
        NtClose(target);
        return status;
    }

    RtlInitUnicodeString(&objname, SourcePath);

    if (!ExpectedClose) {
        ULONG sharing_retries;

        for (sharing_retries = 0; ; ++sharing_retries) {
            status = __sys_NtCreateFile(
                &source, FILE_GENERIC_READ | SYNCHRONIZE,
                &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
                FILE_OPEN_REPARSE_POINT, NULL, 0);
            if (status != STATUS_SHARING_VIOLATION ||
                    sharing_retries >= FILE_HISTORY_SHARING_RETRY_ATTEMPTS)
                break;
            Sleep(FILE_HISTORY_SHARING_RETRY_DELAY_MS
                  * (sharing_retries + 1));
        }
        if (!NT_SUCCESS(status))
            return status;
    }

    status = __sys_NtQueryInformationFile(
        source, &iosb, &current_info, sizeof(current_info),
        FileNetworkOpenInformation);
    if (!NT_SUCCESS(status))
        goto finish;
    if (ExpectedClose) {
        FILE_INTERNAL_INFORMATION internal;
        status = __sys_NtQueryInformationFile(source, &iosb, &internal,
            sizeof(internal), FileInternalInformation);
        if (!NT_SUCCESS(status))
            goto finish;
        if ((ULONGLONG)internal.IndexNumber.QuadPart != ExpectedClose->FileId ||
                current_info.CreationTime.QuadPart != ExpectedClose->CreationTime) {
            status = STATUS_OBJECT_TYPE_MISMATCH;
            goto finish;
        }
    }
    if (!File_HistorySameGenerationInfo(&expected_info, &current_info)) {
        status = STATUS_RETRY;
        goto finish;
    }
    *SourceInfo = current_info;

    if (SourceInfo->FileAttributes &
            (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
        status = STATUS_ACCESS_DENIED;
        goto finish;
    }

    RtlInitUnicodeString(&objname, TargetPath);
    status = __sys_NtCreateFile(
        &target, FILE_GENERIC_WRITE | SYNCHRONIZE,
        &objattrs, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_VALID_FLAGS, FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        goto finish;

    buffer = Dll_AllocTemp(FILE_HISTORY_COPY_BUFFER);
    if (!buffer) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto finish;
    }

    hashing = File_HistoryInitHash(&hash_context);
    offset.QuadPart = 0;
    while ((ULONGLONG)offset.QuadPart <
            (ULONGLONG)SourceInfo->EndOfFile.QuadPart) {
        ULONGLONG remaining =
            SourceInfo->EndOfFile.QuadPart - offset.QuadPart;
        ULONG length = remaining > FILE_HISTORY_COPY_BUFFER
                     ? FILE_HISTORY_COPY_BUFFER : (ULONG)remaining;

        status = __sys_NtReadFile(
            source, NULL, NULL, NULL, &iosb,
            buffer, length, &offset, NULL);
        if (!NT_SUCCESS(status))
            break;
        if (!iosb.Information) {
            status = STATUS_END_OF_FILE;
            break;
        }

        length = (ULONG)iosb.Information;
        status = __sys_NtWriteFile(
            target, NULL, NULL, NULL, &iosb,
            buffer, length, &offset, NULL);
        if (!NT_SUCCESS(status) || iosb.Information != length) {
            if (NT_SUCCESS(status))
                status = STATUS_DISK_FULL;
            break;
        }

        if (hashing &&
                !File_HistoryUpdateHash(&hash_context, buffer, length))
            hashing = FALSE;
        offset.QuadPart += length;
    }

    Dll_Free(buffer);

    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            source, &iosb, &final_info, sizeof(final_info),
            FileNetworkOpenInformation);
        if (NT_SUCCESS(status) &&
                !File_HistorySameGenerationInfo(SourceInfo, &final_info))
            status = STATUS_RETRY;
    }

    if (NT_SUCCESS(status)) {
        NTSTATUS attr_status;

        basic.CreationTime = SourceInfo->CreationTime;
        basic.LastAccessTime = SourceInfo->LastAccessTime;
        basic.LastWriteTime = SourceInfo->LastWriteTime;
        basic.ChangeTime = SourceInfo->ChangeTime;
        basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        attr_status = __sys_NtSetInformationFile(
            target, &iosb, &basic, sizeof(basic), FileBasicInformation);
        if (!NT_SUCCESS(attr_status))
            File_HistoryLogWarning(
                L"Preserving file attributes", attr_status, SourcePath);
    }

    if (NT_SUCCESS(status) && hashing)
        *HashValid = File_HistoryFinishHash(&hash_context, Hash);
    else
        File_HistoryFreeHash(&hash_context);

finish:
    File_HistoryFreeHash(&hash_context);
    if (target)
        NtClose(target);
    if (source && !ExpectedClose)
        NtClose(source);
    if (!NT_SUCCESS(status))
        File_HistoryDeleteFile(TargetPath);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryFilesEqual
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryFilesEqualEx(
    const WCHAR *FirstPath, const WCHAR *SecondPath, HANDLE FirstHandle)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb1;
    IO_STATUS_BLOCK iosb2;
    FILE_STANDARD_INFORMATION info1;
    FILE_STANDARD_INFORMATION info2;
    LARGE_INTEGER offset;
    HANDLE first = FirstHandle;
    HANDLE second = NULL;
    UCHAR *buffer1 = NULL;
    UCHAR *buffer2 = NULL;
    NTSTATUS status;
    BOOLEAN equal = FALSE;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!FirstHandle) {
        RtlInitUnicodeString(&objname, FirstPath);
        status = __sys_NtCreateFile(
            &first, FILE_GENERIC_READ | SYNCHRONIZE,
            &objattrs, &iosb1, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
            FILE_OPEN_REPARSE_POINT, NULL, 0);
        if (!NT_SUCCESS(status))
            goto finish;
    }

    RtlInitUnicodeString(&objname, SecondPath);
    status = __sys_NtCreateFile(
        &second, FILE_GENERIC_READ | SYNCHRONIZE,
        &objattrs, &iosb2, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        goto finish;

    status = __sys_NtQueryInformationFile(
        first, &iosb1, &info1, sizeof(info1), FileStandardInformation);
    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            second, &iosb2, &info2, sizeof(info2), FileStandardInformation);
    }
    if (!NT_SUCCESS(status) ||
            info1.EndOfFile.QuadPart != info2.EndOfFile.QuadPart)
        goto finish;

    buffer1 = Dll_AllocTemp(FILE_HISTORY_COPY_BUFFER);
    buffer2 = Dll_AllocTemp(FILE_HISTORY_COPY_BUFFER);
    if (!buffer1 || !buffer2)
        goto finish;

    equal = TRUE;
    offset.QuadPart = 0;
    while ((ULONGLONG)offset.QuadPart <
            (ULONGLONG)info1.EndOfFile.QuadPart) {
        ULONGLONG remaining = info1.EndOfFile.QuadPart - offset.QuadPart;
        ULONG length = remaining > FILE_HISTORY_COPY_BUFFER
                     ? FILE_HISTORY_COPY_BUFFER : (ULONG)remaining;

        status = __sys_NtReadFile(
            first, NULL, NULL, NULL, &iosb1,
            buffer1, length, &offset, NULL);
        if (NT_SUCCESS(status)) {
            status = __sys_NtReadFile(
                second, NULL, NULL, NULL, &iosb2,
                buffer2, length, &offset, NULL);
        }
        if (!NT_SUCCESS(status) ||
                iosb1.Information != iosb2.Information ||
                iosb1.Information != length ||
                memcmp(buffer1, buffer2, length) != 0) {
            equal = FALSE;
            break;
        }

        offset.QuadPart += length;
    }

finish:
    if (buffer2)
        Dll_Free(buffer2);
    if (buffer1)
        Dll_Free(buffer1);
    if (second)
        NtClose(second);
    if (first && !FirstHandle)
        NtClose(first);
    return equal;
}


static _FX BOOLEAN File_HistoryFilesEqual(
    const WCHAR *FirstPath, const WCHAR *SecondPath)
{
    return File_HistoryFilesEqualEx(FirstPath, SecondPath, NULL);
}


static _FX ULONG File_HistoryProbeCopyBlob(
    const WCHAR *TempPath,
    const UCHAR Hash[FILE_HISTORY_SHA256_SIZE], BOOLEAN HashValid)
{
    WCHAR hash_text[FILE_HISTORY_SHA256_TEXT];
    WCHAR *blob_path;
    FILE_NETWORK_OPEN_INFORMATION info;
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    NTSTATUS status;
    ULONG length;
    BOOLEAN blob_exists = FALSE;

    if (!HashValid || !File_HistoryBlobs)
        return FILE_HISTORY_BLOB_NONE;

    File_HistoryFormatHash(Hash, hash_text);
    length = wcslen(File_HistoryBlobs) + wcslen(hash_text) + 6;
    blob_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!blob_path)
        return FILE_HISTORY_BLOB_NONE;
    Sbie_snwprintf(blob_path, length, L"%s\\%s.bin",
        File_HistoryBlobs, hash_text);

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, blob_path);
    status = __sys_NtQueryFullAttributesFile(&objattrs, &info);
    if (NT_SUCCESS(status)) {
        if (!(info.FileAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
            blob_exists = TRUE;
    }
    else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND ||
            status == STATUS_NO_SUCH_FILE) {
        Dll_Free(blob_path);
        return FILE_HISTORY_BLOB_MISSING;
    }

    if (blob_exists && File_HistoryFilesEqual(TempPath, blob_path)) {
        Dll_Free(blob_path);
        return FILE_HISTORY_BLOB_MATCH;
    }

    Dll_Free(blob_path);
    return blob_exists
        ? FILE_HISTORY_BLOB_EXISTING : FILE_HISTORY_BLOB_NONE;
}


static _FX NTSTATUS File_HistoryPublishCopy(
    const WCHAR *TempPath, const WCHAR *VersionPath,
    const UCHAR Hash[FILE_HISTORY_SHA256_SIZE], BOOLEAN HashValid,
    ULONG BlobState, BOOLEAN *ContentReused)
{
    WCHAR hash_text[FILE_HISTORY_SHA256_TEXT];
    WCHAR *blob_path;
    NTSTATUS status;
    ULONG length;

    *ContentReused = FALSE;
    if ((!HashValid || !File_HistoryBlobs) ||
            (BlobState != FILE_HISTORY_BLOB_MISSING &&
             BlobState != FILE_HISTORY_BLOB_MATCH))
        return File_HistoryRenamePath(TempPath, VersionPath, FALSE);

    File_HistoryFormatHash(Hash, hash_text);
    length = wcslen(File_HistoryBlobs) + wcslen(hash_text) + 6;
    blob_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!blob_path)
        return File_HistoryRenamePath(TempPath, VersionPath, FALSE);
    Sbie_snwprintf(blob_path, length, L"%s\\%s.bin",
        File_HistoryBlobs, hash_text);

    if (BlobState == FILE_HISTORY_BLOB_MISSING) {
        status = File_HistoryCreateHardLink(TempPath, blob_path);
        if (NT_SUCCESS(status)) {
            status = File_HistoryRenamePath(
                TempPath, VersionPath, FALSE);
            if (!NT_SUCCESS(status))
                File_HistoryDeleteFile(blob_path);
            Dll_Free(blob_path);
            return status;
        }
        if (status != STATUS_OBJECT_NAME_COLLISION) {
            Dll_Free(blob_path);
            return File_HistoryRenamePath(TempPath, VersionPath, FALSE);
        }
    }
    else {
        status = File_HistoryCreateHardLink(blob_path, VersionPath);
        if (NT_SUCCESS(status)) {
            File_HistoryDeleteFile(TempPath);
            *ContentReused = TRUE;
            Dll_Free(blob_path);
            return STATUS_SUCCESS;
        }
        if (status == STATUS_OBJECT_NAME_COLLISION) {
            Dll_Free(blob_path);
            return status;
        }
    }

    Dll_Free(blob_path);
    return File_HistoryRenamePath(TempPath, VersionPath, FALSE);
}


//---------------------------------------------------------------------------
// File_HistorySelectCollisionPair
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistorySelectCollisionPair(
    const WCHAR *ArtifactPath,
    const FILE_NETWORK_OPEN_INFORMATION *Info,
    WCHAR *VersionPath, WCHAR *MetaPath, ULONG Length)
{
    FILE_NETWORK_OPEN_INFORMATION existing_info;
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    FILETIME now;
    ULONGLONG event_id;
    NTSTATUS status;
    ULONG attempt;

    GetSystemTimeAsFileTime(&now);
    event_id =
        ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;
    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);

    for (attempt = 0;
            attempt < FILE_HISTORY_COLLISION_ATTEMPTS;
            ++attempt) {
        Sbie_snwprintf(VersionPath, Length,
            L"%s\\%016I64X-%016I64X-%016I64X-%016I64X.bin",
            ArtifactPath, Info->LastWriteTime.QuadPart,
            Info->ChangeTime.QuadPart, Info->EndOfFile.QuadPart,
            event_id + attempt);
        Sbie_snwprintf(MetaPath, Length,
            L"%s\\%016I64X-%016I64X-%016I64X-%016I64X.txt",
            ArtifactPath, Info->LastWriteTime.QuadPart,
            Info->ChangeTime.QuadPart, Info->EndOfFile.QuadPart,
            event_id + attempt);

        RtlInitUnicodeString(&objname, VersionPath);
        status = __sys_NtQueryFullAttributesFile(
            &objattrs, &existing_info);
        if (NT_SUCCESS(status))
            continue;
        if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                status != STATUS_OBJECT_PATH_NOT_FOUND &&
                status != STATUS_NO_SUCH_FILE) {
            return status;
        }

        RtlInitUnicodeString(&objname, MetaPath);
        status = __sys_NtQueryFullAttributesFile(
            &objattrs, &existing_info);
        if (!NT_SUCCESS(status)) {
            if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                    status != STATUS_OBJECT_PATH_NOT_FOUND &&
                    status != STATUS_NO_SUCH_FILE) {
                return status;
            }
            return STATUS_SUCCESS;
        }
    }

    return STATUS_OBJECT_NAME_COLLISION;
}


//---------------------------------------------------------------------------
// File_HistoryLastVersion
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryLastVersion(const WCHAR *Marker, const WCHAR *ArtifactPath)
{
    WCHAR *text = NULL;
    WCHAR *name;
    WCHAR *path = NULL;
    ULONG length, index;
    if (!NT_SUCCESS(File_HistoryReadText(Marker, &text)))
        return NULL;
    name = File_HistoryGetMetadataField(text, L"last_version", FALSE);
    Dll_Free(text);
    if (!name)
        return NULL;
    length = wcslen(name);
    if ((length == 54 || length == 71) && _wcsicmp(name + length - 4, L".bin") == 0) {
        for (index = 0; index < length - 4; ++index) {
            WCHAR ch = name[index];
            if (index == 16 || index == 33 || index == 50) {
                if (ch != L'-')
                    break;
            }
            else if (!((ch >= L'0' && ch <= L'9') ||
                    (ch >= L'A' && ch <= L'F') || (ch >= L'a' && ch <= L'f')))
                break;
        }
        if (index == length - 4) {
            length += wcslen(ArtifactPath) + 2;
            path = Dll_AllocTemp(length * sizeof(WCHAR));
            if (path)
                Sbie_snwprintf(path, length, L"%s\\%s", ArtifactPath, name);
        }
    }
    Dll_Free(name);
    return path;
}


static _FX NTSTATUS File_HistorySetLastVersion(const WCHAR *Marker, const WCHAR *VersionPath)
{
    WCHAR *text = NULL;
    WCHAR *updated;
    const WCHAR *line;
    const WCHAR *name = VersionPath ? wcsrchr(VersionPath, L'\\') : L"";
    BOOLEAN present = FALSE;
    NTSTATUS status;
    if (!name)
        return STATUS_INVALID_PARAMETER;
    status = File_HistoryReadText(Marker, &text);
    if (!NT_SUCCESS(status))
        return status;
    for (line = text; line && *line; ) {
        if (_wcsnicmp(line, L"last_version=", 13) == 0) {
            present = TRUE;
            break;
        }
        line = wcschr(line, L'\n');
        if (line)
            ++line;
    }
    updated = present
        ? File_HistorySetMetadataField(text, L"last_version", VersionPath ? name + 1 : L"")
        : File_HistoryAppendMetadataField(text, L"last_version", VersionPath ? name + 1 : L"");
    status = STATUS_INSUFFICIENT_RESOURCES;
    if (updated) {
        status = File_HistoryWriteTextAtomic(Marker, updated, TRUE);
        Dll_Free(updated);
    }
    Dll_Free(text);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryCapture
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryCapture(
    const WCHAR *TruePath, const WCHAR *CopyPath, const WCHAR *Operation)
{
    NTSTATUS status = File_HistoryCaptureEx(TruePath, CopyPath, Operation, NULL);
    return NT_SUCCESS(status) || status == STATUS_FILE_TOO_LARGE;
}


static _FX NTSTATUS File_HistoryCaptureEx(
    const WCHAR *TruePath, const WCHAR *CopyPath, const WCHAR *Operation,
    const FILE_HISTORY_CLOSE *ExpectedClose)
{
    WCHAR artifact[80];
    WCHAR *marker;
    WCHAR *artifact_path;
    WCHAR *last_version = NULL;
    WCHAR *version_path;
    WCHAR *temp_path;
    WCHAR *meta_path;
    WCHAR *text;
    WCHAR *escaped_true;
    WCHAR *escaped_dos;
    WCHAR *escaped_copy;
    WCHAR *escaped_copy_dos;
    WCHAR *escaped_image;
    FILE_NETWORK_OPEN_INFORMATION info;
    FILE_NETWORK_OPEN_INFORMATION existing_info;
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    HANDLE mutex;
    HANDLE limit_mutex = NULL;
    NTSTATUS status;
    ULONG length;
    ULONG attempts = 0;
    ULONG publish_attempt;
    FILETIME now;
    ULONGLONG event_id;
    UCHAR hash[FILE_HISTORY_SHA256_SIZE];
    WCHAR hash_text[FILE_HISTORY_SHA256_TEXT];
    BOOLEAN need_copy;
    BOOLEAN use_collision_name;
    BOOLEAN write_metadata;
    BOOLEAN hash_valid;
    BOOLEAN content_reused;
    BOOLEAN evidence_published = FALSE;
    BOOLEAN version_reserved = FALSE;
    BOOLEAN version_committed = FALSE;
    ULONG blob_state;
    ULONG versions;
    ULONG file_limit;
    const WCHAR *limit_name = NULL;

    if (!File_HistoryMatches(TruePath, &file_limit))
        return STATUS_NOT_SUPPORTED;

    mutex = File_HistoryCreateMutex(TruePath);
    if (!mutex)
        return STATUS_INSUFFICIENT_RESOURCES;

    marker = File_HistoryFindMarker(
        TruePath, artifact, RTL_NUMBER_OF_V1(artifact), &versions, FALSE);
    if (!marker) {
        File_HistoryReleaseMutex(mutex);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    length = wcslen(File_HistoryArtifacts) + wcslen(artifact) + 2;
    artifact_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!artifact_path) {
        Dll_Free(marker);
        File_HistoryReleaseMutex(mutex);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Sbie_snwprintf(artifact_path, length, L"%s\\%s",
        File_HistoryArtifacts, artifact);

    last_version = File_HistoryLastVersion(marker, artifact_path);
    if (!last_version && ExpectedClose && _wcsicmp(Operation, L"checkpoint") == 0) {
        FILE_INTERNAL_INFORMATION id;
        FILE_NETWORK_OPEN_INFORMATION current;

        // With no previous evidence, do not version a mere writable open.
        status = File_HistoryQueryHandleIdentity(
            ExpectedClose->SourceHandle, &id, &current, NULL);
        if (!NT_SUCCESS(status) ||
                File_HistorySameGenerationInfo(&ExpectedClose->OpenInfo, &current)) {
            Dll_Free(artifact_path);
            Dll_Free(marker);
            File_HistoryReleaseMutex(mutex);
            return status;
        }
    }
    if (last_version && (_wcsicmp(Operation, L"modify") == 0 ||
            _wcsicmp(Operation, L"checkpoint") == 0 ||
            _wcsicmp(Operation, L"save") == 0 ||
            _wcsicmp(Operation, L"close") == 0)) {
        FILE_INTERNAL_INFORMATION internal, internal_after;
        FILE_NETWORK_OPEN_INFORMATION before, after;
        WCHAR *last_meta = Dll_AllocTemp((wcslen(last_version) + 1) * sizeof(WCHAR));
        BOOLEAN duplicate = FALSE;
        if (last_meta) {
            wcscpy(last_meta, last_version);
            wcscpy(last_meta + wcslen(last_meta) - 3, L"txt");
            RtlInitUnicodeString(&objname, last_meta);
            InitializeObjectAttributes(&objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
            duplicate = NT_SUCCESS(__sys_NtQueryFullAttributesFile(&objattrs, &existing_info)) &&
                !(existing_info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
                NT_SUCCESS(ExpectedClose
                    ? File_HistoryQueryHandleIdentity(ExpectedClose->SourceHandle, &internal, &before, NULL)
                    : File_HistoryQueryIdentity(CopyPath, &internal, &before, NULL)) &&
                File_HistoryFilesEqualEx(CopyPath, last_version,
                    ExpectedClose ? ExpectedClose->SourceHandle : NULL) &&
                NT_SUCCESS(ExpectedClose
                    ? File_HistoryQueryHandleIdentity(ExpectedClose->SourceHandle, &internal_after, &after, NULL)
                    : File_HistoryQueryIdentity(CopyPath, &internal_after, &after, NULL)) &&
                internal.IndexNumber.QuadPart == internal_after.IndexNumber.QuadPart &&
                before.CreationTime.QuadPart == after.CreationTime.QuadPart &&
                File_HistorySameGenerationInfo(&before, &after);
            if (duplicate && _wcsicmp(Operation, L"save") == 0) {
                WCHAR *previous = NULL;
                WCHAR *path = NULL;

                // A byte-identical staging version does not record the final name.
                if (NT_SUCCESS(File_HistoryReadText(last_meta, &previous))) {
                    path = File_HistoryGetMetadataField(previous, L"path", TRUE);
                    Dll_Free(previous);
                }
                duplicate = path && File_HistoryPathsEqual(path, TruePath);
                if (path)
                    Dll_Free(path);
                if (!duplicate) {
                    Dll_Free(last_version);
                    last_version = NULL;
                }
            }
            Dll_Free(last_meta);
        }
        if (duplicate) {
            Dll_Free(last_version);
            Dll_Free(artifact_path);
            Dll_Free(marker);
            File_HistoryReleaseMutex(mutex);
            return STATUS_SUCCESS;
        }
    }

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, CopyPath);
    status = __sys_NtQueryFullAttributesFile(&objattrs, &info);
    if (!NT_SUCCESS(status) ||
            (info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                    FILE_ATTRIBUTE_REPARSE_POINT))) {
        Dll_Free(marker);
        Dll_Free(artifact_path);
        File_HistoryReleaseMutex(mutex);
        if (last_version)
            Dll_Free(last_version);
        return NT_SUCCESS(status) ? STATUS_OBJECT_TYPE_MISMATCH : status;
    }

    length = wcslen(artifact_path) + 128;
    version_path = Dll_AllocTemp(length * sizeof(WCHAR));
    meta_path = Dll_AllocTemp(length * sizeof(WCHAR));
    temp_path = Dll_AllocTemp((length + 32) * sizeof(WCHAR));
    if (!version_path || !meta_path || !temp_path) {
        if (version_path)
            Dll_Free(version_path);
        if (meta_path)
            Dll_Free(meta_path);
        if (temp_path)
            Dll_Free(temp_path);
        Dll_Free(marker);
        Dll_Free(artifact_path);
        File_HistoryReleaseMutex(mutex);
        if (last_version)
            Dll_Free(last_version);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

retry_capture:
    ++attempts;
    need_copy = FALSE;
    use_collision_name = FALSE;
    write_metadata = TRUE;
    hash_valid = FALSE;
    content_reused = FALSE;

    Sbie_snwprintf(version_path, length,
        L"%s\\%016I64X-%016I64X-%016I64X.bin",
        artifact_path, info.LastWriteTime.QuadPart,
        info.ChangeTime.QuadPart, info.EndOfFile.QuadPart);
    Sbie_snwprintf(meta_path, length,
        L"%s\\%016I64X-%016I64X-%016I64X.txt",
        artifact_path, info.LastWriteTime.QuadPart,
        info.ChangeTime.QuadPart, info.EndOfFile.QuadPart);

    RtlInitUnicodeString(&objname, version_path);
    status = __sys_NtQueryFullAttributesFile(&objattrs, &existing_info);
    if (NT_SUCCESS(status)) {
        if (last_version && _wcsicmp(last_version, version_path) == 0 &&
                File_HistoryFilesEqualEx(CopyPath, version_path,
                    ExpectedClose ? ExpectedClose->SourceHandle : NULL)) {
            RtlInitUnicodeString(&objname, meta_path);
            status = __sys_NtQueryFullAttributesFile(
                &objattrs, &existing_info);
            if (NT_SUCCESS(status)) {
                if (existing_info.FileAttributes &
                        (FILE_ATTRIBUTE_DIRECTORY |
                         FILE_ATTRIBUTE_REPARSE_POINT)) {
                    status = STATUS_OBJECT_TYPE_MISMATCH;
                }
                else {
                    File_HistorySetLastVersion(marker, version_path);
                    if (last_version)
                        Dll_Free(last_version);
                    Dll_Free(meta_path);
                    Dll_Free(temp_path);
                    Dll_Free(version_path);
                    Dll_Free(artifact_path);
                    Dll_Free(marker);
                    File_HistoryReleaseMutex(mutex);
                    return STATUS_SUCCESS;
                }
            }
            if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
                    status == STATUS_OBJECT_PATH_NOT_FOUND ||
                    status == STATUS_NO_SUCH_FILE) {
                status = STATUS_SUCCESS;
            }
        }
        else {
            need_copy = TRUE;
            use_collision_name = TRUE;
        }
    }
    else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND ||
            status == STATUS_NO_SUCH_FILE) {
        RtlInitUnicodeString(&objname, meta_path);
        status = __sys_NtQueryFullAttributesFile(
            &objattrs, &existing_info);
        if (NT_SUCCESS(status)) {
            need_copy = TRUE;
            use_collision_name = TRUE;
        }
        else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
                status == STATUS_OBJECT_PATH_NOT_FOUND ||
                status == STATUS_NO_SUCH_FILE) {
            need_copy = TRUE;
        }
    }

    if (need_copy && use_collision_name) {
        status = File_HistorySelectCollisionPair(
            artifact_path, &info, version_path, meta_path, length);
        if (!NT_SUCCESS(status))
            need_copy = FALSE;
    }

    if (need_copy) {
        status = File_HistoryCheckLimits(
            marker, &versions, TRUE, file_limit,
            info.EndOfFile.QuadPart > 0
                ? (ULONGLONG)info.EndOfFile.QuadPart : 0,
            &limit_mutex, &limit_name);
        if (NT_SUCCESS(status)) {
            File_HistoryReleaseMutex(limit_mutex);
            limit_mutex = NULL;
            Sbie_snwprintf(temp_path, length + 32, L"%s.tmp.%08X.%08X",
                version_path, Dll_ProcessId,
                InterlockedIncrement(&File_HistorySequence));
            // A failed final pointer update must not leave an older version eligible for deduplication.
            status = File_HistorySetLastVersion(marker, NULL);
            if (NT_SUCCESS(status))
                status = File_HistoryCopyFile(
                    CopyPath, temp_path, &info, hash, &hash_valid, ExpectedClose);
            if ((status == STATUS_RETRY ||
                 status == STATUS_SHARING_VIOLATION) &&
                    attempts < FILE_HISTORY_CAPTURE_ATTEMPTS) {
                RtlInitUnicodeString(&objname, CopyPath);
                status = __sys_NtQueryFullAttributesFile(&objattrs, &info);
                if (NT_SUCCESS(status)) {
                    if (info.FileAttributes &
                            (FILE_ATTRIBUTE_DIRECTORY |
                             FILE_ATTRIBUTE_REPARSE_POINT)) {
                        status = STATUS_OBJECT_TYPE_MISMATCH;
                    }
                    else
                        goto retry_capture;
                }
            }
            if (NT_SUCCESS(status)) {
                blob_state = File_HistoryProbeCopyBlob(
                    temp_path, hash, hash_valid);
                for (publish_attempt = 0;
                        publish_attempt < FILE_HISTORY_PUBLISH_ATTEMPTS;
                        ++publish_attempt) {
                    status = File_HistoryCheckLimits(
                        marker, &versions, !version_reserved, file_limit,
                        info.EndOfFile.QuadPart > 0
                            ? (ULONGLONG)info.EndOfFile.QuadPart : 0,
                        &limit_mutex, &limit_name);
                    if (!NT_SUCCESS(status)) {
                        File_HistoryDeleteFile(temp_path);
                        break;
                    }
                    // Blob probing and limit waits can outlast the copy's final source check.
                    if (ExpectedClose) {
                        FILE_INTERNAL_INFORMATION id;
                        FILE_NETWORK_OPEN_INFORMATION latest;
                        FILE_STANDARD_INFORMATION standard;
                        status = File_HistoryQueryHandleIdentity(
                            ExpectedClose->SourceHandle, &id, &latest, &standard);
                        if (NT_SUCCESS(status) && (standard.DeletePending ||
                                (ULONGLONG)id.IndexNumber.QuadPart != ExpectedClose->FileId ||
                                latest.CreationTime.QuadPart != ExpectedClose->CreationTime ||
                                !File_HistorySameGenerationInfo(&info, &latest)))
                            status = STATUS_RETRY;
                        if (!NT_SUCCESS(status)) {
                            File_HistoryReleaseMutex(limit_mutex);
                            limit_mutex = NULL;
                            break;
                        }
                    }
                    if (!version_reserved &&
                            info.EndOfFile.QuadPart > 0) {
                        ULONG next_versions = versions;

                        if (next_versions != FILE_HISTORY_ULONG_MAX)
                            ++next_versions;
                        status = File_HistoryUpdateMarkerVersions(
                            marker, next_versions);
                        if (!NT_SUCCESS(status)) {
                            File_HistoryReleaseMutex(limit_mutex);
                            limit_mutex = NULL;
                            File_HistoryDeleteFile(temp_path);
                            break;
                        }
                        versions = next_versions;
                        version_reserved = TRUE;
                    }
                    status = File_HistoryPublishCopy(
                        temp_path, version_path, hash, hash_valid,
                        blob_state, &content_reused);
                    if (NT_SUCCESS(status)) {
                        evidence_published = TRUE;
                        File_HistoryCommitUsage(
                            info.EndOfFile.QuadPart > 0
                                ? (ULONGLONG)info.EndOfFile.QuadPart : 0);
                        File_HistoryReleaseMutex(limit_mutex);
                        limit_mutex = NULL;
                        break;
                    }
                    File_HistoryReleaseMutex(limit_mutex);
                    limit_mutex = NULL;
                    if (status != STATUS_OBJECT_NAME_COLLISION)
                        break;

                    if (File_HistoryFilesEqual(
                            temp_path, version_path)) {
                        File_HistoryDeleteFile(temp_path);
                        RtlInitUnicodeString(&objname, meta_path);
                        status = __sys_NtQueryFullAttributesFile(
                            &objattrs, &existing_info);
                        if (NT_SUCCESS(status)) {
                            if (existing_info.FileAttributes &
                                    (FILE_ATTRIBUTE_DIRECTORY |
                                     FILE_ATTRIBUTE_REPARSE_POINT)) {
                                status = STATUS_OBJECT_TYPE_MISMATCH;
                            }
                            else
                                write_metadata = FALSE;
                        }
                        else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
                                status == STATUS_OBJECT_PATH_NOT_FOUND ||
                                status == STATUS_NO_SUCH_FILE) {
                            status = STATUS_SUCCESS;
                        }
                        break;
                    }

                    if (publish_attempt + 1 >=
                            FILE_HISTORY_PUBLISH_ATTEMPTS)
                        break;

                    status = File_HistorySelectCollisionPair(
                        artifact_path, &info,
                        version_path, meta_path, length);
                    if (!NT_SUCCESS(status))
                        break;
                }

                if (!NT_SUCCESS(status))
                    File_HistoryDeleteFile(temp_path);
            }
        }
    }

    if (NT_SUCCESS(status) && write_metadata) {
        GetSystemTimeAsFileTime(&now);
        event_id = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;

        escaped_true = File_JournalEscapeField_internal(TruePath);
        escaped_dos = File_HistoryEscapeDosPath(TruePath);
        escaped_copy = File_HistoryEscapeCopyPath(CopyPath, FALSE);
        escaped_copy_dos = File_HistoryEscapeCopyPath(CopyPath, TRUE);
        escaped_image = File_JournalEscapeField_internal(Dll_ImageName);
        if (hash_valid)
            File_HistoryFormatHash(hash, hash_text);
        else
            wcscpy(hash_text, L"unavailable");
        if (escaped_true && escaped_dos && escaped_copy &&
                escaped_copy_dos && escaped_image) {
            length = wcslen(artifact) + wcslen(escaped_true) +
                     wcslen(escaped_dos) + wcslen(escaped_copy) +
                     wcslen(escaped_copy_dos) + wcslen(Operation) +
                     wcslen(escaped_image) + 400;
            text = Dll_AllocTemp(length * sizeof(WCHAR));
        }
        else
            text = NULL;
        if (text) {
            Sbie_snwprintf(text, length,
                L"artifact=%s\r\npath=%s\r\ndos_path=%s\r\n"
                L"copy_path=%s\r\ncopy_dos_path=%s\r\n"
                L"operation=%s\r\ntimestamp=%016I64X\r\n"
                L"pid=%u\r\nimage=%s\r\nsize=%I64u\r\n"
                L"attributes=%08X\r\nlast_write=%016I64X\r\n"
                L"change_time=%016I64X\r\nsha256=%s\r\n"
                L"content_reused=%s\r\n",
                artifact, escaped_true, escaped_dos,
                escaped_copy, escaped_copy_dos, Operation, event_id,
                Dll_ProcessId, escaped_image, info.EndOfFile.QuadPart,
                info.FileAttributes, info.LastWriteTime.QuadPart,
                info.ChangeTime.QuadPart, hash_text,
                content_reused ? L"y" : L"n");
            status = File_HistoryWriteTextAtomic(
                meta_path, text, FALSE);
            if (NT_SUCCESS(status) && evidence_published)
                version_committed = TRUE;
            Dll_Free(text);
        }
        else
            status = STATUS_INSUFFICIENT_RESOURCES;
        if (escaped_true)
            Dll_Free(escaped_true);
        if (escaped_dos)
            Dll_Free(escaped_dos);
        if (escaped_copy)
            Dll_Free(escaped_copy);
        if (escaped_copy_dos)
            Dll_Free(escaped_copy_dos);
        if (escaped_image)
            Dll_Free(escaped_image);
    }

    if (limit_name)
        File_HistoryLogLimit(TruePath, limit_name);
    else if (!NT_SUCCESS(status) && status != STATUS_FILE_TOO_LARGE)
        File_HistoryLogWarning(L"Evidence capture", status, TruePath);

    if (evidence_published && !version_committed) {
        File_HistoryDeleteFile(version_path);
        File_HistoryDeleteFile(meta_path);
        File_HistoryInvalidateUsage();
    }
    if (version_reserved && !version_committed &&
            versions != FILE_HISTORY_ULONG_MAX) {
        BOOLEAN rollback_abandoned;
        HANDLE rollback_mutex = File_HistoryCreateLimitMutex(
            &rollback_abandoned);
        NTSTATUS counter_status;

        if (rollback_mutex && rollback_abandoned)
            File_HistoryInvalidateUsage();
        counter_status = rollback_mutex
            ? File_HistoryAdjustMarkerVersions(TruePath, -1)
            : STATUS_INSUFFICIENT_RESOURCES;
        File_HistoryReleaseMutex(rollback_mutex);
        if (!NT_SUCCESS(counter_status))
            File_HistoryLogWarning(
                L"Evidence version counter rollback",
                counter_status, TruePath);
    }

    if (NT_SUCCESS(status)) {
        NTSTATUS last_status = File_HistorySetLastVersion(marker, version_path);
        if (!NT_SUCCESS(last_status))
            File_HistoryLogWarning(L"Latest retained version", last_status, TruePath);
    }
    if (last_version)
        Dll_Free(last_version);
    Dll_Free(meta_path);
    Dll_Free(temp_path);
    Dll_Free(version_path);
    Dll_Free(artifact_path);
    Dll_Free(marker);
    File_HistoryReleaseMutex(limit_mutex);
    File_HistoryReleaseMutex(mutex);
    return status;
}


// File_HistoryCancelDelete
//---------------------------------------------------------------------------


static _FX VOID File_HistoryCancelDelete(const WCHAR *TruePath)
{
    WCHAR artifact[80];
    WCHAR *marker;
    WCHAR *path;
    FILE_INTERNAL_INFORMATION internal;
    FILE_NETWORK_OPEN_INFORMATION info;
    HANDLE mutex;
    HANDLE limit_mutex;
    BOOLEAN abandoned;
    ULONG length;
    ULONG versions;

    if (!File_HistoryRoot)
        return;

    mutex = File_HistoryCreateMutex(TruePath);
    if (!mutex)
        return;

    marker = File_HistoryFindMarker(
        TruePath, artifact, RTL_NUMBER_OF_V1(artifact), &versions, FALSE);
    if (!marker) {
        File_HistoryReleaseMutex(mutex);
        return;
    }
    limit_mutex = File_HistoryCreateLimitMutex(&abandoned);
    if (!limit_mutex) {
        Dll_Free(marker);
        File_HistoryReleaseMutex(mutex);
        return;
    }
    if (abandoned)
        File_HistoryInvalidateUsage();

    length = wcslen(File_HistoryArtifacts) + wcslen(artifact) + 24;
    path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (path) {
        NTSTATUS status;
        BOOLEAN counted = FALSE;

        Sbie_snwprintf(path, length, L"%s\\%s\\pending.bin",
            File_HistoryArtifacts, artifact);
        status = File_HistoryQueryIdentity(
            path, &internal, &info, NULL);
        if (NT_SUCCESS(status) && info.EndOfFile.QuadPart > 0)
            counted = TRUE;
        status = File_HistoryDeleteFile(path);
        if (NT_SUCCESS(status)) {
            File_HistoryInvalidateUsage();
            if (counted && versions != 0 &&
                    versions != FILE_HISTORY_ULONG_MAX) {
                NTSTATUS counter_status =
                    File_HistoryUpdateMarkerVersions(marker, versions - 1);
                if (!NT_SUCCESS(counter_status))
                    File_HistoryLogWarning(
                        L"Delete-on-close version counter rollback",
                        counter_status, TruePath);
            }
        }
        Sbie_snwprintf(path, length, L"%s\\%s\\pending.txt",
            File_HistoryArtifacts, artifact);
        File_HistoryDeleteFile(path);
        Dll_Free(path);
    }

    File_HistoryReleaseMutex(limit_mutex);
    Dll_Free(marker);
    File_HistoryReleaseMutex(mutex);
}


//---------------------------------------------------------------------------
// File_HistoryRenameFile
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryRenameFile(
    const WCHAR *OldTruePath, const WCHAR *NewTruePath,
    const WCHAR *NewCopyPath, const WCHAR *ExpectedArtifact)
{
    WCHAR artifact[80];
    WCHAR artifact2[80];
    WCHAR *old_marker = NULL;
    WCHAR *new_marker = NULL;
    WCHAR *text = NULL;
    WCHAR *escaped_new = NULL;
    WCHAR *escaped_new_dos = NULL;
    WCHAR *escaped_copy = NULL;
    WCHAR *escaped_copy_dos = NULL;
    WCHAR *old_counter = NULL;
    WCHAR *new_counter = NULL;
    WCHAR *counter = NULL;
    WCHAR *old_marker_text = NULL;
    WCHAR *origin = NULL;
    WCHAR *last_version = NULL;
    WCHAR *updated;
    WCHAR old_root[80];
    WCHAR new_root[80];
    WCHAR displaced_root[80];
    HANDLE old_mutex;
    HANDLE new_mutex;
    HANDLE limit_mutex = NULL;
    NTSTATUS status;
    ULONG length;
    ULONG old_versions;
    ULONG new_versions;
    ULONG versions;
    ULONG counter_versions = 0;
    ULONG displaced_versions = 0;
    BOOLEAN counter_existed = FALSE;
    BOOLEAN counter_updated = FALSE;
    BOOLEAN redirect_written = FALSE;
    BOOLEAN old_marker_updated = FALSE;
    BOOLEAN completed = FALSE;

    if (!File_HistoryRoot)
        return TRUE;

    if (!File_HistoryCreateMutexPair(
            OldTruePath, NewTruePath, &old_mutex, &new_mutex))
        return FALSE;

    {
        BOOLEAN abandoned;

        limit_mutex = File_HistoryCreateLimitMutexEx(
            &abandoned, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
        if (!limit_mutex)
            goto rename_finish;
        if (abandoned)
            File_HistoryInvalidateUsage();
    }

    old_marker = File_HistoryFindMarker(
        OldTruePath, artifact, RTL_NUMBER_OF_V1(artifact),
        &old_versions, FALSE);
    if (!old_marker) {
        completed = TRUE;
        goto rename_finish;
    }

    if (ExpectedArtifact &&
            _wcsicmp(artifact, ExpectedArtifact) != 0) {
        completed = TRUE;
        goto rename_finish;
    }

    status = File_HistoryReadText(old_marker, &old_marker_text);
    if (!NT_SUCCESS(status))
        goto rename_finish;
    origin = File_HistoryGetMetadataField(old_marker_text, L"origin", FALSE);
    last_version = File_HistoryGetMetadataField(old_marker_text, L"last_version", FALSE);

    new_marker = File_HistoryFindMarker(
        NewTruePath, artifact2, RTL_NUMBER_OF_V1(artifact2),
        &new_versions, TRUE);
    if (!new_marker) {
        goto rename_finish;
    }

    old_counter = File_HistoryGetMarkerCounter(old_marker);
    new_counter = File_HistoryGetMarkerCounter(new_marker);
    old_root[0] = L'\0';
    new_root[0] = L'\0';
    displaced_root[0] = L'\0';
    if (old_counter) {
        status = File_HistoryResolveCounter(
            old_counter, old_root, RTL_NUMBER_OF_V1(old_root),
            &old_versions);
        if (!NT_SUCCESS(status))
            goto rename_finish;
    }
    if (new_counter) {
        status = File_HistoryResolveCounter(
            new_counter, new_root, RTL_NUMBER_OF_V1(new_root),
            &new_versions);
        if (!NT_SUCCESS(status))
            goto rename_finish;
    }

    if (old_counter && new_counter &&
            _wcsicmp(old_root, new_root) == 0) {
        versions = old_versions;
    }
    else if (new_versions > FILE_HISTORY_ULONG_MAX - old_versions) {
        versions = FILE_HISTORY_ULONG_MAX;
    }
    else {
        versions = old_versions + new_versions;
    }

    if (old_root[0]) {
        counter = Dll_AllocTemp((wcslen(old_root) + 1) * sizeof(WCHAR));
        if (counter)
            wcscpy(counter, old_root);
        counter_versions = old_versions;
        counter_existed = TRUE;
        if (new_root[0] && _wcsicmp(old_root, new_root) != 0) {
            wcscpy(displaced_root, new_root);
            displaced_versions = new_versions;
        }
    }
    else if (new_root[0]) {
        counter = Dll_AllocTemp((wcslen(new_root) + 1) * sizeof(WCHAR));
        if (counter)
            wcscpy(counter, new_root);
        counter_versions = new_versions;
        counter_existed = TRUE;
    }
    else {
        counter = Dll_AllocTemp((wcslen(artifact) + 1) * sizeof(WCHAR));
        if (counter)
            wcscpy(counter, artifact);
    }
    if (!counter)
        goto rename_finish;

    if (!old_root[0] || !new_root[0] ||
            _wcsicmp(old_root, new_root) != 0) {
        status = File_HistoryWriteCounterRecord(counter, versions, NULL);
        if (!NT_SUCCESS(status))
            goto rename_finish;
        counter_updated = TRUE;
    }
    if (displaced_root[0]) {
        status = File_HistoryWriteCounterRecord(
            displaced_root, 0, counter);
        if (!NT_SUCCESS(status))
            goto rename_rollback;
        redirect_written = TRUE;
    }
    if (!old_counter || _wcsicmp(old_counter, counter) != 0) {
        status = File_HistorySetMarkerCounter(old_marker, counter);
        if (!NT_SUCCESS(status))
            goto rename_rollback;
        old_marker_updated = TRUE;
    }

    escaped_new = File_JournalEscapeField_internal(NewTruePath);
    escaped_new_dos = File_HistoryEscapeDosPath(NewTruePath);
    escaped_copy = File_HistoryEscapeCopyPath(NewCopyPath, FALSE);
    escaped_copy_dos = File_HistoryEscapeCopyPath(NewCopyPath, TRUE);
    if (escaped_new && escaped_new_dos &&
            escaped_copy && escaped_copy_dos) {
        length = wcslen(artifact) + wcslen(escaped_new) +
                 wcslen(escaped_new_dos) + wcslen(escaped_copy) +
                 wcslen(escaped_copy_dos) + wcslen(counter) + 128;
        text = Dll_AllocTemp(length * sizeof(WCHAR));
    }
    else
        text = NULL;
    if (text) {
        Sbie_snwprintf(text, length,
            L"artifact=%s\r\npath=%s\r\ndos_path=%s\r\n"
            L"copy_path=%s\r\ncopy_dos_path=%s\r\n"
            L"versions=%u\r\n",
            artifact, escaped_new, escaped_new_dos,
            escaped_copy, escaped_copy_dos, versions);
        updated = File_HistoryAppendMetadataField(
            text, L"counter", counter);
        Dll_Free(text);
        text = updated;
        if (text && origin) {
            updated = File_HistoryAppendMetadataField(text, L"origin", origin);
            Dll_Free(text);
            text = updated;
        }
        if (text && last_version) {
            updated = File_HistoryAppendMetadataField(text, L"last_version", last_version);
            Dll_Free(text);
            text = updated;
        }
        if (text)
            status = File_HistoryWriteTextAtomic(
                new_marker, text, TRUE);
        else
            status = STATUS_INSUFFICIENT_RESOURCES;
        Dll_Free(text);
        if (NT_SUCCESS(status)) {
            File_HistoryUpdatePendingPaths(
                artifact, NewTruePath, NewCopyPath);
            completed = TRUE;
        }
    }
    else
        status = STATUS_INSUFFICIENT_RESOURCES;

    if (!completed)
        goto rename_rollback;
    goto rename_finish;

rename_rollback:
    if (old_marker_updated) {
        NTSTATUS rollback_status = File_HistoryWriteTextAtomic(
            old_marker, old_marker_text, TRUE);
        if (!NT_SUCCESS(rollback_status))
            File_HistoryLogWarning(
                L"Rename counter marker rollback", rollback_status,
                OldTruePath);
    }
    if (redirect_written) {
        NTSTATUS rollback_status = File_HistoryWriteCounterRecord(
            displaced_root, displaced_versions, NULL);
        if (!NT_SUCCESS(rollback_status))
            File_HistoryLogWarning(
                L"Rename counter redirect rollback", rollback_status,
                NewTruePath);
    }
    if (counter_updated) {
        NTSTATUS rollback_status;

        if (counter_existed) {
            rollback_status = File_HistoryWriteCounterRecord(
                counter, counter_versions, NULL);
        }
        else {
            WCHAR *counter_path = File_HistoryBuildCounterPath(counter);

            rollback_status = counter_path
                ? File_HistoryDeleteFile(counter_path)
                : STATUS_INSUFFICIENT_RESOURCES;
            if (counter_path)
                Dll_Free(counter_path);
        }
        if (!NT_SUCCESS(rollback_status))
            File_HistoryLogWarning(
                L"Rename counter value rollback", rollback_status,
                OldTruePath);
    }

rename_finish:
    if (limit_mutex)
        File_HistoryReleaseMutex(limit_mutex);
    if (escaped_new)
        Dll_Free(escaped_new);
    if (escaped_new_dos)
        Dll_Free(escaped_new_dos);
    if (escaped_copy)
        Dll_Free(escaped_copy);
    if (escaped_copy_dos)
        Dll_Free(escaped_copy_dos);

    if (counter)
        Dll_Free(counter);
    if (old_marker_text)
        Dll_Free(old_marker_text);
    if (origin)
        Dll_Free(origin);
    if (last_version)
        Dll_Free(last_version);
    if (new_counter)
        Dll_Free(new_counter);
    if (old_counter)
        Dll_Free(old_counter);

    Dll_Free(new_marker);
    Dll_Free(old_marker);
    File_HistoryReleaseMutex(new_mutex);
    File_HistoryReleaseMutex(old_mutex);
    return completed;
}


//---------------------------------------------------------------------------
// File_HistoryGetMetadataField
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryGetMetadataField(
    const WCHAR *Text, const WCHAR *Name, BOOLEAN Unescape)
{
    const WCHAR *line = Text;
    ULONG name_len = wcslen(Name);

    while (*line) {
        const WCHAR *end = wcschr(line, L'\n');
        const WCHAR *value;
        ULONG length;
        WCHAR *copy;

        if (!end)
            end = line + wcslen(line);
        if ((ULONG)(end - line) > name_len &&
                _wcsnicmp(line, Name, name_len) == 0 &&
                line[name_len] == L'=') {
            value = line + name_len + 1;
            length = (ULONG)(end - value);
            if (length && value[length - 1] == L'\r')
                --length;

            copy = Dll_AllocTemp((length + 1) * sizeof(WCHAR));
            if (!copy)
                return NULL;
            wmemcpy(copy, value, length);
            copy[length] = L'\0';

            if (Unescape) {
                WCHAR *unescaped =
                    File_JournalUnescapeField_internal(copy);
                Dll_Free(copy);
                return unescaped;
            }
            return copy;
        }

        if (!*end)
            break;
        line = end + 1;
    }

    return NULL;
}


static _FX WCHAR *File_HistoryGetMarkerCounter(const WCHAR *Marker)
{
    WCHAR *text = NULL;
    WCHAR *counter;

    if (!NT_SUCCESS(File_HistoryReadText(Marker, &text)))
        return NULL;
    counter = File_HistoryGetMetadataField(text, L"counter", FALSE);
    Dll_Free(text);
    if (!counter || !File_HistoryValidArtifact(counter)) {
        if (counter)
            Dll_Free(counter);
        return NULL;
    }
    return counter;
}


//---------------------------------------------------------------------------
// File_HistoryGetCopyPathField
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryGetCopyPathField(
    const WCHAR *Text, const WCHAR *Name)
{
    WCHAR *value = File_HistoryGetMetadataField(Text, Name, TRUE);
    ULONG placeholder_length = RTL_NUMBER_OF(FILE_HISTORY_BOX_ROOT) - 1;
    ULONG root_length;
    ULONG length;
    WCHAR *expanded;

    if (!value ||
            _wcsnicmp(value, FILE_HISTORY_BOX_ROOT,
                placeholder_length) != 0 ||
            (value[placeholder_length] != L'\0' &&
             value[placeholder_length] != L'\\')) {
        return value;
    }

    root_length = (ULONG)wcslen(Dll_BoxFilePath);
    while (root_length && Dll_BoxFilePath[root_length - 1] == L'\\')
        --root_length;

    length = root_length +
             (ULONG)wcslen(value + placeholder_length) + 1;
    expanded = Dll_AllocTemp(length * sizeof(WCHAR));
    if (expanded) {
        Sbie_snwprintf(expanded, length, L"%.*s%s",
            root_length, Dll_BoxFilePath,
            value + placeholder_length);
    }

    Dll_Free(value);
    return expanded;
}


//---------------------------------------------------------------------------
// File_HistorySetMetadataField
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistorySetMetadataField(
    const WCHAR *Text, const WCHAR *Name, const WCHAR *Value)
{
    const WCHAR *line = Text;
    const WCHAR *field = NULL;
    const WCHAR *end;
    WCHAR *updated;
    ULONG name_len = wcslen(Name);
    ULONG prefix_len;
    ULONG suffix_len;
    ULONG value_len;
    ULONG length;

    while (*line) {
        end = wcschr(line, L'\n');
        if (!end)
            end = line + wcslen(line);
        if ((ULONG)(end - line) > name_len &&
                _wcsnicmp(line, Name, name_len) == 0 &&
                line[name_len] == L'=') {
            field = line;
            break;
        }
        if (!*end)
            break;
        line = end + 1;
    }

    if (!field)
        return NULL;

    prefix_len = (ULONG)(field - Text);
    end = wcspbrk(field, L"\r\n");
    if (!end)
        end = field + wcslen(field);
    suffix_len = wcslen(end);
    value_len = wcslen(Value);
    length = prefix_len + name_len + 1 + value_len +
             suffix_len + 1;

    updated = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!updated)
        return NULL;

    wmemcpy(updated, Text, prefix_len);
    wmemcpy(updated + prefix_len, Name, name_len);
    updated[prefix_len + name_len] = L'=';
    wmemcpy(updated + prefix_len + name_len + 1,
        Value, value_len);
    wcscpy(updated + prefix_len + name_len + 1 + value_len, end);
    return updated;
}


static _FX WCHAR *File_HistoryAppendMetadataField(
    const WCHAR *Text, const WCHAR *Name, const WCHAR *Value)
{
    ULONG text_len = wcslen(Text);
    ULONG name_len = wcslen(Name);
    ULONG value_len = wcslen(Value);
    ULONG length = text_len + name_len + value_len + 4;
    WCHAR *updated = Dll_AllocTemp(length * sizeof(WCHAR));

    if (!updated)
        return NULL;
    wmemcpy(updated, Text, text_len);
    wmemcpy(updated + text_len, Name, name_len);
    updated[text_len + name_len] = L'=';
    wmemcpy(updated + text_len + name_len + 1,
        Value, value_len);
    wmemcpy(updated + text_len + name_len + value_len + 1,
        L"\r\n", 2);
    updated[length - 1] = L'\0';
    return updated;
}


static _FX NTSTATUS File_HistorySetMarkerCounter(
    const WCHAR *Marker, const WCHAR *Counter)
{
    WCHAR *text = NULL;
    WCHAR *updated = NULL;
    NTSTATUS status;

    status = File_HistoryReadText(Marker, &text);
    if (!NT_SUCCESS(status))
        return status;

    updated = File_HistorySetMetadataField(
        text, L"counter", Counter);
    if (!updated)
        updated = File_HistoryAppendMetadataField(
            text, L"counter", Counter);
    if (!updated) {
        Dll_Free(text);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = File_HistoryWriteTextAtomic(Marker, updated, TRUE);
    Dll_Free(updated);
    Dll_Free(text);
    return status;
}


static _FX WCHAR *File_HistoryFinalizeMetadata(
    const WCHAR *Text, const FILE_NETWORK_OPEN_INFORMATION *Info,
    const UCHAR Hash[FILE_HISTORY_SHA256_SIZE], BOOLEAN HashValid)
{
    WCHAR size_text[32];
    WCHAR attributes_text[16];
    WCHAR last_write_text[32];
    WCHAR change_time_text[32];
    WCHAR hash_text[FILE_HISTORY_SHA256_TEXT];
    WCHAR *updated;
    WCHAR *next;

    updated = File_HistorySetMetadataField(
        Text, L"state", L"finalized");
    if (!updated)
        return NULL;

    Sbie_snwprintf(size_text, RTL_NUMBER_OF_V1(size_text),
        L"%I64u", Info->EndOfFile.QuadPart);
    Sbie_snwprintf(attributes_text, RTL_NUMBER_OF_V1(attributes_text),
        L"%08X", Info->FileAttributes);
    Sbie_snwprintf(last_write_text, RTL_NUMBER_OF_V1(last_write_text),
        L"%016I64X", Info->LastWriteTime.QuadPart);
    Sbie_snwprintf(change_time_text, RTL_NUMBER_OF_V1(change_time_text),
        L"%016I64X", Info->ChangeTime.QuadPart);
    if (HashValid)
        File_HistoryFormatHash(Hash, hash_text);
    else
        wcscpy(hash_text, L"unavailable");

#define FILE_HISTORY_APPEND_FINAL_FIELD(Name, Value) \
    do { \
        next = File_HistoryAppendMetadataField(updated, Name, Value); \
        Dll_Free(updated); \
        updated = next; \
        if (!updated) \
            return NULL; \
    } while (0)

    FILE_HISTORY_APPEND_FINAL_FIELD(L"size", size_text);
    FILE_HISTORY_APPEND_FINAL_FIELD(L"attributes", attributes_text);
    FILE_HISTORY_APPEND_FINAL_FIELD(L"last_write", last_write_text);
    FILE_HISTORY_APPEND_FINAL_FIELD(L"change_time", change_time_text);
    FILE_HISTORY_APPEND_FINAL_FIELD(L"sha256", hash_text);
    FILE_HISTORY_APPEND_FINAL_FIELD(L"content_reused", L"n");

#undef FILE_HISTORY_APPEND_FINAL_FIELD

    return updated;
}


//---------------------------------------------------------------------------
// File_HistoryUpdatePendingPaths
//---------------------------------------------------------------------------


static _FX VOID File_HistoryUpdatePendingPaths(
    const WCHAR *Artifact, const WCHAR *TruePath, const WCHAR *CopyPath)
{
    WCHAR *meta_path;
    WCHAR *text = NULL;
    WCHAR *updated = NULL;
    WCHAR *updated_copy = NULL;
    WCHAR *updated_dos = NULL;
    WCHAR *updated_copy_dos = NULL;
    WCHAR *escaped_true = NULL;
    WCHAR *escaped_dos = NULL;
    WCHAR *escaped_copy = NULL;
    WCHAR *escaped_copy_dos = NULL;
    NTSTATUS status;
    ULONG length;

    length = wcslen(File_HistoryArtifacts) +
             wcslen(Artifact) + 24;
    meta_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!meta_path)
        return;
    Sbie_snwprintf(meta_path, length, L"%s\\%s\\pending.txt",
        File_HistoryArtifacts, Artifact);

    status = File_HistoryReadText(meta_path, &text);
    if (!NT_SUCCESS(status))
        goto finish;

    escaped_true = File_JournalEscapeField_internal(TruePath);
    escaped_dos = File_HistoryEscapeDosPath(TruePath);
    escaped_copy = File_HistoryEscapeCopyPath(CopyPath, FALSE);
    escaped_copy_dos = File_HistoryEscapeCopyPath(CopyPath, TRUE);
    if (!escaped_true || !escaped_dos ||
            !escaped_copy || !escaped_copy_dos)
        goto finish;

    updated = File_HistorySetMetadataField(
        text, L"path", escaped_true);
    if (!updated)
        goto finish;
    updated_copy = File_HistorySetMetadataField(
        updated, L"copy_path", escaped_copy);
    if (!updated_copy)
        goto finish;

    updated_dos = File_HistorySetMetadataField(
        updated_copy, L"dos_path", escaped_dos);
    if (updated_dos) {
        updated_copy_dos = File_HistorySetMetadataField(
            updated_dos, L"copy_dos_path", escaped_copy_dos);
    }

    File_HistoryWriteTextAtomic(
        meta_path, updated_copy_dos ? updated_copy_dos : updated_copy,
        TRUE);

finish:
    if (escaped_copy_dos)
        Dll_Free(escaped_copy_dos);
    if (escaped_copy)
        Dll_Free(escaped_copy);
    if (escaped_dos)
        Dll_Free(escaped_dos);
    if (escaped_true)
        Dll_Free(escaped_true);
    if (updated_copy_dos)
        Dll_Free(updated_copy_dos);
    if (updated_dos)
        Dll_Free(updated_dos);
    if (updated_copy)
        Dll_Free(updated_copy);
    if (updated)
        Dll_Free(updated);
    if (text)
        Dll_Free(text);
    Dll_Free(meta_path);
}


//---------------------------------------------------------------------------
// File_HistoryIsDescendant
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryIsDescendant(
    const WCHAR *Path, const WCHAR *Directory, ULONG *SuffixOffset)
{
    ULONG length = (ULONG)wcslen(Directory);
    ULONG path_length = (ULONG)wcslen(Path);

    while (length && Directory[length - 1] == L'\\')
        --length;

    if (!length || path_length <= length ||
            _wcsnicmp(Path, Directory, length) != 0 ||
            Path[length] != L'\\') {
        return FALSE;
    }

    *SuffixOffset = length;
    return TRUE;
}


//---------------------------------------------------------------------------
// File_HistoryRenameDirectory
//---------------------------------------------------------------------------


static _FX VOID File_HistoryRenameDirectory(
    const WCHAR *OldTruePath, const WCHAR *OldCopyPath,
    const WCHAR *NewTruePath, const WCHAR *NewCopyPath)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    FILE_DIRECTORY_INFORMATION *info;
    LIST entries;
    HANDLE handle;
    NTSTATUS status;
    BOOLEAN restart = TRUE;
    ULONG info_len;

    List_Init(&entries);

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, File_HistoryIndex);
    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        goto finish;

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (!NT_SUCCESS(status) ||
            (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (NT_SUCCESS(status))
            status = STATUS_ACCESS_DENIED;
        NtClose(handle);
        goto finish;
    }

    info_len = 4096;
    info = Dll_AllocTemp(info_len);
    if (!info) {
        NtClose(handle);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto finish;
    }

    while (1) {
        WCHAR *marker_path;
        WCHAR *text = NULL;
        WCHAR *artifact = NULL;
        WCHAR *old_true = NULL;
        WCHAR *old_copy = NULL;
        FILE_HISTORY_RENAME_ENTRY *entry;
        ULONG name_len;
        ULONG true_suffix;
        ULONG length;

        status = __sys_NtQueryDirectoryFile(
            handle, NULL, NULL, NULL, &iosb,
            info, info_len, FileDirectoryInformation,
            TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(status))
            break;

        name_len = info->FileNameLength / sizeof(WCHAR);
        if ((info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                name_len < 4 ||
                _wcsnicmp(info->FileName + name_len - 4, L".idx", 4) != 0) {
            continue;
        }

        length = wcslen(File_HistoryIndex) + name_len + 2;
        marker_path = Dll_AllocTemp(length * sizeof(WCHAR));
        if (!marker_path) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        Sbie_snwprintf(marker_path, length, L"%s\\%.*s",
            File_HistoryIndex, name_len, info->FileName);

        status = File_HistoryReadText(marker_path, &text);
        Dll_Free(marker_path);
        if (!NT_SUCCESS(status)) {
            if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
                    status == STATUS_OBJECT_PATH_NOT_FOUND ||
                    status == STATUS_NO_SUCH_FILE) {
                status = STATUS_SUCCESS;
                continue;
            }
            break;
        }

        artifact =
            File_HistoryGetMetadataField(text, L"artifact", FALSE);
        old_true =
            File_HistoryGetMetadataField(text, L"path", TRUE);
        old_copy =
            File_HistoryGetCopyPathField(text, L"copy_path");
        if (!artifact || !File_HistoryValidArtifact(artifact) ||
                !old_true ||
                !File_HistoryIsDescendant(
                    old_true, OldTruePath, &true_suffix)) {
            goto next;
        }

        entry = List_Head(&entries);
        while (entry) {
            if (_wcsicmp(entry->TruePath, old_true) == 0)
                goto next;
            entry = List_Next(entry);
        }

        entry = Dll_AllocTemp(sizeof(FILE_HISTORY_RENAME_ENTRY));
        if (!entry) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto next;
        }
        memzero(entry, sizeof(FILE_HISTORY_RENAME_ENTRY));
        entry->Artifact = artifact;
        entry->TruePath = old_true;
        entry->CopyPath = old_copy;
        artifact = NULL;
        old_true = NULL;
        old_copy = NULL;
        List_Insert_After(&entries, NULL, entry);

next:
        if (artifact)
            Dll_Free(artifact);
        if (old_copy)
            Dll_Free(old_copy);
        if (old_true)
            Dll_Free(old_true);
        Dll_Free(text);

        if (!NT_SUCCESS(status))
            break;
    }

    Dll_Free(info);
    NtClose(handle);
    if (status == STATUS_NO_MORE_FILES)
        status = STATUS_SUCCESS;

    while (List_Head(&entries)) {
        FILE_HISTORY_RENAME_ENTRY *entry = List_Head(&entries);
        WCHAR *new_true = NULL;
        WCHAR *new_copy = NULL;
        const WCHAR *copy_base;
        ULONG true_suffix;
        ULONG copy_suffix;
        ULONG length;

        List_Remove(&entries, entry);

        if (!File_HistoryIsDescendant(
                entry->TruePath, OldTruePath, &true_suffix)) {
            goto next_entry;
        }

        copy_base = entry->TruePath;
        copy_suffix = true_suffix;
        if (entry->CopyPath &&
                File_HistoryIsDescendant(
                    entry->CopyPath, OldCopyPath, &copy_suffix)) {
            copy_base = entry->CopyPath;
        }
        else {
            copy_suffix = true_suffix;
        }

        length = wcslen(NewTruePath) +
                 wcslen(entry->TruePath + true_suffix) + 1;
        new_true = Dll_AllocTemp(length * sizeof(WCHAR));
        if (!new_true) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto next_entry;
        }
        Sbie_snwprintf(new_true, length, L"%s%s",
            NewTruePath, entry->TruePath + true_suffix);

        length = wcslen(NewCopyPath) +
                 wcslen(copy_base + copy_suffix) + 1;
        new_copy = Dll_AllocTemp(length * sizeof(WCHAR));
        if (!new_copy) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto next_entry;
        }
        Sbie_snwprintf(new_copy, length, L"%s%s",
            NewCopyPath, copy_base + copy_suffix);

        File_HistoryRenameFile(
            entry->TruePath, new_true, new_copy, entry->Artifact);

next_entry:
        if (new_copy)
            Dll_Free(new_copy);
        if (new_true)
            Dll_Free(new_true);
        if (entry->CopyPath)
            Dll_Free(entry->CopyPath);
        Dll_Free(entry->TruePath);
        Dll_Free(entry->Artifact);
        Dll_Free(entry);
    }

finish:
    if (!NT_SUCCESS(status)) {
        File_HistoryLogWarning(
            L"Directory association remap", status, OldTruePath);
    }
}


//---------------------------------------------------------------------------
// File_HistoryRename
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryRename(
    const WCHAR *OldTruePath, const WCHAR *OldCopyPath,
    const WCHAR *NewTruePath, const WCHAR *NewCopyPath,
    BOOLEAN IsDirectory)
{
    if (!File_HistoryRoot)
        return FALSE;

    if (IsDirectory) {
        File_HistoryRenameDirectory(
            OldTruePath, OldCopyPath, NewTruePath, NewCopyPath);
        return TRUE;
    }
    return File_HistoryRenameFile(
        OldTruePath, NewTruePath, NewCopyPath, NULL);
}


//---------------------------------------------------------------------------
// File_HistoryProcessIsLive
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryQueryProcessCreationTime(
    HANDLE Process, ULONGLONG *CreationTime)
{
    FILETIME creation_time;
    FILETIME exit_time;
    FILETIME kernel_time;
    FILETIME user_time;

    if (!GetProcessTimes(
            Process, &creation_time, &exit_time,
            &kernel_time, &user_time))
        return FALSE;

    *CreationTime =
        ((ULONGLONG)creation_time.dwHighDateTime << 32) |
        creation_time.dwLowDateTime;
    return TRUE;
}


static _FX BOOLEAN File_HistoryProcessIsLive(
    ULONG ProcessId, ULONGLONG CreationTime)
{
    HANDLE process;
    DWORD wait_result;
    ULONGLONG current_creation_time;

    if (!ProcessId)
        return FALSE;
    if (ProcessId == Dll_ProcessId) {
        if (!CreationTime ||
                !File_HistoryQueryProcessCreationTime(
                    GetCurrentProcess(), &current_creation_time))
            return TRUE;
        return current_creation_time == CreationTime;
    }

    process = OpenProcess(
        SYNCHRONIZE | (CreationTime
            ? PROCESS_QUERY_LIMITED_INFORMATION : 0),
        FALSE, ProcessId);
    if (!process && CreationTime)
        process = OpenProcess(SYNCHRONIZE, FALSE, ProcessId);
    if (!process)
        return GetLastError() != ERROR_INVALID_PARAMETER;

    wait_result = WaitForSingleObject(process, 0);
    if (wait_result == WAIT_TIMEOUT && CreationTime &&
            File_HistoryQueryProcessCreationTime(
                process, &current_creation_time) &&
            current_creation_time != CreationTime) {
        wait_result = WAIT_OBJECT_0;
    }
    CloseHandle(process);
    return wait_result == WAIT_TIMEOUT;
}


//---------------------------------------------------------------------------
// File_HistoryQueryIdentity
//---------------------------------------------------------------------------


static _FX NTSTATUS File_HistoryQueryHandleIdentity(
    HANDLE Handle, FILE_INTERNAL_INFORMATION *Internal,
    FILE_NETWORK_OPEN_INFORMATION *Network,
    FILE_STANDARD_INFORMATION *Standard)
{
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    NTSTATUS status;

    status = __sys_NtQueryInformationFile(
        Handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (NT_SUCCESS(status) &&
            (taginfo.FileAttributes &
             (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        status = STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            Handle, &iosb, Internal, sizeof(*Internal),
            FileInternalInformation);
    }
    if (NT_SUCCESS(status)) {
        status = __sys_NtQueryInformationFile(
            Handle, &iosb, Network, sizeof(*Network),
            FileNetworkOpenInformation);
    }
    if (NT_SUCCESS(status) && Standard) {
        status = __sys_NtQueryInformationFile(
            Handle, &iosb, Standard, sizeof(*Standard),
            FileStandardInformation);
    }

    return status;
}


static _FX NTSTATUS File_HistoryQueryIdentity(
    const WCHAR *Path, FILE_INTERNAL_INFORMATION *Internal,
    FILE_NETWORK_OPEN_INFORMATION *Network,
    FILE_STANDARD_INFORMATION *Standard)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    HANDLE handle;
    NTSTATUS status;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, Path);
    status = __sys_NtCreateFile(
        &handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    status = File_HistoryQueryHandleIdentity(
        handle, Internal, Network, Standard);
    NtClose(handle);
    return status;
}


//---------------------------------------------------------------------------
// File_HistoryRecoverArtifact
//---------------------------------------------------------------------------


static _FX VOID File_HistoryRecoverArtifact(const WCHAR *Artifact)
{
    FILE_INTERNAL_INFORMATION pending_internal;
    FILE_INTERNAL_INFORMATION fresh_pending_internal;
    FILE_INTERNAL_INFORMATION copy_internal;
    FILE_NETWORK_OPEN_INFORMATION pending_info;
    FILE_NETWORK_OPEN_INFORMATION fresh_pending_info;
    FILE_NETWORK_OPEN_INFORMATION copy_info;
    FILE_STANDARD_INFORMATION pending_standard;
    FILE_STANDARD_INFORMATION fresh_pending_standard;
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    WCHAR *artifact_path;
    WCHAR *pending_path;
    WCHAR *pending_meta_path;
    WCHAR *version_path;
    WCHAR *version_meta_path;
    WCHAR *pending_text = NULL;
    WCHAR *updated_text = NULL;
    WCHAR *true_path = NULL;
    WCHAR *fresh_true_path = NULL;
    WCHAR *copy_path = NULL;
    WCHAR *pid_text = NULL;
    WCHAR *process_start_text = NULL;
    HANDLE mutex = NULL;
    HANDLE limit_mutex = NULL;
    HANDLE pending_handle = NULL;
    NTSTATUS status;
    ULONG length;
    ULONG process_id;
    ULONGLONG process_start = 0;
    UCHAR hash[FILE_HISTORY_SHA256_SIZE];
    BOOLEAN duplicate_version = FALSE;
    BOOLEAN duplicate_metadata = FALSE;
    BOOLEAN use_collision_name = FALSE;
    BOOLEAN hash_valid;
    BOOLEAN abandoned;

    length = wcslen(File_HistoryArtifacts) + wcslen(Artifact) + 2;
    artifact_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!artifact_path)
        return;
    Sbie_snwprintf(artifact_path, length, L"%s\\%s",
        File_HistoryArtifacts, Artifact);

    length = wcslen(artifact_path) + 144;
    pending_path = Dll_AllocTemp(length * sizeof(WCHAR));
    pending_meta_path = Dll_AllocTemp(length * sizeof(WCHAR));
    version_path = Dll_AllocTemp(length * sizeof(WCHAR));
    version_meta_path = Dll_AllocTemp(length * sizeof(WCHAR));
    if (!pending_path || !pending_meta_path ||
            !version_path || !version_meta_path)
        goto finish;

    Sbie_snwprintf(pending_path, length,
        L"%s\\pending.bin", artifact_path);
    Sbie_snwprintf(pending_meta_path, length,
        L"%s\\pending.txt", artifact_path);

    status = File_HistoryReadText(pending_meta_path, &pending_text);
    if (!NT_SUCCESS(status))
        goto finish;

    true_path =
        File_HistoryGetMetadataField(pending_text, L"path", TRUE);
    if (!true_path)
        goto finish;

    mutex = File_HistoryCreateMutex(true_path);
    if (!mutex)
        goto finish;

    Dll_Free(pending_text);
    pending_text = NULL;
    status = File_HistoryReadText(pending_meta_path, &pending_text);
    if (!NT_SUCCESS(status))
        goto finish;

    fresh_true_path =
        File_HistoryGetMetadataField(pending_text, L"path", TRUE);
    if (!fresh_true_path ||
            _wcsicmp(fresh_true_path, true_path) != 0)
        goto finish;

    copy_path =
        File_HistoryGetCopyPathField(pending_text, L"copy_path");
    pid_text =
        File_HistoryGetMetadataField(pending_text, L"pid", FALSE);
    if (!copy_path || !pid_text)
        goto finish;

    process_id = wcstoul(pid_text, NULL, 10);
    process_start_text =
        File_HistoryGetMetadataField(
            pending_text, L"process_start", FALSE);
    if (process_start_text)
        process_start = _wcstoui64(process_start_text, NULL, 16);
    if (File_HistoryProcessIsLive(process_id, process_start))
        goto finish;

    status = File_HistoryQueryIdentity(
        pending_path, &pending_internal, &pending_info, &pending_standard);
    if (!NT_SUCCESS(status))
        goto finish;

    if (File_HistoryMaxFileSize &&
            pending_info.EndOfFile.QuadPart > 0 &&
            (ULONGLONG)pending_info.EndOfFile.QuadPart >
                File_HistoryMaxFileSize) {
        limit_mutex = File_HistoryCreateLimitMutex(&abandoned);
        if (!limit_mutex) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto log_failure;
        }
        if (abandoned)
            File_HistoryInvalidateUsage();
        status = File_HistoryDeleteFile(pending_path);
        if (NT_SUCCESS(status)) {
            NTSTATUS counter_status;

            File_HistoryInvalidateUsage();
            File_HistoryDeleteFile(pending_meta_path);
            counter_status = File_HistoryAdjustMarkerVersions(true_path, -1);
            if (!NT_SUCCESS(counter_status) &&
                    counter_status != STATUS_OBJECT_NAME_NOT_FOUND) {
                File_HistoryLogWarning(
                    L"Oversized pending version counter rollback",
                    counter_status, true_path);
            }
        }
        else {
            File_HistoryLogWarning(
                L"Oversized pending evidence cleanup",
                status, true_path);
        }
        File_HistoryReleaseMutex(limit_mutex);
        limit_mutex = NULL;
        goto finish;
    }

    status = File_HistoryQueryIdentity(
        copy_path, &copy_internal, &copy_info, NULL);
    if (NT_SUCCESS(status)) {
        if (copy_internal.IndexNumber.QuadPart ==
                pending_internal.IndexNumber.QuadPart) {
            updated_text =
                File_HistorySetMetadataField(
                    pending_text, L"state", L"still-live");
            if (updated_text)
                File_HistoryWriteTextAtomic(
                    pending_meta_path, updated_text, TRUE);
            goto finish;
        }
    }
    else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
             status != STATUS_OBJECT_PATH_NOT_FOUND &&
             status != STATUS_NO_SUCH_FILE) {
        goto finish;
    }

    if (pending_standard.NumberOfLinks > 1) {
        updated_text =
            File_HistorySetMetadataField(
                pending_text, L"state", L"still-linked");
        if (updated_text)
            File_HistoryWriteTextAtomic(
                pending_meta_path, updated_text, TRUE);
        goto finish;
    }

    Sbie_snwprintf(version_path, length,
        L"%s\\%016I64X-%016I64X-%016I64X.bin",
        artifact_path, pending_info.LastWriteTime.QuadPart,
        pending_info.ChangeTime.QuadPart,
        pending_info.EndOfFile.QuadPart);
    Sbie_snwprintf(version_meta_path, length,
        L"%s\\%016I64X-%016I64X-%016I64X.txt",
        artifact_path, pending_info.LastWriteTime.QuadPart,
        pending_info.ChangeTime.QuadPart,
        pending_info.EndOfFile.QuadPart);

    status = File_HistoryQueryIdentity(
        version_path, &copy_internal, &copy_info, NULL);
    if (NT_SUCCESS(status)) {
        if (File_HistoryFilesEqual(pending_path, version_path)) {
            duplicate_version = TRUE;
            status = File_HistoryQueryIdentity(
                version_meta_path, &copy_internal, &copy_info, NULL);
            if (NT_SUCCESS(status))
                duplicate_metadata = TRUE;
            else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                    status != STATUS_OBJECT_PATH_NOT_FOUND &&
                    status != STATUS_NO_SUCH_FILE) {
                goto log_failure;
            }
        }
        else {
            use_collision_name = TRUE;
        }
    }
    else {
        if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                status != STATUS_OBJECT_PATH_NOT_FOUND &&
                status != STATUS_NO_SUCH_FILE) {
            goto log_failure;
        }

        status = File_HistoryQueryIdentity(
            version_meta_path, &copy_internal, &copy_info, NULL);
        if (NT_SUCCESS(status))
            use_collision_name = TRUE;
        else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                status != STATUS_OBJECT_PATH_NOT_FOUND &&
                status != STATUS_NO_SUCH_FILE) {
            goto log_failure;
        }
    }

    if (use_collision_name) {
        status = File_HistorySelectCollisionPair(
            artifact_path, &pending_info,
            version_path, version_meta_path, length);
        if (!NT_SUCCESS(status))
            goto log_failure;
    }

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, pending_path);
    status = __sys_NtCreateFile(
        &pending_handle,
        DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, 0, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (status == STATUS_SHARING_VIOLATION) {
        updated_text =
            File_HistorySetMetadataField(
                pending_text, L"state", L"still-open");
        if (updated_text)
            File_HistoryWriteTextAtomic(
                pending_meta_path, updated_text, TRUE);
        goto finish;
    }
    if (!NT_SUCCESS(status))
        goto log_failure;

    status = File_HistoryQueryHandleIdentity(
        pending_handle, &fresh_pending_internal,
        &fresh_pending_info, &fresh_pending_standard);
    if (!NT_SUCCESS(status))
        goto log_failure;
    if (fresh_pending_internal.IndexNumber.QuadPart !=
            pending_internal.IndexNumber.QuadPart ||
            !File_HistorySameGenerationInfo(
                &pending_info, &fresh_pending_info) ||
            fresh_pending_standard.NumberOfLinks != 1) {
        goto finish;
    }

    if (!duplicate_metadata) {
        hash_valid = File_HistoryHashHandle(
            pending_handle, &fresh_pending_info, hash);
        updated_text = File_HistoryFinalizeMetadata(
            pending_text, &fresh_pending_info, hash, hash_valid);
        if (!updated_text) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto log_failure;
        }

        status = File_HistoryWriteTextAtomic(
            version_meta_path, updated_text, FALSE);
        if (!NT_SUCCESS(status))
            goto log_failure;
    }

    if (duplicate_version) {
        limit_mutex = File_HistoryCreateLimitMutex(&abandoned);
        if (!limit_mutex)
            goto log_failure;
        if (abandoned)
            File_HistoryInvalidateUsage();
        status = File_HistoryDeleteHandle(pending_handle);
        NtClose(pending_handle);
        pending_handle = NULL;
        if (NT_SUCCESS(status))
            File_HistoryInvalidateUsage();
        if (NT_SUCCESS(status) && pending_info.EndOfFile.QuadPart > 0) {
            NTSTATUS counter_status =
                File_HistoryAdjustMarkerVersions(true_path, -1);
            if (!NT_SUCCESS(counter_status) &&
                    counter_status != STATUS_OBJECT_NAME_NOT_FOUND) {
                File_HistoryLogWarning(
                    L"Duplicate pending version counter rollback",
                    counter_status, true_path);
            }
        }
        File_HistoryReleaseMutex(limit_mutex);
        limit_mutex = NULL;
    }
    else {
        limit_mutex = File_HistoryCreateLimitMutex(&abandoned);
        if (!limit_mutex)
            goto log_failure;
        if (abandoned)
            File_HistoryInvalidateUsage();
        status = File_HistoryRenameHandle(
            pending_handle, version_path, FALSE);
        NtClose(pending_handle);
        pending_handle = NULL;
        if (NT_SUCCESS(status)) {
            File_HistoryInvalidateUsage();
            File_HistoryReleaseMutex(limit_mutex);
            limit_mutex = NULL;
        }
        else {
            File_HistoryReleaseMutex(limit_mutex);
            limit_mutex = NULL;
        }
        if (status == STATUS_OBJECT_NAME_COLLISION) {
            if (File_HistoryFilesEqual(
                    pending_path, version_path)) {
                limit_mutex = File_HistoryCreateLimitMutex(&abandoned);
                if (!limit_mutex)
                    goto log_failure;
                if (abandoned)
                    File_HistoryInvalidateUsage();
                status = File_HistoryDeleteFile(pending_path);
                if (NT_SUCCESS(status) &&
                        pending_info.EndOfFile.QuadPart > 0) {
                    NTSTATUS counter_status;

                    File_HistoryInvalidateUsage();
                    counter_status = File_HistoryAdjustMarkerVersions(
                        true_path, -1);
                    if (!NT_SUCCESS(counter_status) &&
                            counter_status != STATUS_OBJECT_NAME_NOT_FOUND) {
                        File_HistoryLogWarning(
                            L"Collision pending version counter rollback",
                            counter_status, true_path);
                    }
                }
                File_HistoryReleaseMutex(limit_mutex);
                limit_mutex = NULL;
            }
            else
                File_HistoryDeleteFile(version_meta_path);
        }
        else if (!NT_SUCCESS(status) &&
                status != STATUS_OBJECT_NAME_COLLISION) {
            File_HistoryDeleteFile(version_meta_path);
        }
    }
    if (NT_SUCCESS(status))
        File_HistoryDeleteFile(pending_meta_path);
    else {
log_failure:
        File_HistoryLogWarning(
            L"Pending evidence recovery", status, true_path);
    }

finish:
    if (pending_handle)
        NtClose(pending_handle);
    if (limit_mutex)
        File_HistoryReleaseMutex(limit_mutex);
    if (mutex)
        File_HistoryReleaseMutex(mutex);
    if (pid_text)
        Dll_Free(pid_text);
    if (process_start_text)
        Dll_Free(process_start_text);
    if (copy_path)
        Dll_Free(copy_path);
    if (fresh_true_path)
        Dll_Free(fresh_true_path);
    if (true_path)
        Dll_Free(true_path);
    if (updated_text)
        Dll_Free(updated_text);
    if (pending_text)
        Dll_Free(pending_text);
    if (version_meta_path)
        Dll_Free(version_meta_path);
    if (version_path)
        Dll_Free(version_path);
    if (pending_meta_path)
        Dll_Free(pending_meta_path);
    if (pending_path)
        Dll_Free(pending_path);
    Dll_Free(artifact_path);
}


//---------------------------------------------------------------------------
// File_HistoryRecoverPending
//---------------------------------------------------------------------------


static _FX VOID File_HistoryRecoverPending(void)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    FILE_DIRECTORY_INFORMATION *info;
    HANDLE handle;
    NTSTATUS status;
    BOOLEAN restart = TRUE;
    ULONG info_len;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, File_HistoryArtifacts);
    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status))
        return;

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (!NT_SUCCESS(status) ||
            (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        NtClose(handle);
        return;
    }

    info_len = 4096;
    info = Dll_AllocTemp(info_len);
    if (!info) {
        NtClose(handle);
        return;
    }

    while (1) {
        WCHAR artifact[80];
        ULONG name_len;

        status = __sys_NtQueryDirectoryFile(
            handle, NULL, NULL, NULL, &iosb,
            info, info_len, FileDirectoryInformation,
            TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(status))
            break;

        name_len = info->FileNameLength / sizeof(WCHAR);
        if (name_len >= RTL_NUMBER_OF_V1(artifact))
            continue;
        wmemcpy(artifact, info->FileName, name_len);
        artifact[name_len] = L'\0';

        if (File_HistoryValidArtifact(artifact))
            File_HistoryRecoverArtifact(artifact);
    }

    Dll_Free(info);
    NtClose(handle);
}


//---------------------------------------------------------------------------
// File_HistoryFindJournalSeparator
//---------------------------------------------------------------------------


static _FX WCHAR *File_HistoryFindJournalSeparator(WCHAR *Text)
{
    while (*Text) {
        if (*Text == L'\\' && Text[1]) {
            Text += 2;
            continue;
        }
        if (*Text == L'|')
            return Text;
        ++Text;
    }
    return NULL;
}


//---------------------------------------------------------------------------
// File_HistoryProcessDeletionJournal
//---------------------------------------------------------------------------


static _FX BOOLEAN File_HistoryProcessDeletionJournal(
    const WCHAR *JournalPath)
{
    WCHAR *text = NULL;
    BOOLEAN failed = FALSE;
    BOOLEAN updated = FALSE;
    BOOLEAN complete = TRUE;
    NTSTATUS status;

    status = File_HistoryReadText(JournalPath, &text);
    if (!NT_SUCCESS(status))
        return FALSE;

    while (*text) {
        WCHAR *end = wcschr(text, L'\n');
        WCHAR *next_text;
        WCHAR *separator;
        WCHAR *true_path;
        WCHAR *count_end;
        ULONGLONG count;
        ULONG remaining_length;
        HANDLE mutex = NULL;
        HANDLE limit_mutex = NULL;
        BOOLEAN abandoned;

        if (end) {
            remaining_length = (ULONG)wcslen(end + 1);
            *end = L'\0';
            if (end > text && end[-1] == L'\r')
                end[-1] = L'\0';
        }
        else
            remaining_length = 0;

        next_text = Dll_AllocTemp(
            (remaining_length + 1) * sizeof(WCHAR));
        if (!next_text) {
            complete = FALSE;
            failed = TRUE;
            break;
        }
        if (end)
            wcscpy(next_text, end + 1);
        else
            next_text[0] = L'\0';

        if (*text == (WCHAR)0xFEFF)
            separator = File_HistoryFindJournalSeparator(text + 1);
        else
            separator = File_HistoryFindJournalSeparator(text);
        if (!separator || separator == text || !separator[1]) {
            status = File_HistoryWriteTextAtomic(
                JournalPath, next_text, TRUE);
            if (!NT_SUCCESS(status)) {
                Dll_Free(next_text);
                complete = FALSE;
                failed = TRUE;
                break;
            }
            failed = TRUE;
            Dll_Free(text);
            text = next_text;
            continue;
        }

        *separator = L'\0';
        count_end = NULL;
        count = _wcstoui64(separator + 1, &count_end, 10);
        if (count == 0 || count > 0x7FFFFFFFULL ||
                count_end == separator + 1 || *count_end != L'\0') {
            *separator = L'|';
            status = File_HistoryWriteTextAtomic(
                JournalPath, next_text, TRUE);
            if (!NT_SUCCESS(status)) {
                Dll_Free(next_text);
                complete = FALSE;
                failed = TRUE;
                break;
            }
            failed = TRUE;
            Dll_Free(text);
            text = next_text;
            continue;
        }

        true_path = File_JournalUnescapeField_internal(
            *text == (WCHAR)0xFEFF ? text + 1 : text);
        *separator = L'|';
        if (!true_path) {
            Dll_Free(next_text);
            complete = FALSE;
            failed = TRUE;
            break;
        }
        if (!*true_path) {
            Dll_Free(true_path);
            status = File_HistoryWriteTextAtomic(
                JournalPath, next_text, TRUE);
            if (!NT_SUCCESS(status)) {
                Dll_Free(next_text);
                complete = FALSE;
                failed = TRUE;
                break;
            }
            failed = TRUE;
            Dll_Free(text);
            text = next_text;
            continue;
        }

        mutex = File_HistoryCreateMutexEx(
            true_path, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
        if (!mutex) {
            Dll_Free(true_path);
            Dll_Free(next_text);
            complete = FALSE;
            failed = TRUE;
            break;
        }
        limit_mutex = File_HistoryCreateLimitMutexEx(
            &abandoned, FILE_HISTORY_RENAME_MUTEX_TIMEOUT_MS);
        if (!limit_mutex) {
            File_HistoryReleaseMutex(mutex);
            Dll_Free(true_path);
            Dll_Free(next_text);
            complete = FALSE;
            failed = TRUE;
            break;
        }
        if (abandoned)
            File_HistoryInvalidateUsage();

        status = File_HistoryWriteTextAtomic(
            JournalPath, next_text, TRUE);
        if (!NT_SUCCESS(status)) {
            File_HistoryReleaseMutex(limit_mutex);
            File_HistoryReleaseMutex(mutex);
            Dll_Free(true_path);
            Dll_Free(next_text);
            complete = FALSE;
            failed = TRUE;
            break;
        }

        status = File_HistoryAdjustMarkerVersions(
            true_path, -(LONG)count);
        if (NT_SUCCESS(status))
            updated = TRUE;
        else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
                 status != STATUS_OBJECT_PATH_NOT_FOUND &&
                 status != STATUS_NO_SUCH_FILE) {
            File_HistoryLogWarning(
                L"File History deletion journal", status, true_path);
            failed = TRUE;
        }
        File_HistoryReleaseMutex(limit_mutex);
        File_HistoryReleaseMutex(mutex);
        Dll_Free(true_path);
        Dll_Free(text);
        text = next_text;
    }

    if (complete) {
        status = File_HistoryDeleteFile(JournalPath);
        if (!NT_SUCCESS(status)) {
            File_HistoryLogWarning(
                L"File History deletion journal cleanup", status, JournalPath);
            failed = TRUE;
        }
    }
    if (updated)
        File_HistoryInvalidateUsage();
    Dll_Free(text);
    return !failed;
}


//---------------------------------------------------------------------------
// File_HistoryApplyDeletionJournal
//---------------------------------------------------------------------------


static _FX VOID File_HistoryApplyDeletionJournal(void)
{
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING objname;
    IO_STATUS_BLOCK iosb;
    FILE_ATTRIBUTE_TAG_INFORMATION taginfo;
    FILE_DIRECTORY_INFORMATION *info;
    HANDLE handle;
    HANDLE mutex;
    NTSTATUS status;
    BOOLEAN restart = TRUE;
    ULONG info_len;

    mutex = File_HistoryCreateDeltaMutex();
    if (!mutex)
        return;

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlInitUnicodeString(&objname, File_HistoryDeltas);
    status = __sys_NtCreateFile(
        &handle, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objattrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status)) {
        File_HistoryReleaseMutex(mutex);
        return;
    }

    status = __sys_NtQueryInformationFile(
        handle, &iosb, &taginfo, sizeof(taginfo),
        FileAttributeTagInformation);
    if (!NT_SUCCESS(status) ||
            (taginfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        NtClose(handle);
        File_HistoryReleaseMutex(mutex);
        return;
    }

    info_len = 4096;
    info = Dll_AllocTemp(info_len);
    if (!info) {
        NtClose(handle);
        File_HistoryReleaseMutex(mutex);
        return;
    }

    while (1) {
        ULONG name_len;
        ULONG length;
        WCHAR *journal_path;

        status = __sys_NtQueryDirectoryFile(
            handle, NULL, NULL, NULL, &iosb,
            info, info_len, FileDirectoryInformation,
            TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(status))
            break;

        name_len = info->FileNameLength / sizeof(WCHAR);
        if ((info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                name_len < 4 ||
                _wcsnicmp(info->FileName + name_len - 4, L".jrn", 4) != 0)
            continue;

        length = wcslen(File_HistoryDeltas) + name_len + 2;
        journal_path = Dll_AllocTemp(length * sizeof(WCHAR));
        if (!journal_path)
            break;
        Sbie_snwprintf(journal_path, length, L"%s\\%.*s",
            File_HistoryDeltas, name_len, info->FileName);
        File_HistoryProcessDeletionJournal(journal_path);
        Dll_Free(journal_path);
    }

    Dll_Free(info);
    NtClose(handle);
    File_HistoryReleaseMutex(mutex);
}


//---------------------------------------------------------------------------
// File_HistoryPrepareCapture
//---------------------------------------------------------------------------


static _FX FILE_HISTORY_CLOSE *File_HistoryPrepareCapture(HANDLE Handle, BOOLEAN WriterOnly)
{
    FILE_ACCESS_INFORMATION access;
    FILE_INTERNAL_INFORMATION internal;
    FILE_NETWORK_OPEN_INFORMATION network;
    FILE_STANDARD_INFORMATION standard;
    IO_STATUS_BLOCK iosb;
    THREAD_DATA *tls;
    FILE_HISTORY_CLOSE *entry = NULL;

    if (!File_HistoryRoot)
        return NULL;
    if (WriterOnly && (!NT_SUCCESS(__sys_NtQueryInformationFile(
            Handle, &iosb, &access, sizeof(access), FileAccessInformation)) ||
            !(access.AccessFlags & (FILE_WRITE_DATA | FILE_APPEND_DATA))))
        return NULL;
    if (!NT_SUCCESS(File_HistoryQueryHandleIdentity(
            Handle, &internal, &network, &standard)) || standard.DeletePending)
        return NULL;

    tls = Dll_GetTlsData(NULL);
    Dll_PushTlsNameBuffer(tls);
    __try {
        UNICODE_STRING name;
        WCHAR *true_path, *copy_path;
        ULONG flags = 0;
        ULONG true_len, copy_len, root_len;

        RtlInitUnicodeString(&name, L"");
        if (!NT_SUCCESS(File_GetName(Handle, &name, &true_path, &copy_path, &flags)) ||
                !(flags & FGN_IS_BOXED_PATH) || wcschr(copy_path, L':'))
            __leave;
        root_len = wcslen(File_HistoryRoot);
        if (_wcsnicmp(copy_path, File_HistoryRoot, root_len) == 0 &&
                (copy_path[root_len] == L'\\' || !copy_path[root_len]))
            __leave;
        if (!File_HistoryMatches(true_path, NULL))
            __leave;
        true_len = wcslen(true_path);
        copy_len = wcslen(copy_path);
        if (true_len > 32767 || copy_len > 32767)
            __leave;
        entry = Dll_AllocTemp(sizeof(*entry) +
            (true_len + copy_len + 1) * sizeof(WCHAR));
        if (!entry)
            __leave;
        memzero(entry, sizeof(*entry));
        entry->FileId = internal.IndexNumber.QuadPart;
        entry->CreationTime = network.CreationTime.QuadPart;
        entry->OpenInfo = network;
        wcscpy(entry->TruePath, true_path);
        entry->CopyPath = entry->TruePath + true_len + 1;
        wcscpy(entry->CopyPath, copy_path);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (entry)
            Dll_Free(entry);
        entry = NULL;
    }
    Dll_PopTlsNameBuffer(tls);
    return entry;
}


static _FX FILE_HISTORY_CLOSE *File_HistoryPrepareClose(HANDLE Handle)
{
    return File_HistoryPrepareCapture(Handle, TRUE);
}


static _FX NTSTATUS File_HistoryCaptureVerified(
    FILE_HISTORY_CLOSE *Entry, const WCHAR *Operation)
{
    const WCHAR *source = _wcsicmp(Operation, L"close") == 0
        ? L"Post-close source" : Operation;
    OBJECT_ATTRIBUTES attrs;
    UNICODE_STRING name;
    IO_STATUS_BLOCK iosb;
    FILE_INTERNAL_INFORMATION internal;
    FILE_NETWORK_OPEN_INFORMATION network;
    FILE_STANDARD_INFORMATION standard;
    HANDLE identity = NULL;
    union {
        FILE_FS_VOLUME_INFORMATION Info;
        UCHAR Buffer[sizeof(FILE_FS_VOLUME_INFORMATION) + MAX_PATH * sizeof(WCHAR)];
    } volume;
    ULONG volume_serial;
    LARGE_INTEGER volume_creation;
    NTSTATUS status;

    RtlInitUnicodeString(&name, Entry->CopyPath);
    InitializeObjectAttributes(&attrs, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = __sys_NtCreateFile(&identity,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &attrs, &iosb, NULL, 0, FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
        FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(status)) {
        if (status != STATUS_SHARING_VIOLATION && status != STATUS_OBJECT_NAME_NOT_FOUND &&
                status != STATUS_OBJECT_PATH_NOT_FOUND && status != STATUS_NO_SUCH_FILE)
            File_HistoryLogWarning(source, status, Entry->TruePath);
        return status;
    }
    status = File_HistoryQueryHandleIdentity(identity, &internal, &network, &standard);
    if (!NT_SUCCESS(status))
        goto source_failed;
    if (standard.DeletePending ||
            (ULONGLONG)internal.IndexNumber.QuadPart != Entry->FileId ||
            network.CreationTime.QuadPart != Entry->CreationTime)
        goto finish;

    status = __sys_NtQueryVolumeInformationFile(identity, &iosb,
        &volume, sizeof(volume), FileFsVolumeInformation);
    if (!NT_SUCCESS(status))
        goto source_failed;
    volume_serial = volume.Info.VolumeSerialNumber;
    volume_creation = volume.Info.VolumeCreationTime;

    // API_OPEN_FILE uses IO_IGNORE_SHARE_ACCESS_CHECK in the driver.
    // Reuse this handle for every source read; do not fall back to a shared read open.
    status = SbieApi_OpenFile(&Entry->SourceHandle, Entry->CopyPath);
    if (!NT_SUCCESS(status))
        goto source_failed;
    status = File_HistoryQueryHandleIdentity(
        Entry->SourceHandle, &internal, &network, &standard);
    if (!NT_SUCCESS(status))
        goto source_failed;
    if (standard.DeletePending ||
            (ULONGLONG)internal.IndexNumber.QuadPart != Entry->FileId ||
            network.CreationTime.QuadPart != Entry->CreationTime) {
        status = STATUS_OBJECT_TYPE_MISMATCH;
        goto source_failed;
    }
    status = __sys_NtQueryVolumeInformationFile(Entry->SourceHandle, &iosb,
        &volume, sizeof(volume), FileFsVolumeInformation);
    if (!NT_SUCCESS(status))
        goto source_failed;
    if (volume.Info.VolumeSerialNumber != volume_serial ||
            volume.Info.VolumeCreationTime.QuadPart != volume_creation.QuadPart) {
        status = STATUS_OBJECT_TYPE_MISMATCH;
        goto source_failed;
    }
    status = File_HistoryCaptureEx(Entry->TruePath, Entry->CopyPath, Operation, Entry);
    goto finish;

source_failed:
    if (status != STATUS_SHARING_VIOLATION && status != STATUS_OBJECT_NAME_NOT_FOUND &&
            status != STATUS_OBJECT_PATH_NOT_FOUND && status != STATUS_NO_SUCH_FILE)
        File_HistoryLogWarning(source, status, Entry->TruePath);
finish:
    if (Entry->SourceHandle) {
        __sys_NtClose(Entry->SourceHandle);
        Entry->SourceHandle = NULL;
    }
    __sys_NtClose(identity);
    return status;
}


static _FX VOID File_HistoryCaptureReplacement(
    HANDLE SourceHandle, const WCHAR *TruePath, const WCHAR *CopyPath)
{
    // A rename handle can have DELETE access without write access.
    FILE_HISTORY_CLOSE *entry = File_HistoryPrepareCapture(SourceHandle, FALSE);
    if (!entry)
        return;

    if (_wcsicmp(entry->CopyPath, CopyPath) == 0 &&
            File_HistoryPathsEqual(entry->TruePath, TruePath)) {
        File_HistoryCaptureVerified(entry, L"save");
    }
    Dll_Free(entry);
}


static DWORD WINAPI File_HistoryCloseWorker(void *Unused)
{
    THREAD_DATA *tls = Dll_GetTlsData(NULL);
    BOOLEAN saved_lock = tls->file_NtClose_lock;
    (void)Unused;
    tls->file_NtClose_lock = TRUE;

    InterlockedExchange(&File_HistoryWorkerId, (LONG)GetCurrentThreadId());
    for (;;) {
        FILE_HISTORY_CLOSE *entry;
        NTSTATUS status;
        ULONG ticks;
        DWORD wait_ms = INFINITE;
        BOOLEAN checkpoint = FALSE;
        EnterCriticalSection(&File_HistoryCloseLock);
        ticks = GetTickCount();
        entry = List_Head(&File_HistoryCloseQueue);
        // A busy file gets a capture attempt, not a guarantee of stable content.
        while (entry) {
            ULONG delay = File_HistoryCoalesceMs;
            ULONG elapsed = ticks - entry->Ticks;
            ULONG age = ticks - entry->FirstTicks;
            if (File_HistoryDraining)
                delay = entry->Retries ? FILE_HISTORY_CLOSE_POLL_MS : 0;
            if (elapsed >= delay ||
                    (File_HistoryMaxDelayMs && age >= File_HistoryMaxDelayMs))
                break;
            if (delay - elapsed < wait_ms)
                wait_ms = delay - elapsed;
            if (File_HistoryMaxDelayMs && File_HistoryMaxDelayMs - age < wait_ms)
                wait_ms = File_HistoryMaxDelayMs - age;
            entry = List_Next(entry);
        }
        if (entry) {
            List_Remove(&File_HistoryCloseQueue, entry);
            File_HistoryInFlight = entry;
        }
        else if (!File_HistoryDraining) {
            entry = List_Head(&File_HistoryWriters);
            while (entry) {
                ULONG elapsed = ticks - entry->Ticks;
                if (elapsed >= File_HistoryCheckpointMs) {
                    checkpoint = TRUE;
                    File_HistoryChecking = entry;
                    break;
                }
                if (File_HistoryCheckpointMs - elapsed < wait_ms)
                    wait_ms = File_HistoryCheckpointMs - elapsed;
                entry = List_Next(entry);
            }
        }
        if (!entry && wait_ms == INFINITE) {
            InterlockedExchange(&File_HistoryWorkerId, 0);
            InterlockedExchange(&File_HistoryCloseWorkerRunning, FALSE);
            LeaveCriticalSection(&File_HistoryCloseLock);
            break;
        }
        LeaveCriticalSection(&File_HistoryCloseLock);
        if (!entry) {
            if (!File_HistoryCloseEvent ||
                    WaitForSingleObject(File_HistoryCloseEvent, wait_ms) == WAIT_FAILED)
                Sleep(wait_ms < FILE_HISTORY_CLOSE_POLL_MS ? wait_ms : FILE_HISTORY_CLOSE_POLL_MS);
            continue;
        }
        if (checkpoint) {
            File_HistoryCaptureVerified(entry, L"checkpoint");
            EnterCriticalSection(&File_HistoryCloseLock);
            if (File_HistoryChecking) {
                File_HistoryChecking = NULL;
                entry->Ticks = GetTickCount();
                List_Remove(&File_HistoryWriters, entry);
                List_Insert_After(&File_HistoryWriters, NULL, entry);
                entry = NULL;
            }
            LeaveCriticalSection(&File_HistoryCloseLock);
            if (entry)
                Dll_Free(entry);
            continue;
        }
        status = File_HistoryCaptureVerified(entry, L"close");
        EnterCriticalSection(&File_HistoryCloseLock);
        if (File_HistoryInFlight) {
            File_HistoryInFlight = NULL;
            if ((status == STATUS_RETRY || status == STATUS_SHARING_VIOLATION ||
                    status == STATUS_FILE_LOCK_CONFLICT) &&
                    ++entry->Retries < FILE_HISTORY_CLOSE_RETRIES) {
                entry->FirstTicks = entry->Ticks = GetTickCount();
                List_Insert_After(&File_HistoryCloseQueue, NULL, entry);
                entry = NULL;
            }
            else
                --File_HistoryCloseCount;
        }
        LeaveCriticalSection(&File_HistoryCloseLock);
        if (entry && entry->Retries >= FILE_HISTORY_CLOSE_RETRIES)
            File_HistoryLogWarning(L"Post-close capture", status, entry->TruePath);
        if (entry)
            Dll_Free(entry);
    }
    tls->file_NtClose_lock = saved_lock;
    return 0;
}


// Called with the queue lock held. One worker services both kinds of capture.
static _FX BOOLEAN File_HistoryStartWorker(void)
{
    if (!File_HistoryCloseWorkerRunning) {
        if (!QueueUserWorkItem(File_HistoryCloseWorker, NULL, WT_EXECUTELONGFUNCTION))
            return FALSE;
        InterlockedExchange(&File_HistoryCloseWorkerRunning, TRUE);
    }
    return TRUE;
}


// A duplicate-close can release the handle number before the hook returns.
// Match its original registration, not a later writer with the same number.
_FX ULONGLONG File_HistoryWriterId(HANDLE Process, HANDLE Handle)
{
    FILE_HISTORY_CLOSE *entry;
    ULONGLONG id = 0;
    if (!File_HistoryCheckpointMs || !File_HistoryCloseEvent)
        return 0;
    if (Process != NtCurrentProcess() && GetProcessId(Process) != Dll_ProcessId)
        return 0;
    EnterCriticalSection(&File_HistoryCloseLock);
    entry = List_Head(&File_HistoryWriters);
    while (entry && entry->WriterHandle != Handle)
        entry = List_Next(entry);
    if (entry)
        id = entry->WatchId;
    LeaveCriticalSection(&File_HistoryCloseLock);
    return id;
}


_FX VOID File_HistoryForgetWriter(HANDLE Handle, ULONGLONG WatchId)
{
    FILE_HISTORY_CLOSE *entry;
    if (!File_HistoryCheckpointMs || !File_HistoryCloseEvent)
        return;

    EnterCriticalSection(&File_HistoryCloseLock);
    entry = List_Head(&File_HistoryWriters);
    while (entry && (entry->WriterHandle != Handle || (WatchId && entry->WatchId != WatchId)))
        entry = List_Next(entry);
    if (!entry) {
        LeaveCriticalSection(&File_HistoryCloseLock);
        return;
    }
    List_Remove(&File_HistoryWriters, entry);
    if (File_HistoryChecking == entry) {
        // A capture already in progress owns the entry until it finishes.
        File_HistoryChecking = NULL;
        entry = NULL;
    }
    LeaveCriticalSection(&File_HistoryCloseLock);
    if (entry)
        Dll_Free(entry);
    SetEvent(File_HistoryCloseEvent);
}


static _FX VOID File_HistoryWatchWriter(HANDLE Handle)
{
    FILE_HISTORY_CLOSE *entry;

    if (!File_HistoryCheckpointMs || !File_HistoryCloseEvent || File_HistoryDraining)
        return;
    entry = File_HistoryPrepareClose(Handle);
    if (!entry)
        return;

    // The worker reopens the boxed path and checks its identity on every tick.
    File_HistoryForgetWriter(Handle, 0);
    EnterCriticalSection(&File_HistoryCloseLock);
    if (!File_HistoryDraining &&
            List_Count(&File_HistoryWriters) < FILE_HISTORY_CLOSE_QUEUE_LIMIT &&
            File_HistoryStartWorker()) {
        entry->WriterHandle = Handle;
        entry->WatchId = ++File_HistoryNextWatchId;
        entry->Ticks = GetTickCount();
        List_Insert_After(&File_HistoryWriters, NULL, entry);
        entry = NULL;
    }
    LeaveCriticalSection(&File_HistoryCloseLock);
    if (entry)
        Dll_Free(entry);
    else
        SetEvent(File_HistoryCloseEvent);
}


static _FX void File_HistoryCompleteClose(FILE_HISTORY_CLOSE *Entry, BOOLEAN Capture)
{
    FILE_HISTORY_CLOSE *old;
    const WCHAR *fallback = NULL;
    if (!Entry)
        return;
    if (Capture && File_HistoryCoalesceMs) {
        EnterCriticalSection(&File_HistoryCloseLock);
        old = List_Head(&File_HistoryCloseQueue);
        while (old && _wcsicmp(old->CopyPath, Entry->CopyPath) != 0)
            old = List_Next(old);
        Entry->FirstTicks = Entry->Ticks = GetTickCount();
        if (old) {
            if (old->FileId == Entry->FileId && old->CreationTime == Entry->CreationTime &&
                    _wcsicmp(old->TruePath, Entry->TruePath) == 0)
                Entry->FirstTicks = old->FirstTicks;
            List_Remove(&File_HistoryCloseQueue, old);
            --File_HistoryCloseCount;
            Dll_Free(old);
        }
        // Transfer only the reservation. The worker still owns the old entry.
        if (File_HistoryInFlight &&
                _wcsicmp(File_HistoryInFlight->CopyPath, Entry->CopyPath) == 0) {
            File_HistoryInFlight = NULL;
            --File_HistoryCloseCount;
        }
        if (File_HistoryCloseCount < FILE_HISTORY_CLOSE_QUEUE_LIMIT) {
            if (!File_HistoryStartWorker())
                fallback = L"FileHistory: worker scheduling failed, capturing synchronously";
            else {
                List_Insert_After(&File_HistoryCloseQueue, NULL, Entry);
                ++File_HistoryCloseCount;
                Entry = NULL;
            }
        }
        LeaveCriticalSection(&File_HistoryCloseLock);
        if (!Entry && File_HistoryCloseEvent)
            SetEvent(File_HistoryCloseEvent);
        if (Entry && (Dll_ApiTrace || Dll_FileTrace))
            SbieApi_MonitorPut2(MONITOR_APICALL | MONITOR_TRACE,
                fallback ? fallback : L"FileHistory: queue full, capturing synchronously", FALSE);
    }
    if (Entry) {
        if (Capture) {
            NTSTATUS status = File_HistoryCaptureVerified(Entry, L"close");
            if (status == STATUS_RETRY || status == STATUS_SHARING_VIOLATION ||
                    status == STATUS_FILE_LOCK_CONFLICT)
                File_HistoryLogWarning(L"Post-close capture", status, Entry->TruePath);
        }
        Dll_Free(Entry);
    }
}


static _FX BOOLEAN File_HistoryShouldCoalesce(const WCHAR *TruePath, const WCHAR *CopyPath)
{
    FILE_HISTORY_CLOSE *entry;
    FILE_INTERNAL_INFORMATION internal;
    FILE_NETWORK_OPEN_INFORMATION network;
    BOOLEAN coalesce = FALSE;
    if (!File_HistoryRoot || !File_HistoryCoalesceMs)
        return FALSE;

    // Never hold the queue lock across filesystem I/O or retain a borrowed entry.
    EnterCriticalSection(&File_HistoryCloseLock);
    entry = List_Head(&File_HistoryCloseQueue);
    while (entry && _wcsicmp(CopyPath, entry->CopyPath) != 0)
        entry = List_Next(entry);
    coalesce = entry != NULL;
    LeaveCriticalSection(&File_HistoryCloseLock);
    if (!coalesce || !NT_SUCCESS(File_HistoryQueryIdentity(CopyPath, &internal, &network, NULL)))
        return FALSE;
    EnterCriticalSection(&File_HistoryCloseLock);
    coalesce = FALSE;
    entry = List_Head(&File_HistoryCloseQueue);
    while (entry) {
        if ((ULONGLONG)internal.IndexNumber.QuadPart == entry->FileId &&
                network.CreationTime.QuadPart == entry->CreationTime &&
                _wcsicmp(CopyPath, entry->CopyPath) == 0 &&
                _wcsicmp(TruePath, entry->TruePath) == 0) {
            entry->Ticks = GetTickCount();
            coalesce = TRUE;
            break;
        }
        entry = List_Next(entry);
    }
    LeaveCriticalSection(&File_HistoryCloseLock);
    return coalesce;
}


//---------------------------------------------------------------------------
// File_HistoryExitProcess
//---------------------------------------------------------------------------

#include "../../common/my_xeb.h"

static VOID NTAPI File_HistoryExitProcess(NTSTATUS ExitStatus)
{
    PRTL_CRITICAL_SECTION loader = ((PPEB)NtCurrentPeb())->LoaderLock;
    DWORD tid = GetCurrentThreadId();

    // Do not wait in DLL detach, under the loader lock, or on our own worker.
    if (File_HistoryCloseWorkerRunning && loader &&
            (ULONG_PTR)loader->OwningThread != tid &&
            (DWORD)File_HistoryWorkerId != tid &&
            !InterlockedExchange(&File_HistoryDraining, TRUE)) {
        ULONG start = GetTickCount();
        if (File_HistoryCloseEvent)
            SetEvent(File_HistoryCloseEvent);
        while (File_HistoryCloseWorkerRunning &&
                (ULONG)(GetTickCount() - start) < File_HistoryShutdownWaitMs)
            Sleep(5);
    }
    File_HistoryOriginalExit(ExitStatus);
}


//---------------------------------------------------------------------------
// File_InitHistory
//---------------------------------------------------------------------------


static _FX BOOLEAN File_InitHistory(void)
{
    WCHAR conf_buf[2048];
    ULONGLONG value;
    ULONGLONG max_size_kb;
    ULONGLONG max_file_size_kb;
    const ULONG *defaults;
    ULONG length;
    NTSTATUS status;

    List_Init(&File_HistoryOptions);
    List_Init(&File_HistoryExclusions);
    List_Init(&File_HistoryVersionLimits);
    List_Init(&File_HistoryCloseQueue);
    List_Init(&File_HistoryWriters);
    InitializeCriticalSection(&File_HistoryCloseLock);
    if (!SbieApi_QueryConfBool(NULL, L"FileVersioning", TRUE))
        return TRUE;
    Config_InitPatternList(
        NULL, L"FileVersioningInclude", &File_HistoryOptions, FALSE);
    Config_InitPatternList(
        NULL, L"FileVersioningExclude",
        &File_HistoryExclusions, FALSE);
    status = SbieApi_QueryConf(
        NULL, L"FileVersioningInclude", 0,
        conf_buf, sizeof(conf_buf) - 16 * sizeof(WCHAR));
    if (!NT_SUCCESS(status))
        return TRUE;

    if (!NT_SUCCESS(SbieApi_QueryConfAsIs(
            NULL, L"FileVersioningPreset", 0, conf_buf, sizeof(conf_buf))))
        conf_buf[0] = 0;
    defaults = FileVersioningFindPreset(conf_buf)->Values;

    File_HistoryCaptureMigrated =
        SbieApi_QueryConfBool(
            NULL, L"FileVersioningCaptureMigrated", FALSE) ? TRUE : FALSE;
    value = File_HistoryQueryLimit(L"FileVersioningCoalesceMs", defaults[FV_COALESCE_MS]);
    File_HistoryCoalesceMs = (ULONG)(value > 5000 ? 5000 : value);
    value = File_HistoryQueryLimit(L"FileVersioningMaxDelayMs", defaults[FV_MAX_DELAY_MS]);
    File_HistoryMaxDelayMs = (ULONG)(value > 60000 ? 60000 : value);
    value = File_HistoryQueryLimit(L"FileVersioningShutdownWaitMs", defaults[FV_SHUTDOWN_MS]);
    File_HistoryShutdownWaitMs = (ULONG)(value > 5000 ? 5000 : value);
    value = File_HistoryQueryLimit(L"FileVersioningCheckpointInterval", defaults[FV_CHECKPOINT_SECONDS]);
    File_HistoryCheckpointMs = (ULONG)(value > 86400 ? 86400 : value) * 1000;
    File_HistoryLogWarnings =
        SbieApi_QueryConfBool(
            NULL, L"FileVersioningLogWarnings", TRUE) ? TRUE : FALSE;

    value = File_HistoryQueryLimit(
        L"FileVersioningMaxTotalVersions",
        defaults[FV_TOTAL_VERSIONS]);
    if (value > FILE_HISTORY_ULONG_MAX)
        value = FILE_HISTORY_ULONG_MAX;
    File_HistoryMaxVersionsTotal = (ULONG)value;

    value = File_HistoryQueryLimit(
        L"FileVersioningMaxVersionsPerFile",
        defaults[FV_PER_FILE]);
    if (value > FILE_HISTORY_ULONG_MAX)
        value = FILE_HISTORY_ULONG_MAX;
    File_HistoryMaxVersionsPerFile = (ULONG)value;
    File_HistoryInitVersionLimits();

    max_size_kb = File_HistoryQueryLimit(
        L"FileVersioningMaxTotalSizeKB",
        defaults[FV_TOTAL_KB]);
    File_HistoryMaxSizeTotal =
        max_size_kb > FILE_HISTORY_ULONGLONG_MAX / 1024
        ? FILE_HISTORY_ULONGLONG_MAX : max_size_kb * 1024;
    max_file_size_kb = File_HistoryQueryLimit(
        L"FileVersioningMaxFileSizeKB",
        defaults[FV_FILE_KB]);
    File_HistoryMaxFileSize =
        max_file_size_kb > FILE_HISTORY_ULONGLONG_MAX / 1024
        ? FILE_HISTORY_ULONGLONG_MAX : max_file_size_kb * 1024;
    length = wcslen(Dll_BoxFilePath) + 32;
    File_HistoryRoot = Dll_Alloc(length * sizeof(WCHAR));
    if (!File_HistoryRoot)
        return TRUE;
    Sbie_snwprintf(File_HistoryRoot, length, L"%s\\%s",
        Dll_BoxFilePath, FILE_HISTORY_DIR);

    length = wcslen(File_HistoryRoot) + 16;
    File_HistoryIndex = Dll_Alloc(length * sizeof(WCHAR));
    File_HistoryDeltas = Dll_Alloc(length * sizeof(WCHAR));
    File_HistoryArtifacts = Dll_Alloc(length * sizeof(WCHAR));
    File_HistoryBlobs = Dll_Alloc(length * sizeof(WCHAR));
    if (!File_HistoryIndex || !File_HistoryDeltas ||
            !File_HistoryArtifacts ||
            !File_HistoryBlobs) {
        if (File_HistoryBlobs)
            Dll_Free(File_HistoryBlobs);
        if (File_HistoryArtifacts)
            Dll_Free(File_HistoryArtifacts);
        if (File_HistoryDeltas)
            Dll_Free(File_HistoryDeltas);
        if (File_HistoryIndex)
            Dll_Free(File_HistoryIndex);
        Dll_Free(File_HistoryRoot);
        File_HistoryRoot = NULL;
        File_HistoryIndex = NULL;
        File_HistoryDeltas = NULL;
        File_HistoryArtifacts = NULL;
        File_HistoryBlobs = NULL;
        return TRUE;
    }

    Sbie_snwprintf(File_HistoryIndex, length, L"%s\\%s",
        File_HistoryRoot, FILE_HISTORY_INDEX_DIR);
    Sbie_snwprintf(File_HistoryDeltas, length, L"%s\\%s",
        File_HistoryRoot, FILE_HISTORY_DELTA_DIR);
    Sbie_snwprintf(File_HistoryArtifacts, length, L"%s\\%s",
        File_HistoryRoot, FILE_HISTORY_ARTIFACT_DIR);
    Sbie_snwprintf(File_HistoryBlobs, length, L"%s\\%s",
        File_HistoryRoot, FILE_HISTORY_BLOB_DIR);

    status = File_HistoryCreateDirectory(File_HistoryRoot);
    if (NT_SUCCESS(status))
        status = File_HistoryCreateDirectory(File_HistoryIndex);
    if (NT_SUCCESS(status))
        status = File_HistoryCreateDirectory(File_HistoryDeltas);
    if (NT_SUCCESS(status))
        status = File_HistoryCreateDirectory(File_HistoryArtifacts);
    if (NT_SUCCESS(status))
        status = File_HistoryCreateDirectory(File_HistoryBlobs);

    if (!NT_SUCCESS(status)) {
        File_HistoryLogWarning(L"Archive initialization", status, NULL);
        Dll_Free(File_HistoryBlobs);
        Dll_Free(File_HistoryArtifacts);
        Dll_Free(File_HistoryDeltas);
        Dll_Free(File_HistoryIndex);
        Dll_Free(File_HistoryRoot);
        File_HistoryRoot = NULL;
        File_HistoryIndex = NULL;
        File_HistoryDeltas = NULL;
        File_HistoryArtifacts = NULL;
        File_HistoryBlobs = NULL;
        return TRUE;
    }

    if (File_HistoryCoalesceMs || File_HistoryCheckpointMs)
        File_HistoryCloseEvent = CreateEvent(NULL, FALSE, FALSE, NULL);
    File_HistoryInitNotices();
    File_HistoryApplyDeletionJournal();
    File_HistoryRecoverPending();

    // Only delayed history needs a chance to finish before process teardown.
    if ((File_HistoryCoalesceMs || File_HistoryCheckpointMs) && File_HistoryShutdownWaitMs) {
        void *exit_proc = (void *)GetProcAddress(Dll_Ntdll, "RtlExitUserProcess");
        if (exit_proc)
            *(ULONG_PTR *)&File_HistoryOriginalExit = (ULONG_PTR)SbieDll_Hook(
                "RtlExitUserProcess", exit_proc, File_HistoryExitProcess, Dll_Ntdll);
    }

    return TRUE;
}
