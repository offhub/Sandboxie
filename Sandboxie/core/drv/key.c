/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020-2021 David Xanatos, xanasoft.com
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
// Registry
//---------------------------------------------------------------------------


#include "key.h"
#include <stdlib.h>
#include "process.h"
#include "obj.h"
#include "file.h"
#include "api.h"
#include "util.h"
#include "session.h"
#include "token.h"
#ifndef _M_ARM64
#include "hook.h"
#endif
#include "conf.h"
#include "common/my_version.h"


//---------------------------------------------------------------------------
// Defines
//---------------------------------------------------------------------------


#define KEY_DENIED_ACCESS                                       \
    ~(STANDARD_RIGHTS_READ | GENERIC_READ | SYNCHRONIZE |       \
      KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY |   \
      KEY_WOW64_32KEY | KEY_WOW64_64KEY)


//---------------------------------------------------------------------------
// Structures and Types
//---------------------------------------------------------------------------


struct _KEY_MOUNT {

    LIST_ELEM list_elem;

    WCHAR *hive_path;
    ULONG hive_path_len;

    WCHAR *root_key;
    ULONG root_key_len;

    volatile ULONG ref_count;
    volatile ULONG unmount_pending;
    volatile ULONG busy;

    WCHAR boxname[BOXNAME_COUNT];
    ULONG session_id;
    PEPROCESS unmount_owner;
    ULONG64 unmount_cookie;
    ULONG64 mount_generation;
    ULONG64 retry_after;
    ULONG64 retry_cookie;
    ULONG unload_failures;
    BOOLEAN mounted;
    BOOLEAN backing_collision;
    WCHAR loader_sid[192]; // Empty for adopted hives or ambiguous ownership.

};


//---------------------------------------------------------------------------
// Functions
//---------------------------------------------------------------------------


static NTSTATUS Key_MyParseProc_2(OBJ_PARSE_PROC_ARGS_2);

static BOOLEAN Key_MountHive2(PROCESS *proc, KEY_MOUNT *mount, BOOLEAN *recover, BOOLEAN *loaded);
static void Key_HiveRecoveryReap(KEY_MOUNT *mount);

static BOOLEAN Key_MountHive3(
    PROCESS *proc, OBJECT_ATTRIBUTES *target, OBJECT_ATTRIBUTES *source);

static BOOLEAN Key_MountHive4(
    PROCESS *proc, OBJECT_ATTRIBUTES *target, OBJECT_ATTRIBUTES *source);


//---------------------------------------------------------------------------


NTSTATUS Key_Api_GetUnmountHive(PROCESS *proc, ULONG64 *parms);
NTSTATUS Key_Api_HiveRecovery(PROCESS *proc, ULONG64 *parms);
NTSTATUS Key_Api_QueryBoxHive(PROCESS *proc, ULONG64 *parms);

NTSTATUS Key_Api_Open(PROCESS *proc, ULONG64 *parms);

NTSTATUS Key_Api_SetLowLabel(PROCESS *proc, ULONG64 *parms);


//---------------------------------------------------------------------------


#ifdef ALLOC_PRAGMA
#pragma alloc_text (INIT, Key_Init)
#endif // ALLOC_PRAGMA


//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------


static LIST Key_Mounts;
static PERESOURCE Key_MountsLock = NULL;
static ULONG64 Key_HiveRecoveryCookie = 0;

// A manual unload has no KEY_MOUNT to claim. Serialize these rare operations
// and never turn a failed or abandoned reservation into automatic recovery.
static PETHREAD Key_StaleOwner = NULL;
static WCHAR Key_StaleRoot[MAX_REG_ROOT_LEN];

static void Key_ReapStaleOwner(void)
{
    LARGE_INTEGER timeout;
    timeout.QuadPart = 0;
    if (Key_StaleOwner && KeWaitForSingleObject(Key_StaleOwner, Executive,
            KernelMode, FALSE, &timeout) == STATUS_SUCCESS) {
        ObDereferenceObject(Key_StaleOwner);
        Key_StaleOwner = NULL;
    }
}

#ifdef XP_SUPPORT
static BOOLEAN Key_Have_KB979683 = FALSE;
#endif

const WCHAR *Key_Registry_Machine = L"\\REGISTRY\\MACHINE";

static BOOLEAN Key_NeverUnmountHives = FALSE;


//---------------------------------------------------------------------------
// Include code for registry filter
//---------------------------------------------------------------------------


#include "key_flt.c"


//---------------------------------------------------------------------------
// Include code for 32-bit Windows XP
//---------------------------------------------------------------------------


#ifdef XP_SUPPORT
#ifndef _WIN64
#include "key_xp.c"
#endif _WIN64
#endif


//---------------------------------------------------------------------------
// Key_Init
//---------------------------------------------------------------------------


_FX BOOLEAN Key_Init(void)
{
    //
    // install parse procedure hook on Windows XP/2003
    // register as a registry filter on Vista and later
    //

    typedef BOOLEAN (*P_Key_Init_2)(void);

    P_Key_Init_2 p_Key_Init_2 = Key_Init_Filter;

#ifdef XP_SUPPORT
#ifndef _WIN64

    if (Driver_OsVersion < DRIVER_WINDOWS_VISTA) {

        p_Key_Init_2 = Key_Init_XpHook;
    }

#endif ! _WIN64
#endif

    if (! p_Key_Init_2())
        return FALSE;

    //
    // init key mounts data
    //

    List_Init(&Key_Mounts);

    if (! Mem_GetLockResource(&Key_MountsLock, TRUE))
        return FALSE;

    //
    // set API functions
    //

    Api_SetFunction(API_GET_UNMOUNT_HIVE,   Key_Api_GetUnmountHive);
    Api_SetFunction(API_HIVE_RECOVERY,     Key_Api_HiveRecovery);
    Api_SetFunction(API_QUERY_BOX_HIVE,    Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_BOX_HIVE_FOR_PROCESS, Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_BOX_HIVE_RETRY, Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_BOX_HIVE_PROGRESS, Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_BOX_HIVE_MOUNT, Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_BOX_HIVE_MOUNT_FOR_PROCESS, Key_Api_QueryBoxHive);
    Api_SetFunction(API_QUERY_UNTRACKED_HIVE, Key_Api_QueryBoxHive);
    Api_SetFunction(API_CLAIM_UNTRACKED_HIVE, Key_Api_QueryBoxHive);
    Api_SetFunction(API_RELEASE_UNTRACKED_HIVE, Key_Api_QueryBoxHive);
    Api_SetFunction(API_OPEN_KEY,           Key_Api_Open);
    Api_SetFunction(API_SET_LOW_LABEL_KEY,  Key_Api_SetLowLabel);

    return TRUE;
}


//---------------------------------------------------------------------------
// Key_Unload
//---------------------------------------------------------------------------


_FX void Key_Unload(void)
{
    //
    // uninstall parse procedure hook on Windows XP
    // deregister as a registry filter on Vista and later
    //

    typedef void (*P_Key_Unload_2)(void);

    P_Key_Unload_2 p_Key_Unload_2 = Key_Unload_Filter;

#ifdef XP_SUPPORT
#ifndef _WIN64

    if (Driver_OsVersion < DRIVER_WINDOWS_VISTA) {

        p_Key_Unload_2 = Key_Unload_XpHook;
    }

#endif ! _WIn64
#endif

    p_Key_Unload_2();

    //
    // free key mounts data
    //

    {
        KEY_MOUNT *mount = List_Head(&Key_Mounts);
        while (mount) {
            if (mount->unmount_owner)
                ObDereferenceObject(mount->unmount_owner);
            mount = List_Next(mount);
        }
    }
    if (Key_StaleOwner)
        ObDereferenceObject(Key_StaleOwner);
    Mem_FreeLockResource(&Key_MountsLock);
}


//---------------------------------------------------------------------------
// Key_InitProcess
//---------------------------------------------------------------------------


_FX BOOLEAN Key_InitProcess(PROCESS *proc)
{
#ifdef USE_MATCH_PATH_EX
    static const WCHAR *_NormalPath = L"NormalKeyPath";
#endif
    static const WCHAR *_OpenPath = L"OpenKeyPath";
    static const WCHAR *_OpenConf = L"OpenConfPath";
    static const WCHAR *_ClosedPath = L"ClosedKeyPath";
    static const WCHAR *_ReadPath = L"ReadKeyPath";
    static const WCHAR *_WritePath = L"WriteKeyPath";

#ifndef USE_TEMPLATE_PATHS
#ifdef USE_MATCH_PATH_EX
    static const WCHAR *normalpaths[] = {
        NULL
    };
    static const WCHAR *writepaths[] = {
        L"\\REGISTRY\\USER\\*",
        NULL
    };
#endif
    static const WCHAR *openkeys[] = {
        // Application Hives
        // https://docs.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regloadappkeya
        // https://docs.microsoft.com/en-us/windows-hardware/drivers/kernel/filtering-registry-operations-on-application-hives
        L"\\REGISTRY\\A\\*", 
        NULL
    };
#endif

    BOOLEAN ok;

#ifdef USE_MATCH_PATH_EX
    ULONG i;

    //
    // normal paths
    //

    ok = Process_GetPaths(proc, &proc->normal_key_paths, proc->box->name, _NormalPath, TRUE);

#ifdef USE_TEMPLATE_PATHS
    if (ok) 
        ok = Process_GetTemplatePaths(proc, &proc->normal_key_paths, _NormalPath);
#else
    if (ok && proc->use_privacy_mode) {
        for (i = 0; normalpaths[i] && ok; ++i) {
            ok = Process_AddPath(proc, &proc->normal_key_paths, NULL, 
                                    TRUE, normalpaths[i], FALSE);
        }
    }
#endif

    if (!ok) {
        Log_MsgP1(MSG_INIT_PATHS, _NormalPath, proc->pid);
        return FALSE;
    }
#endif

    //
    // open paths
    //

    ok = Process_GetPaths(proc, &proc->open_key_paths, proc->box->name, _OpenConf, TRUE);
    if (! ok) {
        Log_MsgP1(MSG_INIT_PATHS, _OpenConf, proc->pid);
        return FALSE;
    }

    if (! proc->dont_open_for_boxed || ! proc->image_from_box) {

        ok = Process_GetPaths(proc, &proc->open_key_paths, proc->box->name, _OpenPath, TRUE);

    }

#ifdef USE_TEMPLATE_PATHS
    if (ok)
        ok = Process_GetTemplatePaths(proc, &proc->open_key_paths, _OpenPath);
#else
    for (i = 0; openkeys[i] && ok; ++i) {
        ok = Process_AddPath(
            proc, &proc->open_key_paths, NULL, TRUE, openkeys[i], FALSE);
    }
#endif

    if (! ok) {
        Log_MsgP1(MSG_INIT_PATHS, _OpenPath, proc->pid);
        return FALSE;
    }

    //
    // closed paths
    //

    ok = Process_GetPaths(proc, &proc->closed_key_paths, proc->box->name, _ClosedPath, TRUE);

#ifdef USE_TEMPLATE_PATHS
    if (ok)
        ok = Process_GetTemplatePaths(proc, &proc->closed_key_paths, _ClosedPath);
#endif

    if (! ok) {
        Log_MsgP1(MSG_INIT_PATHS, _ClosedPath, proc->pid);
        return FALSE;
    }

    //
    // read-only paths (stored also as open paths)
    //

#ifndef USE_MATCH_PATH_EX
    ok = Process_GetPaths(proc, &proc->open_key_paths, proc->box->name, _ReadPath, TRUE);
    if (ok)
#endif
        ok = Process_GetPaths(proc, &proc->read_key_paths, proc->box->name, _ReadPath, TRUE);

#ifdef USE_TEMPLATE_PATHS
    if (ok)
        ok = Process_GetTemplatePaths(proc, &proc->read_key_paths, _ReadPath);
#endif

    if (! ok) {
        Log_MsgP1(MSG_INIT_PATHS, _ReadPath, proc->pid);
        return FALSE;
    }

    //
    // write-only paths (stored also as closed paths)
    //

#ifdef USE_MATCH_PATH_EX
    ok = Process_GetPaths(proc, &proc->write_key_paths, proc->box->name, _WritePath, TRUE);

#ifdef USE_TEMPLATE_PATHS
    if (ok)
        ok = Process_GetTemplatePaths(proc, &proc->write_key_paths, _WritePath);
#else
    if (ok && proc->use_privacy_mode) {
        for (i = 0; writepaths[i] && ok; ++i) {
            ok = Process_AddPath(proc, &proc->write_key_paths, NULL, 
                                    TRUE, writepaths[i], FALSE);
        }
    }
#endif

#else
    ok = Process_GetPaths2(
            proc, &proc->write_key_paths, &proc->closed_key_paths,
            _WritePath, TRUE);
    if (ok) {
        ok = Process_GetPaths(
                proc, &proc->closed_key_paths, proc->box->name, _WritePath, TRUE);
    }
#endif

    if (! ok) {
        Log_MsgP1(MSG_INIT_PATHS, _WritePath, proc->pid);
        return FALSE;
    }

    //
    // finish
    //

    return TRUE;
}


//---------------------------------------------------------------------------
// Key_MyParseProc_2
//---------------------------------------------------------------------------


_FX NTSTATUS Key_MyParseProc_2(OBJ_PARSE_PROC_ARGS_2)
{
    NTSTATUS status;
    OBJECT_NAME_INFORMATION *Name;
    ULONG NameLength;
    BOOLEAN IsBoxedPath;
    BOOLEAN ShouldMonitorAccess;
    BOOLEAN write_access;

    //
    // figure out the complete path.  deny access to unnamed objects
    //

    status = Obj_GetParseName(
        proc->pool, ParseObject, RemainingName, &Name, &NameLength);
    if (Name == &Obj_Unnamed)
        status = STATUS_ACCESS_DENIED;
    if (! NT_SUCCESS(status))
        return status;

    //
    // check if the specified path leads inside the box
    //

    IsBoxedPath = FALSE;

    ShouldMonitorAccess = FALSE;

    if (Box_IsBoxedPath(proc->box, key, &Name->Name))
        IsBoxedPath = TRUE;

    //
    // check desired access for write access.  if the call comes from
    // NtCreateKey, we consider this write access.  on most versions
    // of Windows, whether a Context pointer was provided, is the way
    // to differentiate NtCreateKey from NtOpenKey
    //

    write_access = FALSE;
    if (AccessState->OriginalDesiredAccess & KEY_DENIED_ACCESS)
        write_access = TRUE;

    if (Context) {

        if (Driver_OsVersion >= DRIVER_WINDOWS_2003) {

            //
            // on Windows 2003 and Windows Vista systems, a Context
            // structure is always passed.  bit 0 is set when the
            // call comes from NtCreateKey
            //

            if (*(ULONG *)Context & 1)
                write_access = TRUE;
#ifdef XP_SUPPORT
        } else if (Key_Have_KB979683) {

            //
            // on Windows 2000/XP with KB979683 installed, a Context
            // structure is always passed.  byte 0x21 is set when
            // the call comes from NtCreateKey
            //

            if (*(((UCHAR *)Context) + 0x21) & 1)
                write_access = TRUE;
#endif
        } else      // Context is sent by NtCreateKey
            write_access = TRUE;
    }

    //
    // allow/deny rules:
    // if path leads inside the sandbox, we allow access
    //

    status = STATUS_SUCCESS;

    if (! IsBoxedPath) {

#ifdef USE_MATCH_PATH_EX
        ULONG mp_flags;
#else
        LIST *open_key_paths;
        BOOLEAN is_open, is_closed;
#endif

        //
        // deny access in two cases:
        // - if unsandboxed path matches a closed path
        // - if unsandboxed path does not match an open path,
        //   and this is a write access
        //

#ifdef USE_MATCH_PATH_EX
        mp_flags = Process_MatchPathEx(proc, 
            Name->Name.Buffer, Name->Name.Length / sizeof(WCHAR), L'k',
            &proc->normal_key_paths, &proc->open_key_paths, &proc->closed_key_paths,
            &proc->read_key_paths, &proc->write_key_paths, NULL);

        //if ((mp_flags & (write_access ? TRUE_PATH_WRITE_FLAG : TRUE_PATH_READ_FLAG)) != 0) {
        if ((mp_flags & TRUE_PATH_MASK) == 0 || (write_access && (mp_flags & TRUE_PATH_WRITE_FLAG) == 0)) {

            if((mp_flags & COPY_PATH_WRITE_FLAG) != 0)
                status = STATUS_OBJECT_NAME_NOT_FOUND;
            else
                status = STATUS_ACCESS_DENIED;

            if ((mp_flags & TRUE_PATH_MASK) == 0)
                ShouldMonitorAccess = TRUE;
        }
#else
        if (write_access)
            open_key_paths = &proc->open_key_paths;
        else
            open_key_paths = NULL;

        Process_MatchPath(
            proc->pool,
            Name->Name.Buffer, Name->Name.Length / sizeof(WCHAR),
            open_key_paths, &proc->closed_key_paths,
            &is_open, &is_closed);

        if (is_closed || (write_access && (! is_open))) {

            status = STATUS_ACCESS_DENIED;

            if (is_closed)
                ShouldMonitorAccess = TRUE;
        }

        //
        // read-only paths are also listed as open paths, so if we granted
        // write access to an open path, we need to check that this isn't
        // also a read-only path
        //

        if (write_access && is_open) {

            Process_MatchPath(
                proc->pool,
                Name->Name.Buffer, Name->Name.Length / sizeof(WCHAR),
                &proc->read_key_paths, NULL,
                &is_open, &is_closed);

            if (is_open) {

                status = STATUS_ACCESS_DENIED;
                ShouldMonitorAccess = TRUE;
            }
        }
#endif

        //
        // when Software Restriction Policies is in effect, ADVAPI32 opens
        // \REGISTRY\MACHINE for MAXIMUM_ALLOWED access even before SbieDll
        // was loaded, so permit those accesses
        //
        // note that since version 3.45, SbieDll takes over the job of
        // loading static import DLLs, however ADVAPI32 is loaded directly
        // by NTDLL even before manipulating static imports.
        //

        if (status == STATUS_ACCESS_DENIED && (! proc->sbiedll_loaded) &&
                Name->Name.Length == 17 * sizeof(WCHAR) &&
                _wcsicmp(Name->Name.Buffer, Key_Registry_Machine) == 0) {

            status = STATUS_SUCCESS;
        }
    }


    //
    // trace the request if so desired
    //

    if (proc->key_trace & (TRACE_ALLOW | TRACE_DENY)) {

        WCHAR access_str[24];
        WCHAR letter;

        if ((! NT_SUCCESS(status)) && (proc->key_trace & TRACE_DENY))
            letter = L'D';
        else if (NT_SUCCESS(status) && (proc->key_trace & TRACE_ALLOW))
            letter = L'A';
        else
            letter = 0;

        if (letter) {

            ULONG mon_type = MONITOR_KEY;
            if (!IsBoxedPath) {
                if (ShouldMonitorAccess == TRUE)
                    mon_type |= MONITOR_DENY;
                else if(write_access)
                    mon_type |= MONITOR_OPEN;
            }
            if (!ShouldMonitorAccess)
                mon_type |= MONITOR_TRACE;

            RtlStringCbPrintfW(access_str, sizeof(access_str), L"(K%c) %08X",
                letter, AccessState->OriginalDesiredAccess);
            Log_Debug_Msg(mon_type, access_str, Name->Name.Buffer);
        }
    }
    else if (ShouldMonitorAccess && Session_MonitorCount && !proc->disable_monitor) {

        Session_MonitorPut(MONITOR_KEY | MONITOR_DENY, Name->Name.Buffer, proc->pid);
    }

    Mem_Free(Name, NameLength);

    return status;
}


//---------------------------------------------------------------------------
// Key_MountHive
//---------------------------------------------------------------------------


_FX BOOLEAN Key_MountHive(PROCESS *proc)
{
    static const WCHAR *_HiveFileName = L"\\RegHive";
    WCHAR *hive_path;
    ULONG hive_path_len;
    KEY_MOUNT *mount;
    BOOLEAN failed;
    BOOLEAN recover = FALSE, loaded = FALSE;
    KEY_MOUNT *scan;
    KIRQL irql;

    //
    // this function should not be called twice on the same process
    //

    if (proc->key_mount)
        return TRUE;

    //
    // prepare the path to the registry hive data file
    //

    hive_path_len = proc->box->file_path_len    // includes NULL
                  + wcslen(_HiveFileName) * sizeof(WCHAR);
    hive_path = Mem_Alloc(Driver_Pool, hive_path_len);
    if (! hive_path)
        return FALSE;

    memcpy(hive_path, proc->box->file_path, proc->box->file_path_len);
    wcscat(hive_path, _HiveFileName);

        //DbgPrint("Searching for mount:\n");
        //DbgPrint(" ... %S (%d)\n", hive_path, hive_path_len);
        //DbgPrint(" ... %S (%d)\n", proc->box->key_path,proc->box->key_path_len);

    //
    // look for the KEY_MOUNT entry for this hive.  we scan primarily
    // by the registry key where the hive will be mounted.
    //

mount_loop:

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);

    failed = FALSE;

    Key_ReapStaleOwner();
    if (Key_StaleOwner && !_wcsicmp(Key_StaleRoot, proc->box->key_path)) {
        failed = TRUE;
        goto mount_done;
    }

    // Entries with different backing paths can still share one registry root.
    for (scan = List_Head(&Key_Mounts); scan; scan = List_Next(scan)) {
        if (_wcsicmp(scan->root_key, proc->box->key_path) != 0)
            continue;
        Key_HiveRecoveryReap(scan);
        if (scan->busy) {
            if (scan->unmount_owner) {
                Log_Status_Ex(MSG_MOUNT_FAILED, 0x11, STATUS_DEVICE_BUSY, proc->box->name);
                failed = TRUE;
                goto mount_done;
            }
            ExReleaseResourceLite(Key_MountsLock);
            KeLowerIrql(irql);
            ZwYieldExecution();
            goto mount_loop;
        }
        if (scan->ref_count && _wcsicmp(scan->hive_path, hive_path) != 0) {
            Log_Status_Ex(MSG_MOUNT_FAILED, 0x11, STATUS_CANNOT_LOAD_REGISTRY_FILE, proc->box->name);
            failed = TRUE;
            goto mount_done;
        }
    }

    mount = List_Head(&Key_Mounts);
    while (mount) {

        //DbgPrint("Looking at mount %08X:\n", mount);
        //DbgPrint(" ... %S (%d)\n", mount->hive_path,mount->hive_path_len);
        //DbgPrint(" ... %S (%d)\n", mount->root_key,mount->root_key_len);

        if (mount->root_key_len == proc->box->key_path_len &&
            _wcsicmp(mount->root_key, proc->box->key_path) == 0) {

            //
            // we found a KEY_MOUNT representing the target key for the
            // mount.  if it's the same hive data file, then we're good.
            //

            if (mount->hive_path_len == hive_path_len &&
                _wcsicmp(mount->hive_path, hive_path) == 0) {

                break;
            }

            //
            // otherwise we have a KEY_MOUNT with a different hive file
            // file for the same target key.  it may be a stale entry
            // (for example, using an earlier box->file_path).  but if
            // it is in use, we can't mount our desired hive onto the
            // same key, so we fail
            //

#ifndef REGHIVE_ALWAYS_MOUNT_NEVER_UNMOUNT
            else if (mount->ref_count != 0) {

                Log_Status_Ex(MSG_MOUNT_FAILED, 0x11,
                           STATUS_CANNOT_LOAD_REGISTRY_FILE, proc->box->name);
                failed = TRUE;
                break;
            }
#endif ! REGHIVE_ALWAYS_MOUNT_NEVER_UNMOUNT

        }

        mount = List_Next(mount);
    }

    if (!failed && proc->box->key_path_len >= MAX_REG_ROOT_LEN)
        failed = TRUE;

    //
    // if we haven't failed, but also couldn't find a mount, then
    // initialize a new mount point, with a zero reference count.
    // it will be actually mounted in the following section.
    //

    if ((! failed) && (! mount)) {

        mount = Mem_Alloc(Driver_Pool, sizeof(KEY_MOUNT));
        if (! mount)
            failed = TRUE;

        else {

            memzero(mount, sizeof(KEY_MOUNT));
            wcscpy(mount->boxname, proc->box->name);
            mount->session_id = proc->box->session_id;
            mount->hive_path = hive_path;
            mount->hive_path_len = hive_path_len;
            // ownership of hive_path now belongs to the new mount entry
            hive_path = NULL;

            mount->root_key =
                    Mem_Alloc(Driver_Pool, proc->box->key_path_len);
            if (! mount->root_key) {

                Mem_Free(mount->hive_path, mount->hive_path_len);
                Mem_Free(mount, sizeof(KEY_MOUNT));
                mount = NULL;
                failed = TRUE;

            } else {

                memcpy(mount->root_key, proc->box->key_path,
                       proc->box->key_path_len);
                mount->root_key_len = proc->box->key_path_len;

                mount->ref_count = 0;
                mount->unmount_pending = FALSE;
                mount->busy = FALSE;

                List_Insert_After(&Key_Mounts, NULL, mount);
            }
        }
    }

    //
    // if we still haven't failed by now, then we have a mount entry,
    // created now or earlier.  if it has a zero ref-count, mount the
    // hive data file, before associating the process with this entry.
    //

    if (! failed) {

        //DbgPrint("Mount %08X with ref_count = %d\n", mount, mount->ref_count);

        if (mount->busy) {

            //
            // if this particular mount is busy, we have to wait
            // for the mount/unmount operation on it to complete
            //

            ExReleaseResourceLite(Key_MountsLock);
            KeLowerIrql(irql);
            ZwYieldExecution();
            goto mount_loop;
        }

#ifdef REGHIVE_ALWAYS_MOUNT_NEVER_UNMOUNT
        mount->ref_count = 0;
        Key_NeverUnmountHives = TRUE;
#endif REGHIVE_ALWAYS_MOUNT_NEVER_UNMOUNT

        if (mount->ref_count == 0) {

            mount->busy = TRUE;
            ExReleaseResourceLite(Key_MountsLock);
            KeLowerIrql(irql);

            if (! Key_MountHive2(proc, mount, &recover, &loaded))
                failed = TRUE;

            KeRaiseIrql(APC_LEVEL, &irql);
            ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);
            mount->busy = FALSE;
        }

        if (! failed) {

            if (!mount->ref_count) {
                mount->mount_generation = ++Key_HiveRecoveryCookie;
                if (!mount->mount_generation)
                    mount->mount_generation = ++Key_HiveRecoveryCookie;
            }
            // Only a successful load establishes provenance for a different-path retry.
            // Finding an already mounted path after driver startup is not enough.
            if (loaded && wcslen(proc->box->sid) < RTL_NUMBER_OF(mount->loader_sid))
                wcscpy(mount->loader_sid, proc->box->sid);
            else if (loaded || !mount->mounted || _wcsicmp(mount->loader_sid, proc->box->sid) ||
                    mount->session_id != proc->box->session_id || _wcsicmp(mount->boxname, proc->box->name))
                mount->loader_sid[0] = L'\0';
            ++mount->ref_count;
            mount->mounted = TRUE;
            mount->backing_collision = FALSE;
            wcscpy(mount->boxname, proc->box->name);
            mount->session_id = proc->box->session_id;
            mount->unmount_pending = FALSE;
            mount->unload_failures = 0;
            mount->retry_after = 0;
            proc->key_mount = mount;
        }
    }

    if (recover) {
        for (scan = List_Head(&Key_Mounts); scan; scan = List_Next(scan)) {
            if (scan->mounted && !scan->ref_count &&
                    _wcsicmp(scan->root_key, proc->box->key_path) == 0) {
                // Keep normal closes available to legacy services. A collision
                // invalidates history mapping, not the existing retry budget.
                scan->backing_collision = TRUE;
                if (!scan->unmount_pending)
                    scan->unmount_pending = HIVE_RECOVERY_STALE;
            }
        }
    }

    //
    // free any resources we still own
    //

mount_done:
    ExReleaseResourceLite(Key_MountsLock);
    KeLowerIrql(irql);

    if (hive_path)
        Mem_Free(hive_path, hive_path_len);

    return (! failed);
}


//---------------------------------------------------------------------------
// Key_MountHive2
//---------------------------------------------------------------------------


_FX BOOLEAN Key_MountHive2(PROCESS *proc, KEY_MOUNT *mount, BOOLEAN *recover, BOOLEAN *loaded)
{
    UNICODE_STRING hive_path_uni;
    UNICODE_STRING root_key_uni;
    UNICODE_STRING hivelist_uni;
    OBJECT_ATTRIBUTES source;
    OBJECT_ATTRIBUTES target;
    OBJECT_ATTRIBUTES hivelist;
    HANDLE handle;
    NTSTATUS status;

    RtlInitUnicodeString(&hive_path_uni, mount->hive_path);
    InitializeObjectAttributes(&source,
        &hive_path_uni, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL, NULL);

    RtlInitUnicodeString(&root_key_uni, mount->root_key);
    InitializeObjectAttributes(&target,
        &root_key_uni, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL, NULL);

    //
    // if the target key does not exist, we can surely mount it
    //

    status = ZwOpenKey(&handle, KEY_READ, &target);
    if (! NT_SUCCESS(status)) {

        *loaded = TRUE;
        if (proc->in_app_pkg){

            return Key_MountHive4(proc, &target, &source);
        }

        return Key_MountHive3(proc, &target, &source);
    }

    ZwClose(handle);

    //
    // the target key exists, but if the system hivelist shows it's already
    // mapped to our source hive, then we don't have to do anything about it
    //

    RtlInitUnicodeString(&hivelist_uni,
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\hivelist");
    InitializeObjectAttributes(&hivelist,
        &hivelist_uni, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL, NULL);

    status = ZwOpenKey(&handle, KEY_READ, &hivelist);
    if (NT_SUCCESS(status)) {

        const ULONG info_len = 2048;
        ULONG info_len_dummy;
        WCHAR *info = Mem_Alloc(proc->pool, info_len);
        if (! info)
            status = STATUS_INSUFFICIENT_RESOURCES;

        if (NT_SUCCESS(status)) {
            status = ZwQueryValueKey(
                handle, &root_key_uni, KeyValuePartialInformation,
                info, info_len, &info_len_dummy);
        }

        if (NT_SUCCESS(status)) {

            //
            // if hivelist says that the key we want to load, is already
            // in use by a hive from a different file path, then we must
            // report name collision
            //

            KEY_VALUE_PARTIAL_INFORMATION *kvpi =
                (KEY_VALUE_PARTIAL_INFORMATION *)info;
            if (kvpi->DataLength < hive_path_uni.Length ||
                _wcsnicmp((WCHAR *)kvpi->Data, hive_path_uni.Buffer,
                          hive_path_uni.Length / sizeof(WCHAR) + 1) != 0)
            {
                status = STATUS_OBJECT_NAME_COLLISION;
                *recover = TRUE;
            }
        }

        if (info)
            Mem_Free(info, info_len);

        ZwClose(handle);
    }

    if (! NT_SUCCESS(status)) {
        Log_Status_Ex(MSG_MOUNT_FAILED, 0x33, status, proc->box->name);
        return FALSE;
    }

    return TRUE;
}


//---------------------------------------------------------------------------
// Key_MountHive3
//---------------------------------------------------------------------------


_FX BOOLEAN Key_MountHive3(
    PROCESS *proc, OBJECT_ATTRIBUTES *target, OBJECT_ATTRIBUTES *source)
{
    NTSTATUS status, status2;
    HANDLE token;
    TOKEN_DEFAULT_DACL *old_token_dacl;
    TOKEN_DEFAULT_DACL new_token_dacl;

    BOOLEAN ok = FALSE;

    //
    // save current TokenDefaultDacl
    //

    old_token_dacl =
        Token_QueryPrimary(TokenDefaultDacl, proc->box->session_id);

    if (! old_token_dacl) {

        status = STATUS_UNSUCCESSFUL;
        Log_Status_Ex(MSG_MOUNT_FAILED, 0x42, status, proc->box->name);

    } else {

        status = ZwOpenProcessTokenEx(
            NtCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            OBJ_KERNEL_HANDLE, &token);

        if (! NT_SUCCESS(status)) {

            Log_Status_Ex(MSG_MOUNT_FAILED, 0x41, status, proc->box->name);

        } else {

            //
            // replace TokenDefaultDacl with our public ACL
            //

            new_token_dacl.DefaultDacl = Driver_PublicAcl;

            status = ZwSetInformationToken(token, TokenDefaultDacl,
                                           &new_token_dacl,
                                           sizeof(TOKEN_DEFAULT_DACL));

            if (! NT_SUCCESS(status)) {

                Log_Status_Ex(MSG_MOUNT_FAILED, 0x43, status, proc->box->name);

            } else {

                UNICODE_STRING uni;
                OBJECT_ATTRIBUTES objattrs;
                HANDLE handle;

                RtlInitUnicodeString(&uni, L"\\??\\C:");
                InitializeObjectAttributes(&objattrs,
                    &uni, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

                // ZwLoadKey can fail with device path if current process's devicemap is null
                // One workaround is to call ObOpenObjectByName and it will trigger devicemap
                // to be initialized. Note, Using C: is not necessary. The disk volume doesn't
                // need to be there.L"\\??\\A:" works in the tests.
                if (STATUS_SUCCESS == ObOpenObjectByName(
                    &objattrs, *IoFileObjectType, KernelMode, NULL, 0, NULL, &handle))
                {
                    ZwClose(handle);
                }

                //
                // load or create the new registry hive
                //

                status = ZwLoadKey(target, source);

                if (! NT_SUCCESS(status))
                    Log_Status_Ex(MSG_MOUNT_FAILED, 0x22, status, proc->box->name);
                else {
                    ok = TRUE;

                    SVC_REGHIVE_MSG msg;

                    msg.process_id = (ULONG)(ULONG_PTR)proc->pid;
                    msg.session_id = proc->box->session_id;
                    wcscpy(msg.boxname, proc->box->name);

                    Api_SendServiceMessage(SVC_MOUNTED_HIVE, sizeof(msg), &msg);
                }

                //
                // restore original TokenDefaultDacl
                //

                status2 = ZwSetInformationToken(token, TokenDefaultDacl,
                                                old_token_dacl,
                                                sizeof(TOKEN_DEFAULT_DACL));

                if (! NT_SUCCESS(status2)) {

                    Log_Status_Ex(MSG_MOUNT_FAILED, 0x44, status2, proc->box->name);
                    ok = FALSE;
                }
            }

            ZwClose(token);
        }

        ExFreePool(old_token_dacl);
    }

    return ok;
}


//---------------------------------------------------------------------------
// Key_MountHive4
//---------------------------------------------------------------------------

typedef struct _LOAD_HIVE_CONTEXT {
    OBJECT_ATTRIBUTES* Target;
    OBJECT_ATTRIBUTES* Source;
    NTSTATUS Status;
} LOAD_HIVE_CONTEXT, *PLOAD_HIVE_CONTEXT;

VOID LoadHiveSystemThread(PVOID Context) 
{
    PLOAD_HIVE_CONTEXT ctx = (PLOAD_HIVE_CONTEXT)Context;
    OBJECT_ATTRIBUTES targetAttr;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    PACL dacl = NULL;
    ULONG daclSize;
    HANDLE hKey = NULL;

    SID_IDENTIFIER_AUTHORITY worldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;


    UCHAR everyoneSidBuffer[12];
    PSID everyoneSid = (PSID)everyoneSidBuffer;

    UCHAR authUsersSidBuffer[12];
    PSID authenticatedUsersSid = (PSID)authUsersSidBuffer;

    //UCHAR systemSidBuffer[12];
    //PSID systemSid = (PSID)systemSidBuffer;
    // 
    //UCHAR adminsSidBuffer[16];
    //PSID adminsSid = (PSID)adminsSidBuffer;

    // Build Everyone SID (S-1-1-0)
    RtlInitializeSid(everyoneSid, &worldAuthority, 1);
    *RtlSubAuthoritySid(everyoneSid, 0) = SECURITY_WORLD_RID;

    // Build Authenticated Users SID (S-1-5-11)
    RtlInitializeSid(authenticatedUsersSid, &ntAuthority, 1);
    *RtlSubAuthoritySid(authenticatedUsersSid, 0) = SECURITY_AUTHENTICATED_USER_RID;

    // Build SYSTEM SID (S-1-5-18)
    //RtlInitializeSid(systemSid, &ntAuthority, 1);
    //*RtlSubAuthoritySid(systemSid, 0) = SECURITY_LOCAL_SYSTEM_RID;

    // Build Administrators SID (S-1-5-32-544)
    //RtlInitializeSid(adminsSid, &ntAuthority, 2);
    //*RtlSubAuthoritySid(adminsSid, 0) = SECURITY_BUILTIN_DOMAIN_RID;
    //*RtlSubAuthoritySid(adminsSid, 1) = DOMAIN_ALIAS_RID_ADMINS;

    // Calculate DACL size
    daclSize = sizeof(ACL) +
        (4 * sizeof(ACCESS_ALLOWED_ACE)) +
        //RtlLengthSid(systemSid) +
        //RtlLengthSid(adminsSid) +
        RtlLengthSid(everyoneSid) +
        RtlLengthSid(authenticatedUsersSid) -
        (4 * sizeof(ULONG)); // Subtract SidStart fields

    // Allocate DACL
    dacl = (PACL)ExAllocatePoolWithTag(NonPagedPool, daclSize, 'lcaD');
    if (!dacl) {
        ctx->Status = STATUS_INSUFFICIENT_RESOURCES;
        goto cleanup;
    }

    // Create DACL
    ctx->Status = RtlCreateAcl(dacl, daclSize, ACL_REVISION);
    if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // SYSTEM with full control
    //ctx->Status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, KEY_ALL_ACCESS, systemSid);
    //if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // Admins with full control
    //ctx->Status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, KEY_ALL_ACCESS, adminsSid);
    //if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // Add ACEs - Everyone with READ and WRITE
    ctx->Status = RtlAddAccessAllowedAce(dacl, ACL_REVISION,  KEY_ALL_ACCESS, everyoneSid);
    if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // Authenticated Users with READ and WRITE
    ctx->Status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, KEY_ALL_ACCESS, authenticatedUsersSid);
    if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // Create security descriptor
    securityDescriptor = (PSECURITY_DESCRIPTOR)ExAllocatePoolWithTag(NonPagedPool, SECURITY_DESCRIPTOR_MIN_LENGTH, 'ceSd');
    if (!securityDescriptor) {
        ctx->Status = STATUS_INSUFFICIENT_RESOURCES;
        goto cleanup;
    }

    ctx->Status = RtlCreateSecurityDescriptor(securityDescriptor, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    ctx->Status = RtlSetDaclSecurityDescriptor(securityDescriptor, TRUE, dacl, FALSE);
    if (!NT_SUCCESS(ctx->Status)) goto cleanup;

    // Load the hive
    ctx->Status = ZwLoadKey(ctx->Target, ctx->Source);
    if (!NT_SUCCESS(ctx->Status)) {
        DbgPrint("ZwLoadKey failed: %08X\n", ctx->Status);
        goto cleanup;
    }

    // Open the loaded key
    InitializeObjectAttributes(&targetAttr, ctx->Target->ObjectName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    ctx->Status = ZwOpenKey(&hKey, WRITE_DAC, &targetAttr);
    if (!NT_SUCCESS(ctx->Status)) {
        DbgPrint("Failed to open loaded key: %08X\n", ctx->Status);
        goto cleanup;
    }

    // Set the security descriptor on the key
    ctx->Status = ZwSetSecurityObject(hKey, DACL_SECURITY_INFORMATION, securityDescriptor);
    if (!NT_SUCCESS(ctx->Status)) {
        DbgPrint("ZwSetSecurityObject failed: %08X\n", ctx->Status);
        goto cleanup;
    }

    //DbgPrint("ZwLoadKey in system thread: target=%wZ, source=%wZ, status=%08X\n",
    //    ctx->Target, ctx->Source, ctx->Status);

cleanup:
    if (hKey) ZwClose(hKey);
    if (dacl) ExFreePoolWithTag(dacl, 'lcaD');
    if (securityDescriptor) ExFreePoolWithTag(securityDescriptor, 'ceSd');

    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS LoadHiveSynchronous(OBJECT_ATTRIBUTES *target, OBJECT_ATTRIBUTES *source) 
{
    NTSTATUS status;
    HANDLE threadHandle;
    OBJECT_ATTRIBUTES objAttr;
    LOAD_HIVE_CONTEXT ctx;
    PVOID threadObject;

	ctx.Target = target;
	ctx.Source = source;

    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        &objAttr,
        NULL,           // No process - pure system thread
        NULL,
        LoadHiveSystemThread,
        &ctx);

    if (!NT_SUCCESS(status)) {
        //DbgPrint("PsCreateSystemThread failed: %08X\n", status);
        return status;
    }

    status = ObReferenceObjectByHandle(threadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, &threadObject,NULL);

    ZwClose(threadHandle);

    if (!NT_SUCCESS(status)) {
        //DbgPrint("ObReferenceObjectByHandle failed: %08X\n", status);
        return status;
    }

    //DbgPrint("Waiting for system thread to complete...\n");
    KeWaitForSingleObject(threadObject, Executive, KernelMode, FALSE, NULL);  // Infinite wait

    ObDereferenceObject(threadObject);

    return ctx.Status;
}

_FX BOOLEAN Key_MountHive4(
    PROCESS *proc, OBJECT_ATTRIBUTES *target, OBJECT_ATTRIBUTES *source)
{
    NTSTATUS status;

    BOOLEAN ok = FALSE;

    //
	// Processes running in an AppContainer may not be able to load registry hives
	// hence we use a system thread to perform the load operation synchronously.
    //

    status = LoadHiveSynchronous(target, source);

    if (! NT_SUCCESS(status))
        Log_Status_Ex(MSG_MOUNT_FAILED, 0x23, status, proc->box->name);
    else {
        ok = TRUE;

        SVC_REGHIVE_MSG msg;

        msg.process_id = (ULONG)(ULONG_PTR)proc->pid;
        msg.session_id = proc->box->session_id;
        wcscpy(msg.boxname, proc->box->name);

        Api_SendServiceMessage(SVC_MOUNTED_HIVE, sizeof(msg), &msg);
    }

    return ok;
}


//---------------------------------------------------------------------------
// Key_UnmountHive
//---------------------------------------------------------------------------


_FX void Key_UnmountHive(PROCESS *proc)
{
    KIRQL irql;
    BOOLEAN send_msg;

    if (! proc->key_mount)
        return;

    if (Key_NeverUnmountHives)
        return;

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);

    --proc->key_mount->ref_count;
    if (proc->key_mount->ref_count == 0) {

        //
        // we were the last users of this hive, so it should be
        // unmounted.  however, most of the time, unloading here would
        // return STATUS_CANNOT_DELETE because the process still has
        // has open handles.  so instead, we tell SbieSvc to invoke
        // API_UNMOUNT_HIVES when the process has ended.
        //

        proc->key_mount->unmount_pending = TRUE;
        proc->key_mount->unload_failures = 0;
        proc->key_mount->retry_after = 0;
        send_msg = TRUE;

    } else
        send_msg = FALSE;

    ExReleaseResourceLite(Key_MountsLock);
    KeLowerIrql(irql);

    if (send_msg) {

        SVC_REGHIVE_MSG msg;

        msg.process_id = (ULONG)(ULONG_PTR)proc->pid;
        msg.session_id = proc->box->session_id;
        wcscpy(msg.boxname, proc->box->name);

        Api_SendServiceMessage(SVC_UNMOUNT_HIVE, sizeof(msg), &msg);
    }
}


//---------------------------------------------------------------------------
// Key_HiveRecoveryReap
//---------------------------------------------------------------------------


static void Key_HiveRecoveryReap(KEY_MOUNT *mount)
{
    LARGE_INTEGER timeout;
    timeout.QuadPart = 0;
    // A timer must never revoke a claim while its owner may still unload.
    if (mount->unmount_owner && KeWaitForSingleObject(
            mount->unmount_owner, Executive, KernelMode, FALSE,
            &timeout) == STATUS_SUCCESS) {
        ObDereferenceObject(mount->unmount_owner);
        mount->unmount_owner = NULL;
        mount->unmount_cookie = 0;
        mount->busy = FALSE;
        mount->unmount_pending = HIVE_RECOVERY_STALE;
        mount->unload_failures = 0;
        mount->retry_after = 0;
    }
}


//---------------------------------------------------------------------------
// Key_HiveRecoveryBusy
//---------------------------------------------------------------------------


// Process_Find holds Process_ListLock. Never wait for a mount lock here.
_FX BOOLEAN Key_HiveRecoveryBusy(PROCESS *proc)
{
    KEY_MOUNT *mount;
    BOOLEAN busy = FALSE;

    if (!proc->box || !proc->box->key_path)
        return FALSE;
    if (!ExAcquireResourceExclusiveLite(Key_MountsLock, FALSE))
        return TRUE;
    Key_ReapStaleOwner();
    if (Key_StaleOwner && !_wcsicmp(Key_StaleRoot, proc->box->key_path))
        busy = TRUE;
    for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
        if (mount->unmount_owner &&
                _wcsicmp(mount->root_key, proc->box->key_path) == 0) {
            Key_HiveRecoveryReap(mount);
            if (mount->unmount_owner) {
                busy = TRUE;
                break;
            }
        }
    }
    ExReleaseResourceLite(Key_MountsLock);
    return busy;
}


//---------------------------------------------------------------------------
// Key_Api_QueryBoxHive
//---------------------------------------------------------------------------


// A custom leaf must identify both the user and the sandbox. Inspect whole
// variables, not substrings that may straddle two different expansions.
static BOOLEAN Key_IsUntrackedHiveRoot(BOX *box)
{
    static const WCHAR prefix[] = L"\\REGISTRY\\USER\\";
    const WCHAR *leaf, *model;
    BOOLEAN user = FALSE, sandbox = FALSE, valid = FALSE;
    WCHAR *username;
    WCHAR session[12];

    if (wcslen(box->key_path) >= MAX_REG_ROOT_LEN ||
            _wcsnicmp(box->key_path, prefix, RTL_NUMBER_OF(prefix) - 1))
        return FALSE;
    leaf = box->key_path + RTL_NUMBER_OF(prefix) - 1;
    if (!*leaf || wcschr(leaf, L'\\') || wcschr(leaf, L'%') ||
            !_wcsnicmp(leaf, L"S-1-", 4) || !_wcsicmp(leaf, L".DEFAULT"))
        return FALSE;

    username = Mem_Alloc(Driver_Pool, PAGE_SIZE);
    if (!username)
        return FALSE;
    if (!Conf_Expand_UserName(box->expand_args, username) || !*username) {
        Mem_Free(username, PAGE_SIZE);
        return FALSE;
    }
    Conf_AdjustUseCount(TRUE);
    model = Conf_Get(box->name, L"KeyRootPath", 0);
    if (!model)
        model = L"\\REGISTRY\\USER\\Sandbox_%USER%_%SANDBOX%";
    if (_wcsnicmp(model, prefix, RTL_NUMBER_OF(prefix) - 1))
        goto finish;
    model += RTL_NUMBER_OF(prefix) - 1;
    // Match the actual identity values rather than trusting recursive
    // expansion or Ovr. substitutions to preserve token boundaries.
    while (*model) {
        const WCHAR *value;
        size_t len;
        if (!_wcsnicmp(model, L"%USER%", 6)) {
            user = TRUE;
            model += 6;
            value = username;
        } else if (!_wcsnicmp(model, L"%SANDBOX%", 9)) {
            sandbox = TRUE;
            model += 9;
            value = box->name;
        } else if (!_wcsnicmp(model, L"%SESSION%", 9)) {
            model += 9;
            _itow(box->session_id, session, 10);
            value = session;
        } else if (!_wcsnicmp(model, L"%SID%", 5)) {
            model += 5;
            value = box->sid;
        } else {
            if (*model == L'%' || !*leaf || _wcsnicmp(model, leaf, 1))
                goto finish;
            ++model;
            ++leaf;
            continue;
        }
        len = wcslen(value);
        if (!len || _wcsnicmp(leaf, value, len))
            goto finish;
        leaf += len;
    }
    valid = user && sandbox && !*leaf;
finish:
    Conf_AdjustUseCount(FALSE);
    Mem_Free(username, PAGE_SIZE);
    return valid;
}

static NTSTATUS Key_CheckUntrackedHive(BOX *box, BOOLEAN claim)
{
    KEY_MOUNT *mount;
    KIRQL irql;
    map_iter_t iter = map_iter();
    NTSTATUS status = STATUS_DEVICE_BUSY;

#ifdef REGHIVE_ALWAYS_MOUNT_NEVER_UNMOUNT
    return STATUS_ACCESS_DENIED;
#endif
    if (!Key_IsUntrackedHiveRoot(box))
        return STATUS_ACCESS_DENIED;

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceSharedLite(Process_ListLock, TRUE);
    if (ExAcquireResourceExclusiveLite(Key_MountsLock, FALSE)) {
        Key_ReapStaleOwner();
        if (Key_NeverUnmountHives || Key_StaleOwner)
            goto done;
        for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
            if (!_wcsicmp(mount->root_key, box->key_path) &&
                    (mount->busy || mount->mounted || mount->ref_count ||
                     mount->unmount_owner || mount->unmount_pending))
                goto done;
        }
        while (map_next(&Process_Map, &iter)) {
            PROCESS *starting = iter.value;
            if (!starting->bHostInject && starting->box && starting->box->key_path &&
                    !_wcsicmp(starting->box->key_path, box->key_path))
                goto done;
        }
        if (claim) {
            wcscpy(Key_StaleRoot, box->key_path);
            Key_StaleOwner = PsGetCurrentThread();
            ObReferenceObject(Key_StaleOwner);
        }
        status = STATUS_SUCCESS;
done:
        ExReleaseResourceLite(Key_MountsLock);
    }
    ExReleaseResourceLite(Process_ListLock);
    KeLowerIrql(irql);
    return status;
}

_FX NTSTATUS Key_Api_QueryBoxHive(PROCESS *proc, ULONG64 *parms)
{
    API_QUERY_BOX_HIVE_ARGS *args = (API_QUERY_BOX_HIVE_ARGS *)parms;
    ULONG64 retry_cookie = 0;
    LONG retry_delay_ms = -1;
    WCHAR boxname[BOXNAME_COUNT];
    BOX *box;
    KEY_MOUNT *mount;
    KIRQL irql;
    ULONG flags = 0;
    size_t root_chars;
    NTSTATUS status = STATUS_SUCCESS;

    if (proc)
        return STATUS_ACCESS_DENIED;
    if (args->func_code == API_RELEASE_UNTRACKED_HIVE) {
        if (PsGetCurrentProcessId() != Api_ServiceProcessId)
            return STATUS_ACCESS_DENIED;
        KeRaiseIrql(APC_LEVEL, &irql);
        ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);
        if (Key_StaleOwner == PsGetCurrentThread()) {
            ObDereferenceObject(Key_StaleOwner);
            Key_StaleOwner = NULL;
        }
        else
            status = STATUS_ACCESS_DENIED;
        ExReleaseResourceLite(Key_MountsLock);
        KeLowerIrql(irql);
        return status;
    }
    if (!Api_CopyBoxNameFromUser(boxname, args->box_name.val))
        return STATUS_INVALID_PARAMETER;

    if (args->func_code == API_QUERY_BOX_HIVE_FOR_PROCESS || args->func_code == API_CLAIM_UNTRACKED_HIVE ||
            args->func_code == API_QUERY_BOX_HIVE_MOUNT_FOR_PROCESS) {
        // Box_Create uses the process primary token, not thread impersonation.
        UNICODE_STRING sid;
        ULONG session;
        if (PsGetCurrentProcessId() != Api_ServiceProcessId || !args->caller_process.val)
            return STATUS_ACCESS_DENIED;
        status = Process_GetSidStringAndSessionId(args->caller_process.val, NULL, &sid, &session);
        if (!NT_SUCCESS(status))
            return status;
        box = Box_CreateEx(Driver_Pool, boxname, sid.Buffer, session, TRUE);
        RtlFreeUnicodeString(&sid);
    }
    else
        box = Box_Create(Driver_Pool, boxname, TRUE);
    if (!box)
        return STATUS_UNSUCCESSFUL;
    if (!Conf_IsBoxEnabled(boxname, box->sid, box->session_id)) {
        Box_Free(box);
        return STATUS_ACCOUNT_RESTRICTION;
    }

    // A mounted disk can have a different native root. Match only the exact
    // observed hive for this box and session, without issuing a retry cookie.
    WCHAR *observed = NULL;
    size_t observed_len = 0;
    if (args->func_code == API_QUERY_BOX_HIVE_MOUNT || args->func_code == API_QUERY_BOX_HIVE_MOUNT_FOR_PROCESS) {
        __try {
            status = Api_CopyStringFromUser(&observed, &observed_len, args->file_path.val);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }
        if (!NT_SUCCESS(status) || !observed || observed_len <= sizeof(WCHAR) ||
                observed_len > 2048 * sizeof(WCHAR) || (wcslen(observed) + 1) * sizeof(WCHAR) != observed_len) {
            if (observed)
                Mem_Free(observed, observed_len);
            Box_Free(box);
            return NT_SUCCESS(status) ? STATUS_INVALID_PARAMETER : status;
        }
    }
    root_chars = wcslen(box->file_path);
    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);
    Key_ReapStaleOwner();
    if (Key_StaleOwner && !_wcsicmp(Key_StaleRoot, box->key_path))
        flags |= BOX_HIVE_BUSY;
    for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
        if (_wcsicmp(mount->root_key, box->key_path) != 0)
            continue;
        if (mount->busy)
            flags |= BOX_HIVE_BUSY;
        if (!mount->mounted)
            continue;

        if (observed) {
            if (mount->session_id != box->session_id || _wcsicmp(mount->boxname, boxname) ||
                    mount->hive_path_len != observed_len || _wcsicmp(mount->hive_path, observed) ||
                    (flags & BOX_HIVE_TRACKED)) {
                flags |= BOX_HIVE_OTHER;
                continue;
            }
        }
        else if (mount->hive_path_len != root_chars * sizeof(WCHAR) + sizeof(L"\\RegHive") ||
                _wcsnicmp(mount->hive_path, box->file_path, root_chars) != 0 ||
                _wcsicmp(mount->hive_path + root_chars, L"\\RegHive") != 0) {
            flags |= BOX_HIVE_OTHER;
            continue;
        }
        flags |= BOX_HIVE_TRACKED;
        if (mount->ref_count)
            flags |= BOX_HIVE_ACTIVE;
        // Report eligibility, not a promise that the service will run at this time.
        if (args->func_code == API_QUERY_BOX_HIVE_PROGRESS && mount->unmount_pending &&
                !Key_NeverUnmountHives && mount->retry_after != ~(ULONG64)0) {
            ULONG64 now = KeQueryInterruptTime();
            retry_delay_ms = mount->retry_after > now
                ? (LONG)((mount->retry_after - now + 9999) / 10000) : 0;
        }
        if (mount->unmount_pending && mount->retry_after == ~(ULONG64)0) {
            flags |= BOX_HIVE_STOPPED;
            if (!Key_NeverUnmountHives && !mount->backing_collision &&
                    mount->session_id == box->session_id && !_wcsicmp(mount->boxname, boxname))
                retry_cookie = mount->retry_cookie;
        }
    }
    ExReleaseResourceLite(Key_MountsLock);
    KeLowerIrql(irql);

    if (observed)
        Mem_Free(observed, observed_len);

    __try {
        Api_CopyStringToUser(args->file_path.val, box->file_path, box->file_path_len);
        Api_CopyStringToUser(args->key_path.val, box->key_path, box->key_path_len);
        ProbeForWrite(args->flags.val, sizeof(ULONG), sizeof(ULONG));
        *args->flags.val = flags;
        if (args->func_code == API_QUERY_BOX_HIVE_PROGRESS) {
            ProbeForWrite(args->retry_delay_ms.val, sizeof(LONG), sizeof(LONG));
            *args->retry_delay_ms.val = flags == BOX_HIVE_TRACKED ? retry_delay_ms : -1;
        }
        if (args->func_code == API_QUERY_BOX_HIVE_RETRY) {
            ProbeForWrite(args->retry_cookie.val, sizeof(ULONG64), sizeof(ULONG64));
            *args->retry_cookie.val = flags == (BOX_HIVE_TRACKED | BOX_HIVE_STOPPED) ? retry_cookie : 0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    // Publish the expanded roots before taking ownership. No user memory
    // access may fail after a successful claim.
    if (NT_SUCCESS(status) && (args->func_code == API_QUERY_UNTRACKED_HIVE ||
            args->func_code == API_CLAIM_UNTRACKED_HIVE))
        status = Key_CheckUntrackedHive(box, args->func_code == API_CLAIM_UNTRACKED_HIVE);
    Box_Free(box);
    return status;
}


//---------------------------------------------------------------------------
// Key_Api_HiveRecovery
//---------------------------------------------------------------------------


_FX NTSTATUS Key_Api_HiveRecovery(PROCESS *proc, ULONG64 *parms)
{
    API_HIVE_RECOVERY_ARGS *args = (API_HIVE_RECOVERY_ARGS *)parms;
    API_HIVE_RECOVERY_INFO *info;
    KEY_MOUNT *mount, *scan, *selected = NULL;
    BOOLEAN process_locked = FALSE;
    const BOOLEAN probe = args->operation.val == HIVE_RECOVERY_PROBE_COLLISION;
    const BOOLEAN collision = probe || args->operation.val == HIVE_RECOVERY_RETRY_COLLISION;
    const BOOLEAN retry = collision || args->operation.val == HIVE_RECOVERY_RETRY;
    UNICODE_STRING sid = { 0 };
    NTSTATUS status = STATUS_OBJECT_NAME_NOT_FOUND;
    KIRQL irql;

    if (proc || PsGetCurrentProcessId() != Api_ServiceProcessId)
        return STATUS_ACCESS_DENIED;
    if (args->info_len.val != sizeof(API_HIVE_RECOVERY_INFO) ||
            args->operation.val > HIVE_RECOVERY_RETRY_COLLISION)
        return STATUS_INVALID_PARAMETER;

    // Keep the large, fixed-width wire structure off the kernel stack.
    info = Mem_Alloc(Driver_Pool, sizeof(API_HIVE_RECOVERY_INFO));
    if (!info)
        return STATUS_INSUFFICIENT_RESOURCES;
    __try {
        ProbeForRead(args->info.val, sizeof(*info), sizeof(ULONG64));
        memcpy(info, args->info.val, sizeof(*info));
        ProbeForWrite(args->info.val, sizeof(*info), sizeof(ULONG64));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        Mem_Free(info, sizeof(*info));
        return status;
    }
    if (info->version != HIVE_RECOVERY_VERSION) {
        Mem_Free(info, sizeof(*info));
        return STATUS_REVISION_MISMATCH;
    }

    if (collision) {
        ULONG session;
        NTSTATUS rc = Process_GetSidStringAndSessionId(args->caller_process.val, NULL, &sid, &session);
        if (!NT_SUCCESS(rc) || session != info->session_id) {
            if (NT_SUCCESS(rc))
                RtlFreeUnicodeString(&sid);
            Mem_Free(info, sizeof(*info));
            return STATUS_ACCESS_DENIED;
        }
    }

    KeRaiseIrql(APC_LEVEL, &irql);
    if (args->operation.val == HIVE_RECOVERY_CLAIM || retry) {
        ExAcquireResourceSharedLite(Process_ListLock, TRUE);
        process_locked = TRUE;
    }
    if (!ExAcquireResourceExclusiveLite(Key_MountsLock, !process_locked)) {
        ExReleaseResourceLite(Process_ListLock);
        KeLowerIrql(irql);
        if (collision)
            RtlFreeUnicodeString(&sid);
        Mem_Free(info, sizeof(*info));
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    __try {
        for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount))
            Key_HiveRecoveryReap(mount);

        if (args->operation.val == HIVE_RECOVERY_INIT) {
            // Reconcile known idle roots after service restart, not arbitrary
            // registry keys whose names merely resemble a sandbox root.
            for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
                if (!Key_NeverUnmountHives && mount->mounted &&
                        !mount->ref_count && !mount->busy) {
                    if (!mount->unmount_pending)
                        mount->unmount_pending = HIVE_RECOVERY_STALE;
                    mount->unload_failures = 0;
                    mount->retry_after = 0;
                }
            }
            status = STATUS_SUCCESS;
        }
        else if (args->operation.val == HIVE_RECOVERY_COMPLETE) {
            status = STATUS_INVALID_PARAMETER;
            for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
                if (mount->unmount_owner != PsGetCurrentProcess() ||
                        !info->cookie || mount->unmount_cookie != info->cookie)
                    continue;
                if (info->result == STATUS_SUCCESS) {
                    for (scan = List_Head(&Key_Mounts); scan; scan = List_Next(scan)) {
                        if (_wcsicmp(scan->root_key, mount->root_key) == 0) {
                            scan->unmount_pending = FALSE;
                            scan->mounted = FALSE;
                            scan->unload_failures = 0;
                            scan->retry_after = 0;
                        }
                    }
                }
                else if (info->result == STATUS_PENDING) {
                    // A process may exist before it acquires its hive reference.
                    mount->retry_after = KeQueryInterruptTime() + 10000000;
                }
                else {
                    BOOLEAN exhausted = mount->unload_failures >= 4;
                    // Publish before consuming the claim so a write fault is retryable.
                    if (exhausted && info->result == STATUS_CANNOT_DELETE)
                        args->info.val->recovery = HIVE_RECOVERY_EXHAUSTED;
                    // Only the failed claim can authorize one more worker pass.
                    // A collision or a different terminal error is not retryable.
                    mount->retry_cookie = exhausted && info->result == STATUS_CANNOT_DELETE
                        ? mount->unmount_cookie : 0;
                    if (!exhausted)
                        ++mount->unload_failures;
                    // An ownership mismatch must not be retried repeatedly.
                    if (info->result == STATUS_OBJECT_NAME_COLLISION || exhausted)
                        mount->retry_after = ~(ULONG64)0;
                    else
                        mount->retry_after = KeQueryInterruptTime() +
                            ((ULONG64)10000000 << mount->unload_failures);
                }
                mount->busy = FALSE;
                mount->unmount_cookie = 0;
                ObDereferenceObject(mount->unmount_owner);
                mount->unmount_owner = NULL;
                status = STATUS_SUCCESS;
                break;
            }
        }
        else {
            for (mount = List_Head(&Key_Mounts); mount; mount = List_Next(mount)) {
                if (Key_NeverUnmountHives)
                    break;
                if (!mount->mounted || mount->ref_count || mount->busy || !mount->unmount_pending)
                    continue;
                if (retry) {
                    if (!mount->retry_cookie || (!probe && mount->retry_cookie != info->cookie) ||
                            mount->retry_after != ~(ULONG64)0 || mount->backing_collision != collision ||
                            (collision && (!mount->loader_sid[0] || _wcsicmp(mount->loader_sid, sid.Buffer) ||
                                (Key_StaleOwner && !_wcsicmp(Key_StaleRoot, mount->root_key)))) ||
                            mount->unmount_owner || mount->session_id != info->session_id ||
                            info->boxname[BOXNAME_COUNT - 1] || info->root[MAX_REG_ROOT_LEN - 1] ||
                            info->hive_path[2047] || _wcsicmp(mount->boxname, info->boxname) ||
                            _wcsicmp(mount->root_key, info->root) || _wcsicmp(mount->hive_path, info->hive_path))
                        continue;
                }
                else if (mount->retry_after > KeQueryInterruptTime())
                    continue;
                else if (args->operation.val == HIVE_RECOVERY_CLAIM) {
                    if (mount->mount_generation != info->cookie)
                        continue;
                }
                else if (mount->mount_generation <= info->cookie ||
                        (selected && mount->mount_generation >= selected->mount_generation))
                    continue;
                for (scan = List_Head(&Key_Mounts); scan; scan = List_Next(scan)) {
                    if (_wcsicmp(scan->root_key, mount->root_key) == 0 &&
                            (scan->ref_count || scan->busy ||
                             (retry && scan != mount && scan->mounted)))
                        break;
                }
                if (scan)
                    continue;
                if (mount->root_key_len > sizeof(info->root) ||
                        mount->hive_path_len > sizeof(info->hive_path))
                    continue;
                selected = mount;
            }
            if (process_locked) {
                // A published process wins over a new claim, even before its
                // first image reaches Key_MountHive. Later arrivals check the
                // owner during injection, after taking the same pair of locks.
                if (selected) {
                    map_iter_t iter = map_iter();
                    while (map_next(&Process_Map, &iter)) {
                        PROCESS *starting = iter.value;
                        if (!starting->bHostInject && starting->box &&
                                starting->box->key_path &&
                                _wcsicmp(starting->box->key_path, selected->root_key) == 0) {
                            selected = NULL;
                            break;
                        }
                    }
                }
                ExReleaseResourceLite(Process_ListLock);
                process_locked = FALSE;
            }
            if (selected && probe) {
                args->info.val->cookie = selected->retry_cookie;
                status = STATUS_SUCCESS;
            }
            else if (selected && retry) {
                // Keep the exhausted budget and normal claim/history pipeline.
                selected->retry_cookie = 0;
                selected->retry_after = 0;
                status = STATUS_SUCCESS;
            }
            else if (selected) {
                mount = selected;
                memzero(info, sizeof(*info));
                info->version = HIVE_RECOVERY_VERSION;
                info->session_id = mount->session_id;
                info->cookie = mount->mount_generation;
                if (args->operation.val == HIVE_RECOVERY_CLAIM) {
                    info->cookie = ++Key_HiveRecoveryCookie;
                    if (!info->cookie)
                        info->cookie = ++Key_HiveRecoveryCookie;
                }
                info->recovery = mount->backing_collision ?
                    HIVE_RECOVERY_STALE : mount->unmount_pending;
                wcscpy(info->boxname, mount->boxname);
                memcpy(info->root, mount->root_key, mount->root_key_len);
                memcpy(info->hive_path, mount->hive_path, mount->hive_path_len);
                // Publish before claiming so a bad output buffer cannot strand
                // a live owner's claim. The lock excludes competing callers.
                memcpy(args->info.val, info, sizeof(*info));
                if (args->operation.val == HIVE_RECOVERY_CLAIM) {
                    ObReferenceObject(PsGetCurrentProcess());
                    mount->unmount_owner = PsGetCurrentProcess();
                    mount->unmount_cookie = info->cookie;
                    mount->busy = TRUE;
                }
                status = STATUS_SUCCESS;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    ExReleaseResourceLite(Key_MountsLock);
    if (process_locked)
        ExReleaseResourceLite(Process_ListLock);
    KeLowerIrql(irql);
    if (collision)
        RtlFreeUnicodeString(&sid);
    Mem_Free(info, sizeof(*info));
    return status;
}


//---------------------------------------------------------------------------
// Key_Api_GetUnmountHive
//---------------------------------------------------------------------------


_FX NTSTATUS Key_Api_GetUnmountHive(PROCESS *proc, ULONG64 *parms)
{
    API_GET_UNMOUNT_HIVE_ARGS *args = (API_GET_UNMOUNT_HIVE_ARGS *)parms;
    NTSTATUS status;
    KEY_MOUNT *mount;
    KIRQL irql;
    BOOLEAN locked;

    //
    // we expect to be called only by SbieSvc, so certainly not any
    // sandboxed process
    //

    if (proc || (PsGetCurrentProcessId() != Api_ServiceProcessId))
        return STATUS_NOT_IMPLEMENTED;

    ProbeForWrite(args->path.val, sizeof(WCHAR) * MAX_REG_ROOT_LEN, sizeof(WCHAR));

    //
    // scan through the key hives and find an unused one
    //

    locked = FALSE;
    status = STATUS_OBJECT_NAME_NOT_FOUND;

    __try {

unmount_loop:

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceExclusiveLite(Key_MountsLock, TRUE);
    locked = TRUE;

    mount = List_Head(&Key_Mounts);
    while (mount) {

        if (mount->ref_count == 0 && mount->unmount_pending == TRUE) {

            if (mount->busy) {

                //
                // if this particular mount is busy, we have to wait
                // for the mount/unmount operation on it to complete
                //

                ExReleaseResourceLite(Key_MountsLock);
                KeLowerIrql(irql);
                locked = FALSE;
                ZwYieldExecution();
                goto unmount_loop;
            }

            wcscpy(args->path.val, mount->root_key);

            mount->unmount_pending = FALSE;

            ExReleaseResourceLite(Key_MountsLock);
            KeLowerIrql(irql);
            locked = FALSE;

            status = STATUS_SUCCESS;
            break;

        } else
            mount = List_Next(mount);
    }

    //
    // finish
    //

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    if (locked) {
        ExReleaseResourceLite(Key_MountsLock);
        KeLowerIrql(irql);
    }

#ifdef XP_SUPPORT
#ifndef _WIN64

    //
    // 32-bit:  set the current process id for the HookWaitForSingleObject,
    // to prevent ZoneAlarm driver from issuing a 24-hour wait request
    // in the context of this process
    //

    if (Key_WaitForSingleObject_Pid) {
        if (NT_SUCCESS(status))
            *Key_WaitForSingleObject_Pid = (ULONG)PsGetCurrentProcessId();
        else
            *Key_WaitForSingleObject_Pid = -1;
    }

#endif _WIN64
#endif

    return status;
}


//---------------------------------------------------------------------------
// Key_Api_Open
//---------------------------------------------------------------------------


_FX NTSTATUS Key_Api_Open(PROCESS *proc, ULONG64 *parms)
{
    API_OPEN_KEY_ARGS *args = (API_OPEN_KEY_ARGS *)parms;
    ULONG path_len;
    WCHAR *path;
    HANDLE *user_handle;
    NTSTATUS status;
    HANDLE handle;
    UNICODE_STRING objname;
    OBJECT_ATTRIBUTES objattrs;

    //
    // this API must be invoked by a sandboxed process
    //

    if (! proc)
        return STATUS_NOT_IMPLEMENTED;

    //
    // check and capture parameters
    //

    user_handle = args->key_handle.val;
    if (! user_handle)
        return STATUS_INVALID_PARAMETER;

    ProbeForWrite(user_handle, sizeof(HANDLE), sizeof(HANDLE));

    path_len = args->path_len.val & ~1;
    if ((! path_len) || (path_len > 512 * sizeof(WCHAR)))
        return STATUS_INVALID_PARAMETER;

    ProbeForRead(args->path_str.val, path_len, sizeof(WCHAR));

    path = Mem_Alloc(proc->pool, path_len + 8);
    if (! path)
        return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        memcpy(path, args->path_str.val, path_len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Mem_Free(path, path_len + 8);
        return GetExceptionCode();
    }
    path[path_len / sizeof(WCHAR)] = L'\0';

    //
    // if the path matches a ClosedKeyPath setting, we open the
    // key with minimal access rights
    //

    /*DesiredAccess = KEY_READ;

    Process_MatchPath(
        proc->pool, path, wcslen(path),
        NULL, &proc->closed_key_paths,
        &is_open, &is_closed);

    if (is_closed) {

        DesiredAccess  = KEY_NOTIFY;
    }*/

    //
    // issue open request and finish
    //

    RtlInitUnicodeString(&objname, path);

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwOpenKey(&handle, KEY_NOTIFY, &objattrs);

    Mem_Free(path, path_len + 8);

    if (NT_SUCCESS(status))
        *user_handle = handle;

    return status;
}


//---------------------------------------------------------------------------
// Key_Api_SetLowLabel
//---------------------------------------------------------------------------


_FX NTSTATUS Key_Api_SetLowLabel(PROCESS *proc, ULONG64 *parms)
{
    API_SET_LOW_LABEL_ARGS *args = (API_SET_LOW_LABEL_ARGS *)parms;
    UNICODE_STRING objname;
    WCHAR *path;
    ULONG path_len;
    NTSTATUS status;

    //
    // this API must be invoked by a sandboxed process
    // on Windows Vista or later
    //

    if ((! proc) || (! Driver_LowLabelSd))
        return STATUS_NOT_IMPLEMENTED;

    //
    // check and capture parameters
    //

    path_len = args->path_len.val & ~1;
    if ((! path_len) || (path_len > 512 * sizeof(WCHAR)))
        return STATUS_INVALID_PARAMETER;

    ProbeForRead(args->path_str.val, path_len, sizeof(WCHAR));

    path = Mem_Alloc(proc->pool, path_len + 8);
    if (! path)
        return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        memcpy(path, args->path_str.val, path_len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Mem_Free(path, path_len + 8);
        return GetExceptionCode();
    }
    path[path_len / sizeof(WCHAR)] = L'\0';

    //
    // path must be in the box
    //

    RtlInitUnicodeString(&objname, path);
    if (Box_IsBoxedPath(proc->box, key, &objname))
        status = STATUS_SUCCESS;
    else
        status = STATUS_ACCESS_DENIED;

    //
    // issue open request and adjust integrity label
    //

    if (NT_SUCCESS(status)) {

        OBJECT_ATTRIBUTES objattrs;
        HANDLE handle;

        InitializeObjectAttributes(&objattrs,
            &objname, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        status = ZwOpenKey(&handle, KEY_ALL_ACCESS | WRITE_DAC, &objattrs);

        if (NT_SUCCESS(status)) {

            status = ZwSetSecurityObject(handle,
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                Driver_LowLabelSd);

            ZwClose(handle);
        }
    }

    Mem_Free(path, path_len + 8);

    return status;
}
