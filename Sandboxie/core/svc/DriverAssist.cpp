/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020 David Xanatos, xanasoft.com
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
// Driver Assistant
//---------------------------------------------------------------------------

#include "stdafx.h"

#include <sddl.h>
#include <stdio.h>
#include <psapi.h>
#include <winioctl.h>
#include <ioapiset.h>

#include "misc.h"
#include "DriverAssist.h"
#include "common/defines.h"
#include "common/my_version.h"
#include "core/dll/sbiedll.h"
#include "core/drv/api_defs.h"
#include "sbieiniserver.h"
#include "MountManager.h"
#include "RegistryHistory.h"
#include "HistoryPath.h"
#include "FileStateHistory.h"
#include "GuiWire.h"
#include "GuiServer.h"

//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------

typedef struct _MSG_DATA
{
    void *ClassContext;
    UCHAR msg[MAX_PORTMSG_LENGTH];
    bool HiveCallback;
} MSG_DATA;


struct DriverAssist::HiveRootLock
{
    CRITICAL_SECTION lock;
    HiveRootLock() { InitializeCriticalSection(&lock); }
    ~HiveRootLock() { DeleteCriticalSection(&lock); }

    struct Guard {
        std::shared_ptr<HiveRootLock> root;
        Guard() {}
        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;
        ~Guard() { Reset(); }
        void Acquire(const std::shared_ptr<HiveRootLock>& value) {
            Reset();
            root = value;
            EnterCriticalSection(&root->lock);
        }
        void Reset() {
            if (root) {
                LeaveCriticalSection(&root->lock);
                root.reset();
            }
        }
    };
};


DriverAssist *DriverAssist::m_instance = NULL;

std::map<std::wstring, std::wstring> DriverAssist::m_SidCache;
CRITICAL_SECTION DriverAssist::m_SidCache_CritSec;

//---------------------------------------------------------------------------
// Constructor
//---------------------------------------------------------------------------


DriverAssist::DriverAssist()
{
    m_PortHandle = NULL;
    m_Threads = NULL;
    m_DriverReady = false;
    m_HiveThread = NULL;
    m_HiveReady = FALSE;
    m_HiveStop = CreateEvent(NULL, TRUE, FALSE, NULL);
    m_HiveWake = CreateEvent(NULL, FALSE, FALSE, NULL);
    m_HiveCallbacksDrained = CreateEvent(NULL, TRUE, TRUE, NULL);
    m_HiveCallbacks = 0;
    InitializeCriticalSection(&m_HiveCallbacksLock);
    InitializeCriticalSection(&m_HiveRegistrationLock);
    InitializeCriticalSection(&m_HiveMessagesLock);
    InitializeCriticalSection(&m_HiveRootLocksLock);

	m_last_message_number = 0;

    InitializeCriticalSection(&m_LogMessage_CritSec);
    InitializeCriticalSection(&m_critSecHostInjectedSvcs);
    HistoryPath_Initialize();
}

DriverAssist::~DriverAssist()
{
    if (m_HiveThread)
        CloseHandle(m_HiveThread);
    if (m_HiveStop)
        CloseHandle(m_HiveStop);
    if (m_HiveWake)
        CloseHandle(m_HiveWake);
    if (m_HiveCallbacksDrained)
        CloseHandle(m_HiveCallbacksDrained);
    DeleteCriticalSection(&m_HiveCallbacksLock);
    DeleteCriticalSection(&m_HiveRegistrationLock);
    DeleteCriticalSection(&m_HiveMessagesLock);
    DeleteCriticalSection(&m_HiveRootLocksLock);
	HistoryPath_Shutdown();
	DeleteCriticalSection(&m_LogMessage_CritSec);
	DeleteCriticalSection(&m_critSecHostInjectedSvcs);
}


//---------------------------------------------------------------------------
// Initialize
//---------------------------------------------------------------------------


bool DriverAssist::Initialize()
{
    m_instance = new DriverAssist();
    ULONG tid;
    HANDLE hThread;

    if (!m_instance) {
        return false;
    }
    if (!m_instance->m_HiveStop || !m_instance->m_HiveWake ||
            !m_instance->m_HiveCallbacksDrained)
        return false;

    if (!m_instance->InjectLow_Init()) {
        return false;
    }
    if (!m_instance->InitializePortAndThreads()) {
        return false;
    }

    m_instance->m_HiveThread = CreateThread(NULL, 0,
        HiveWorkerStub, m_instance, 0, &tid);
    if (!m_instance->m_HiveThread)
        return false;

    hThread = CreateThread(NULL, 0,
        (LPTHREAD_START_ROUTINE)StartDriverAsync, m_instance, 0, &tid);
	CloseHandle(hThread);

    return true;
}


//---------------------------------------------------------------------------
// InitializePortAndThreads
//---------------------------------------------------------------------------


bool DriverAssist::InitializePortAndThreads()
{
    NTSTATUS status;
    UNICODE_STRING objname;
    OBJECT_ATTRIBUTES objattrs;
    WCHAR PortName[64];
    PSECURITY_DESCRIPTOR sd;
    ULONG i, n;

    InitSIDs();

    //
    // create a security descriptor with a limited DACL
    // owner:system, group:system, dacl(allow;generic_all;system)
    //

    if (! ConvertStringSecurityDescriptorToSecurityDescriptor(
            L"O:SYG:SYD:(A;;GA;;;SY)", SDDL_REVISION_1, &sd, NULL)) {
        LogEvent(MSG_9234, 0x9244, GetLastError());
        return false;
    }

    //
    // create LPC port which the driver will use to send us messages
    // the port must have a name, or LpcRequestPort in SbieDrv will fail
    //

    wsprintf(PortName, L"%s-internal-%d",
             SbieDll_PortName(), GetTickCount());
    RtlInitUnicodeString(&objname, PortName);

    InitializeObjectAttributes(
        &objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, sd);

    status = NtCreatePort(
        (HANDLE *)&m_PortHandle, &objattrs, 0, MAX_PORTMSG_LENGTH, NULL);

    if (! NT_SUCCESS(status)) {
        LogEvent(MSG_9234, 0x9254, status);
        return false;
    }

    LocalFree(sd);

    //
    // make sure threads on other CPUs will see the port
    //

    InterlockedExchangePointer(&m_PortHandle, m_PortHandle);

    //
    // create the worker threads
    //

    n = (NUMBER_OF_THREADS) * sizeof(HANDLE);
    m_Threads = (HANDLE *)HeapAlloc(GetProcessHeap(), 0, n);
    if (! m_Threads) {
        LogEvent(MSG_9234, 0x9251, GetLastError());
        return false;
    }
    memzero(m_Threads, n);

    for (i = 0; i < NUMBER_OF_THREADS; ++i) {

        m_Threads[i] = CreateThread(
            NULL, 0, (LPTHREAD_START_ROUTINE)ThreadStub, this, 0, &n);
        if (! m_Threads[i]) {
            LogEvent(MSG_9234, 0x9253, GetLastError());
            return false;
        }
    }

    return true;
}


//---------------------------------------------------------------------------
// Shutdown
//---------------------------------------------------------------------------


void DriverAssist::Shutdown()
{
    if (m_instance) {

        m_instance->ShutdownPortAndThreads();

        delete m_instance;
        m_instance = NULL;
    }
}


//---------------------------------------------------------------------------
// ShutdownPortAndThreads
//---------------------------------------------------------------------------


void DriverAssist::ShutdownPortAndThreads()
{
    ULONG i;

    HANDLE PortHandle = InterlockedExchangePointer(&m_PortHandle, NULL);

    // Release cleanup guards and interrupt mounted workers' readiness waits.
    SetEvent(m_HiveStop);

    if (PortHandle) {

        UCHAR space[MAX_PORTMSG_LENGTH];

        for (i = 0; i < NUMBER_OF_THREADS; ++i) {
            PORT_MESSAGE *msg = (PORT_MESSAGE *)space;
            memzero(msg, MAX_PORTMSG_LENGTH);
            msg->u1.s1.TotalLength = (USHORT)sizeof(PORT_MESSAGE);
            if (NtRequestPort(PortHandle, msg) != 0)
                break; // Timed receivers also observe shutdown without a wake.
        }
    }

    if (m_Threads) {

        // A receiver may be publishing a hive notification under the queue
        // lock. Forced termination could strand both the lock and its worker.
        WaitForMultipleObjects(NUMBER_OF_THREADS, m_Threads, TRUE, INFINITE);
    }

    // Receivers can no longer admit callbacks. Drain before destroying state.
    WaitForSingleObject(m_HiveCallbacksDrained, INFINITE);
    // The final callback signals while holding this lock. Let it leave before
    // destruction, since the event alone does not join that last lock access.
    EnterCriticalSection(&m_HiveCallbacksLock);
    LeaveCriticalSection(&m_HiveCallbacksLock);

    // Hive callbacks no longer outlive HistoryPath or MountManager state.
    // Never terminate a worker while it owns a driver root reservation.
    if (m_HiveThread) {
        SetEvent(m_HiveStop);
        WaitForSingleObject(m_HiveThread, INFINITE);
    }

    if (PortHandle)
        NtClose(PortHandle);

    CleanUpSIDs();
}


//---------------------------------------------------------------------------
// ThreadStub
//---------------------------------------------------------------------------


void DriverAssist::ThreadStub(void *parm)
{
    ((DriverAssist *)parm)->Thread();
}


//---------------------------------------------------------------------------
// Thread
//---------------------------------------------------------------------------

void DriverAssist::MsgWorkerThread(void *MyMsg)
{
    PORT_MESSAGE *msg = (PORT_MESSAGE *)MyMsg;
    //Null pointer checked by caller
    if (msg->u2.s2.Type != LPC_DATAGRAM) {
        return;
    }
    ULONG data_len = msg->u1.s1.DataLength;
    if (data_len < sizeof(ULONG)) {
        return;
    }
    data_len -= sizeof(ULONG);

    ULONG *data_ptr = (ULONG *)((UCHAR *)msg + sizeof(PORT_MESSAGE));
    ULONG msgid = *data_ptr;
    ++data_ptr;

    if (msgid == SVC_LOOKUP_SID) {

        LookupSid(data_ptr);

    }
    else if (msgid == SVC_INJECT_PROCESS) {

        InjectLow(data_ptr);

    }
    else if (msgid == SVC_CANCEL_PROCESS) {

        CancelProcess(data_ptr);

    }
    else if (msgid == SVC_MOUNTED_HIVE && data_len >= sizeof(SVC_REGHIVE_MSG)) {

        HiveMounted(data_ptr);

    }
    else if (msgid == SVC_UNMOUNT_HIVE) {

        UnmountHive(data_ptr);

    }
    else if (msgid == SVC_LOG_MESSAGE) {

        LogMessage(data_ptr);

    }
    else if (msgid == SVC_CONFIG_UPDATED) {

        //
        // In case the ini was edited externally, i.e. by notepad.exe 
        // we update the ini cache each time the driver reloads the ini file.
        // 
        // In newer builds the driver tells us which process issued the reload
        // if we did it we don't need to purge the cached ini data
        //

        if(data_len < sizeof(ULONG) || *(ULONG*)data_ptr != GetCurrentProcessId())
            SbieIniServer::NotifyConfigReloaded();

        SbieDll_InjectLow_InitSyscalls(TRUE);

        RestartHostInjectedSvcs();
    }
}

DWORD DriverAssist::MsgWorkerThreadStub(void *MyMsg)
{
    if (!MyMsg) {
        return -1;
    }

    MSG_DATA* MsgData = (MSG_DATA*)MyMsg;
    DriverAssist* context = (DriverAssist*)MsgData->ClassContext;
    bool hiveCallback = MsgData->HiveCallback;
    context->MsgWorkerThread(&MsgData->msg[0]);
    //Memory allocated in parent thread
    VirtualFree(MyMsg, 0, MEM_RELEASE);
    if (hiveCallback)
        context->FinishHiveCallback();

    return NO_ERROR;
}

void DriverAssist::FinishHiveCallback()
{
    EnterCriticalSection(&m_HiveCallbacksLock);
    if (--m_HiveCallbacks == 0)
        SetEvent(m_HiveCallbacksDrained);
    LeaveCriticalSection(&m_HiveCallbacksLock);
}

void DriverAssist::Thread()
{
    NTSTATUS status;
	HANDLE hThread;
    DWORD threadId;
    MSG_DATA *MsgData;

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    while (1) {

        MsgData = (MSG_DATA*)VirtualAlloc(0, sizeof(MSG_DATA), MEM_COMMIT, PAGE_READWRITE);
        if (!MsgData) {
            break;  // out of memory
        }

        LARGE_INTEGER timeout;
        timeout.QuadPart = -10000000LL; // One second if a shutdown wake is lost.
        status = NtReplyWaitReceivePortEx(m_PortHandle, NULL, NULL,
            (PORT_MESSAGE *)MsgData->msg, &timeout);

        if (!m_PortHandle) {    // service is shutting down
            VirtualFree(MsgData, 0, MEM_RELEASE);
            break;
        }

        if (status == STATUS_TIMEOUT) {
            VirtualFree(MsgData, 0, MEM_RELEASE);
            continue;
        }

        PORT_MESSAGE* portMsg = (PORT_MESSAGE*)MsgData->msg;
        MsgData->HiveCallback = false;
        if (status == 0 && portMsg->u2.s2.Type == LPC_DATAGRAM &&
                portMsg->u1.s1.DataLength >= sizeof(ULONG) + sizeof(SVC_REGHIVE_MSG)) {
            ULONG* data = (ULONG*)(MsgData->msg + sizeof(PORT_MESSAGE));
            if (*data == SVC_MOUNTED_HIVE) {
                // Admission is independent of path capture and root waits.
                EnterCriticalSection(&m_HiveCallbacksLock);
                if (m_HiveCallbacks++ == 0)
                    ResetEvent(m_HiveCallbacksDrained);
                LeaveCriticalSection(&m_HiveCallbacksLock);
                MsgData->HiveCallback = true;
            }
            if (*data == SVC_UNMOUNT_HIVE) {
                SVC_REGHIVE_MSG message;
                memcpy(&message, data + 1, sizeof(message));
                EnterCriticalSection(&m_HiveMessagesLock);
                m_HiveMessages.push_back(message);
                LeaveCriticalSection(&m_HiveMessagesLock);
                SetEvent(m_HiveWake);
                VirtualFree(MsgData, 0, MEM_RELEASE);
                continue;
            }
        }

        MsgData->ClassContext = this;
		hThread = CreateThread(NULL, 0, MsgWorkerThreadStub, (void *)MsgData, 0, &threadId);
		if (hThread)
			CloseHandle(hThread);
		else {
            bool hiveCallback = MsgData->HiveCallback;
			VirtualFree(MsgData, 0, MEM_RELEASE);
            if (hiveCallback)
                FinishHiveCallback();
        }
    }
}


//---------------------------------------------------------------------------
// InitializeSidCache
//---------------------------------------------------------------------------


void DriverAssist::InitializeSidCache()
{
    InitializeCriticalSection(&m_SidCache_CritSec);
}


//---------------------------------------------------------------------------
// DestroySidCache
//---------------------------------------------------------------------------


void DriverAssist::DestroySidCache()
{
    DeleteCriticalSection(&m_SidCache_CritSec);
}


//---------------------------------------------------------------------------
// LookupSidCached
//---------------------------------------------------------------------------


bool DriverAssist::LookupSidCached(const PSID pSid, WCHAR* UserName, ULONG* UserNameLen)
{
    bool ok = false;
    WCHAR domain[256];
    ULONG domain_len = sizeof(domain) / sizeof(WCHAR) - 4;
    SID_NAME_USE use;

    LPWSTR pStr;
    if (!ConvertSidToStringSid(pSid, &pStr))
        return false;


    EnterCriticalSection(&m_SidCache_CritSec);

    auto I = m_SidCache.find(pStr);
    if (I != m_SidCache.end())
    {
        wcscpy_s(UserName, *UserNameLen, I->second.c_str());
        *UserNameLen = I->second.length();
        ok = true;
    }
    
    LeaveCriticalSection(&m_SidCache_CritSec);


    if (!ok) {

        ok = LookupAccountSid(NULL, pSid, UserName, UserNameLen, domain, &domain_len, &use);

        if (ok) {

            EnterCriticalSection(&m_SidCache_CritSec);

            m_SidCache[pStr] = UserName;

            LeaveCriticalSection(&m_SidCache_CritSec);
        }
    }


    LocalFree(pStr);

    return ok;
}


//---------------------------------------------------------------------------
// LookupSid
//---------------------------------------------------------------------------


void DriverAssist::LookupSid(void *_msg)
{
    SVC_LOOKUP_SID_MSG *msg = (SVC_LOOKUP_SID_MSG *)_msg;

    PSID pSid;
    BOOL b = ConvertStringSidToSid(msg->sid_string, &pSid);
    if (! b) {
        SbieApi_LogEx(msg->session_id, 2209, L"[11 / %d]", GetLastError());
        return;
    }

    WCHAR username[256];
    ULONG username_len = sizeof(username) / sizeof(WCHAR) - 4;
    //WCHAR domain[256];
    //ULONG domain_len = sizeof(domain) / sizeof(WCHAR) - 4;
    //SID_NAME_USE use;

    username[0] = L'\0';

    //b = LookupAccountSid(
    //    NULL, pSid, username, &username_len, domain, &domain_len, &use);
    b = LookupSidCached(pSid, username, &username_len);

    if ((! b) && GetLastError() == ERROR_NONE_MAPPED) {

        username_len = sizeof(username) / sizeof(WCHAR) - 4;
        username[0] = L'\0';
        LookupSid2(msg->sid_string, username, username_len);
        if (username[0])
            b = TRUE;
        else
            SetLastError(ERROR_NONE_MAPPED);
    }

    if ((! b) || (! username[0])) {
        //SbieApi_LogEx(msg->session_id, 2209, L": %S [22 / %d]", msg->sid_string, GetLastError());
        wcscpy(username, L"*?*?*?*");
    }

    LocalFree(pSid);

    username[sizeof(username) / sizeof(WCHAR) - 4] = L'\0';

    LONG rc = SbieApi_SetUserName(msg->sid_string, username);
    if (rc != 0)
        SbieApi_LogEx(msg->session_id, 2209, L"[33 / %08X]", rc);
}


//---------------------------------------------------------------------------
// LookupSid2
//---------------------------------------------------------------------------


void DriverAssist::LookupSid2(
    const WCHAR *SidString, WCHAR *UserName, ULONG UserNameLen)
{
    WCHAR *KeyPath = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 1024);
    if (! KeyPath)
        return;
    wcscpy(KeyPath, SidString);
    wcscat(KeyPath,
                L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer");

    HKEY hKey;
    LONG rc = RegOpenKeyEx(HKEY_USERS, KeyPath, 0, KEY_READ, &hKey);
    if (rc == 0) {

        ULONG type, len = UserNameLen;
        rc = RegQueryValueEx(hKey, L"Logon User Name", NULL,
                             &type, (LPBYTE)UserName, &len);
        if (rc != 0 || type != REG_SZ)
            UserName[0] = L'\0';

        RegCloseKey(hKey);
    }

    HeapFree(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, KeyPath);
}


//---------------------------------------------------------------------------
// CancelProcess
//---------------------------------------------------------------------------


void DriverAssist::CancelProcess(void *_msg)
{
    //
    // cancel process in response to request from driver
    //

    SVC_PROCESS_MSG *msg = (SVC_PROCESS_MSG *)_msg;

    const ULONG _DesiredAccess = PROCESS_TERMINATE
                               | PROCESS_QUERY_INFORMATION;

    HANDLE hProcess = OpenProcess(_DesiredAccess, FALSE, msg->process_id);

    if (hProcess) {

        FILETIME time, time1, time2, time3;
        BOOL ok = GetProcessTimes(hProcess, &time, &time1, &time2, &time3);
        if (ok && *(ULONG64 *)&time.dwLowDateTime == msg->create_time) {

            TerminateProcess(hProcess, 1);
        }

        CloseHandle(hProcess);
    }

    if (msg->reason == 0)
        SbieApi_LogEx(msg->session_id, 2314, msg->process_name);
	else if (msg->reason != -1) // in this case we have SBIE1308 and don't want any other messages
		SbieApi_LogEx(msg->session_id, 2314, L"%S [%d / %d]", msg->process_name, msg->process_id, msg->reason);
}


extern void RestartHostInjectedSvcs();

void DriverAssist::RestartHostInjectedSvcs()
{
    //
    // SbieCtrl issues a refresh on every setting change,
    // resulting in this function getting triggered way to often, 
    // hence we implement a small workaround.
    // The first thread to hit this monitors how many 
    // calls go in and waits until the last one,
    // then it starts the Job.
    //

    static volatile ULONG JobCounter = 0;
    if (InterlockedIncrement(&JobCounter) == 1) {
        do {
            Sleep(250);
        } while (JobCounter > 1);
        EnterCriticalSection(&m_critSecHostInjectedSvcs);
        ::RestartHostInjectedSvcs();
        LeaveCriticalSection(&m_critSecHostInjectedSvcs);
    }
    InterlockedDecrement(&JobCounter);
}


//---------------------------------------------------------------------------
// VolHas8dot3Support
//---------------------------------------------------------------------------

// VolumeFlags bit values (see FILE_FS_PERSISTENT_VOLUME_INFORMATION.VolumeFlags)
#define PERSISTENT_VOLUME_STATE_SHORT_NAME_CREATION_DISABLED 0x00000001		// No 8.3 name creation on this volume

//
// Structure for FSCTL_SET_PERSISTENT_VOLUME_STATE and FSCTL_GET_PERSISTENT_VOLUME_STATE
// The initial version will be 1.0
//
typedef struct _FILE_FS_PERSISTENT_VOLUME_INFORMATION {

    ULONG VolumeFlags;
    ULONG FlagMask;
    ULONG Version;
    ULONG Reserved;

} FILE_FS_PERSISTENT_VOLUME_INFORMATION, *PFILE_FS_PERSISTENT_VOLUME_INFORMATION;

// FltFsControlFile or ZwFsControlFile call # to query persistent volume info (if used in DDK)
// CAN ALSO USE WITH: DeviceIOControl (which is what we will do)
#define FSCTL_QUERY_PERSISTENT_VOLUME_STATE CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 143, METHOD_BUFFERED, FILE_ANY_ACCESS)  // FILE_FS_PERSISTENT_VOLUME_INFORMATION

BOOL VolHas8dot3Support(WCHAR* path)
{
    BOOL is8Dot3 = TRUE;

    HANDLE hFile;
    OBJECT_ATTRIBUTES objattrs;
    UNICODE_STRING uni;
    //NTSTATUS status;
    //IO_STATUS_BLOCK MyIoStatusBlock;

    RtlInitUnicodeString(&uni, path);
    InitializeObjectAttributes(&objattrs, &uni, OBJ_CASE_INSENSITIVE, NULL, NULL);

    //status = NtOpenFile(&hFile, GENERIC_READ, &objattrs, &MyIoStatusBlock, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    //if (NT_SUCCESS(status)) {
    WCHAR device[] = L"\\\\.\\X:";
    device[4] = path[0];
    hFile = CreateFile(device, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, (HANDLE)NULL);
    if (hFile != INVALID_HANDLE_VALUE) {

        FILE_FS_PERSISTENT_VOLUME_INFORMATION inbuf = { 0 };
	    FILE_FS_PERSISTENT_VOLUME_INFORMATION outbuf = { 0 };
	    inbuf.FlagMask = PERSISTENT_VOLUME_STATE_SHORT_NAME_CREATION_DISABLED;
	    inbuf.Version = 1;
        
        //status = NtFsControlFile(hFile, NULL, NULL, NULL, &MyIoStatusBlock, FSCTL_QUERY_PERSISTENT_VOLUME_STATE, &inbuf, sizeof(inbuf), &outbuf, sizeof(outbuf));
        //if(NT_SUCCESS(status)) {
        DWORD BytesReturned;
        if(DeviceIoControl(hFile, FSCTL_QUERY_PERSISTENT_VOLUME_STATE, &inbuf, sizeof(inbuf), &outbuf, sizeof(outbuf), &BytesReturned, 0)){

		    is8Dot3 = (outbuf.VolumeFlags & PERSISTENT_VOLUME_STATE_SHORT_NAME_CREATION_DISABLED) ? FALSE : TRUE;
	    }

        NtClose(hFile);
    }

    return is8Dot3;
}


//---------------------------------------------------------------------------
// HiveMounted
//---------------------------------------------------------------------------


bool DriverAssist::HiveRootLess::operator()(
    const std::wstring& left, const std::wstring& right) const
{
    return _wcsicmp(left.c_str(), right.c_str()) < 0;
}


std::shared_ptr<DriverAssist::HiveRootLock> DriverAssist::GetHiveRootLock(const WCHAR* root)
{
    EnterCriticalSection(&m_HiveRootLocksLock);
    auto& value = m_HiveRootLocks[root];
    if (!value)
        value = std::make_shared<HiveRootLock>();
    auto result = value;
    LeaveCriticalSection(&m_HiveRootLocksLock);
    return result;
}


LONG DriverAssist::CheckHiveBackingPath(const WCHAR* root, const WCHAR* expected)
{
    HKEY hiveList;
    LONG error = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\hivelist", 0, KEY_QUERY_VALUE, &hiveList);
    if (error != ERROR_SUCCESS)
        return STATUS_UNSUCCESSFUL;
    WCHAR backingPath[2048] = {};
    DWORD type = 0, bytes = sizeof(backingPath) - sizeof(WCHAR);
    error = RegQueryValueExW(hiveList, root, NULL, &type, (BYTE*)backingPath, &bytes);
    RegCloseKey(hiveList);
    if (error != ERROR_SUCCESS)
        return STATUS_UNSUCCESSFUL;
    if (type != REG_SZ || bytes % sizeof(WCHAR) || bytes < sizeof(WCHAR))
        return STATUS_OBJECT_NAME_COLLISION;
    backingPath[bytes / sizeof(WCHAR)] = L'\0';
    // Allow zero padding, but reject data after an embedded terminator.
    for (size_t i = wcslen(backingPath); i < bytes / sizeof(WCHAR); ++i) {
        if (backingPath[i] != L'\0')
            return STATUS_OBJECT_NAME_COLLISION;
    }
    if (_wcsicmp(backingPath, expected) != 0)
        return STATUS_OBJECT_NAME_COLLISION;
    return 0;
}


// PipeServer can terminate its workers during teardown. Close admission and
// drain the single synchronous request before it can destroy the caller stack.
static volatile LONG UntrackedUnloadStopping = 0;
static volatile LONG UntrackedUnloadActive = 0;

struct UntrackedUnloadRequest {
    HANDLE caller;
    const WCHAR* box;
    const WCHAR* root;
    const WCHAR* fileRoot;
};

void DriverAssist::DrainUntrackedHiveUnload()
{
    InterlockedExchange(&UntrackedUnloadStopping, 1);
    while (InterlockedCompareExchange(&UntrackedUnloadActive, 0, 0))
        Sleep(10);
}

ULONG DriverAssist::UnloadUntrackedHive(HANDLE caller, const WCHAR* box, const WCHAR* root, const WCHAR* fileRoot)
{
    if (InterlockedCompareExchange(&UntrackedUnloadActive, 1, 0))
        return ERROR_BUSY;
    DWORD result = ERROR_NOT_READY;
    if (!InterlockedCompareExchange(&UntrackedUnloadStopping, 0, 0)) {
        UntrackedUnloadRequest request = { caller, box, root, fileRoot };
        // A separate thread also bounds the driver's ownership lifetime
        // if the release call fails. Never reuse a pipe thread as owner.
        HANDLE worker = CreateThread(NULL, 0, UnloadUntrackedHiveWorker, &request, 0, NULL);
        if (worker) {
            if (WaitForSingleObject(worker, INFINITE) == WAIT_OBJECT_0)
                GetExitCodeThread(worker, &result);
            CloseHandle(worker);
        }
    }
    InterlockedExchange(&UntrackedUnloadActive, 0);
    return result;
}

DWORD WINAPI DriverAssist::UnloadUntrackedHiveWorker(void* param)
{
    const UntrackedUnloadRequest& request = *(const UntrackedUnloadRequest*)param;
    HANDLE caller = request.caller;
    const WCHAR* box = request.box;
    const WCHAR* root = request.root;
    const WCHAR* fileRoot = request.fileRoot;
    DriverAssist* self = m_instance;
    if (!self || !self->m_DriverReady || !InterlockedCompareExchange(&self->m_HiveReady, 0, 0) ||
            WaitForSingleObject(self->m_HiveStop, 0) != WAIT_TIMEOUT)
        return ERROR_NOT_READY;

    HiveRootLock::Guard guard;
    auto lock = self->GetHiveRootLock(root);
    if (!TryEnterCriticalSection(&lock->lock))
        return ERROR_BUSY;
    guard.root = lock;

    WCHAR fileRootNow[2048] = {};
    WCHAR rootNow[MAX_REG_ROOT_LEN] = {};
    UNICODE_STRING64 file = { 0, sizeof(fileRootNow), (ULONG64)(ULONG_PTR)fileRootNow };
    UNICODE_STRING64 key = { 0, sizeof(rootNow), (ULONG64)(ULONG_PTR)rootNow };
    ULONG flags = 0;
    if (SbieApi_Call(API_CLAIM_UNTRACKED_HIVE, 5, (ULONG_PTR)box, (ULONG_PTR)&file,
            (ULONG_PTR)&key, (ULONG_PTR)&flags, (ULONG_PTR)caller) != 0)
        return ERROR_BUSY;

    struct ReleaseClaim {
        ~ReleaseClaim() { SbieApi_Call(API_RELEASE_UNTRACKED_HIVE, 0); }
    } release;
    if (flags || !key.Length || !file.Length || _wcsicmp(root, rootNow) ||
            _wcsicmp(fileRoot, fileRootNow) || wcslen(fileRootNow) + _countof(L"\\RegHive") > _countof(fileRootNow))
        return ERROR_INVALID_DATA;

    // Never apply, discard or manufacture history registrations for an
    // untracked hive. A pending publication makes the operation ambiguous.
    bool pending = false;
    EnterCriticalSection(&self->m_HiveRegistrationLock);
    for (const auto& entry : self->m_HiveRegistrations) {
        if (!_wcsicmp(entry.regRoot.c_str(), rootNow)) {
            pending = true;
            break;
        }
    }
    LeaveCriticalSection(&self->m_HiveRegistrationLock);
    if (pending || WaitForSingleObject(caller, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(self->m_HiveStop, 0) != WAIT_TIMEOUT)
        return ERROR_BUSY;

    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    RtlInitUnicodeString(&name, rootNow);
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (wcscat_s(fileRootNow, L"\\RegHive") || CheckHiveBackingPath(rootNow, fileRootNow) != 0)
        return ERROR_INVALID_DATA;
    // One ordinary attempt only. Do not force-close handles or reuse the
    // tracked recovery worker's history and container finalization.
    return NtUnloadKey(&attributes) == 0 ? ERROR_SUCCESS : ERROR_BUSY;
}

bool DriverAssist::ApplyHiveRegistrations(const WCHAR* root, bool allowRetry)
{
    // Caller owns the root guard. Taking this gate after CLAIM (or before
    // legacy history preparation) also waits for capture to finish publishing.
    std::vector<HiveRegistration> registrations;
    EnterCriticalSection(&m_HiveRegistrationLock);
    for (auto it = m_HiveRegistrations.begin(); it != m_HiveRegistrations.end();) {
        if (_wcsicmp(it->regRoot.c_str(), root) == 0) {
            registrations.push_back(std::move(*it));
            it = m_HiveRegistrations.erase(it);
        }
        else
            ++it;
    }
    LeaveCriticalSection(&m_HiveRegistrationLock);

    // Only the root guard holder may requeue an inconclusive validation.
    // A delayed producer holds no copy to restore after cleanup.
    bool complete = true;
    for (HiveRegistration& registration : registrations) {
        UNICODE_STRING rootName;
        OBJECT_ATTRIBUTES attributes;
        HANDLE key;
        RtlInitUnicodeString(&rootName, registration.regRoot.c_str());
        InitializeObjectAttributes(&attributes, &rootName,
            OBJ_CASE_INSENSITIVE, NULL, NULL);
        LONG rc = NtOpenKey(&key, KEY_READ, &attributes);
        if (rc == 0) {
            std::wstring hivePath = registration.fileRoot + L"\\RegHive";
            rc = CheckHiveBackingPath(registration.regRoot.c_str(), hivePath.c_str());
            if (rc == 0) {
                HistoryPath_Remember(registration.fileRoot.c_str(), registration.regRoot.c_str());
                MountManager::GetInstance()->LockBoxRoot(
                    registration.regRoot.c_str(), registration.session_id);
            }
            NtClose(key);
        }
        if (rc == 0 || rc == STATUS_OBJECT_NAME_NOT_FOUND ||
                rc == STATUS_OBJECT_PATH_NOT_FOUND || rc == STATUS_OBJECT_NAME_COLLISION)
            continue;

        if (!registration.retry)
            SbieApi_LogEx(registration.session_id, 2208, L"[%08X] %S", rc, root);
        if (allowRetry) {
            registration.retry = true;
            EnterCriticalSection(&m_HiveRegistrationLock);
            m_HiveRegistrations.push_back(std::move(registration));
            LeaveCriticalSection(&m_HiveRegistrationLock);
            complete = false;
        }
    }
    return complete;
}


void DriverAssist::HiveMounted(void *_msg)
{
    SVC_REGHIVE_MSG *msg = (SVC_REGHIVE_MSG *)_msg;

	ULONG errlvl = 0;
    WCHAR* file_root_path = NULL;
    WCHAR* reg_root_path = NULL;

    ULONG file_len = 0;
    ULONG reg_len = 0;
    HiveRootLock::Guard rootGuard;
    HiveRegistration registration;
    // Keep successful PID capture and owned publication indivisible to the
    // cleanup barrier. No root waits or registry/history I/O under this gate.
    EnterCriticalSection(&m_HiveRegistrationLock);
    bool publicationLocked = true;
    if (!NT_SUCCESS(SbieApi_QueryProcessPath((HANDLE)msg->process_id, NULL, NULL, NULL, &file_len, &reg_len, NULL))) {
        errlvl = 0x12;
        goto finish;
    }
    file_root_path = (WCHAR*)HeapAlloc(GetProcessHeap(), 0, file_len + 16);
    reg_root_path = (WCHAR*)HeapAlloc(GetProcessHeap(), 0, reg_len + 16);
    if (!file_root_path || !reg_root_path) {
        errlvl = 0x13;
        goto finish;
    }
    if (!NT_SUCCESS(SbieApi_QueryProcessPath((HANDLE)msg->process_id, file_root_path, reg_root_path, NULL, &file_len, &reg_len, NULL))) {
        errlvl = 0x14;
        goto finish;
    }

    registration.fileRoot = file_root_path;
    registration.regRoot = reg_root_path;
    registration.session_id = msg->session_id;
    m_HiveRegistrations.push_back(std::move(registration));
    LeaveCriticalSection(&m_HiveRegistrationLock);
    publicationLocked = false;

    // Capture above is PID-dependent; waits below use only the captured paths.
    while (!InterlockedCompareExchange(&m_HiveReady, 0, 0)) {
        if (WaitForSingleObject(m_HiveStop, 100) != WAIT_TIMEOUT)
            goto finish;
    }
    rootGuard.Acquire(GetHiveRootLock(reg_root_path));
    if (WaitForSingleObject(m_HiveStop, 0) == WAIT_OBJECT_0)
        goto finish;
    ApplyHiveRegistrations(reg_root_path);
    rootGuard.Reset();

    //
    // check if the box is located on a volume without 8.3 naming
    // as this may cause issues with old installers
    //

    if (SbieApi_QueryConfBool(msg->boxname, L"EnableVerboseChecks", FALSE)) {

        if (SbieDll_TranslateNtToDosPath(reg_root_path)) { // wcslen(reg_root_path) > 22 &&

            if (!VolHas8dot3Support(reg_root_path)) {

                SbieApi_LogEx(msg->session_id, 2227, L"%S (%S)", msg->boxname, reg_root_path);
            }
        }
    }

    //
    // finish
    //

finish:
    if (publicationLocked)
        LeaveCriticalSection(&m_HiveRegistrationLock);
    if (file_root_path) 
        HeapFree(GetProcessHeap(), 0, file_root_path);
    if (reg_root_path) 
        HeapFree(GetProcessHeap(), 0, reg_root_path);
}


//---------------------------------------------------------------------------
// UnmountHive
//---------------------------------------------------------------------------


DWORD DriverAssist::HiveWorkerStub(void *parm)
{
    ((DriverAssist*)parm)->HiveWorker();
    return 0;
}


void DriverAssist::SetHiveRecoveryReady()
{
    if (m_instance) {
        InterlockedExchange(&m_instance->m_HiveReady, TRUE);
        SetEvent(m_instance->m_HiveWake);
    }
}


// NtQueryOpenSubKeysEx returns native-width PID/key pairs for this hive.
// Only consume the PIDs; key name pointers are not needed for diagnostics.
ULONG DriverAssist::QueryHiveOwners(const WCHAR* root, const WCHAR* hivePath, ULONG* pids, ULONG limit)
{
    struct KeyPid {
        HANDLE processId;
        UNICODE_STRING keyName;
    };
    struct OpenKeys {
        ULONG count;
        KeyPid entries[1];
    };
    typedef NTSTATUS (NTAPI *QueryOpenKeys)(POBJECT_ATTRIBUTES, ULONG, PVOID, PULONG);
    QueryOpenKeys query = (QueryOpenKeys)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryOpenSubKeysEx");
    if (!query || CheckHiveBackingPath(root, hivePath) != 0)
        return 0;

    // One bounded snapshot. Do not retry the query or open the hive ourselves.
    const ULONG capacity = 1024 * 1024;
    OpenKeys* keys = (OpenKeys*)VirtualAlloc(NULL, capacity, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!keys)
        return 0;

    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    RtlInitUnicodeString(&name, root);
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    ULONG count = 0;
    ULONG bytes = 0;
    if (query(&attributes, capacity, keys, &bytes) == 0 &&
            bytes <= capacity && bytes >= offsetof(OpenKeys, entries) &&
            keys->count <= (bytes - offsetof(OpenKeys, entries)) / sizeof(KeyPid)) {
        for (ULONG i = 0; i < keys->count && count < limit; ++i) {
            ULONG_PTR id = (ULONG_PTR)keys->entries[i].processId;
            if (!id || id > MAXDWORD)
                continue;
            DWORD pid = (DWORD)id;
            ULONG j = 0;
            while (j < count && pids[j] != pid)
                ++j;
            if (j == count)
                pids[count++] = pid;
        }
    }
    VirtualFree(keys, 0, MEM_RELEASE);
    return count && CheckHiveBackingPath(root, hivePath) == 0 ? count : 0;
}


static void AppendHiveOwners(const API_HIVE_RECOVERY_INFO& info, std::wstring& text)
{
    FILETIME snapshot;
    GetSystemTimeAsFileTime(&snapshot);
    ULONG pids[32];
    ULONG count = DriverAssist::QueryHiveOwners(info.root, info.hive_path, pids, _countof(pids));
    ULONG i;
    for (i = 0; i < count; ++i) {
        DWORD pid = pids[i];
        WCHAR image[MAX_PATH] = {};
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (process) {
            FILETIME created, exited, kernel, user;
            // A process created after the snapshot may have reused the PID.
            if (GetProcessTimes(process, &created, &exited, &kernel, &user) &&
                    CompareFileTime(&created, &snapshot) <= 0) {
                DWORD len = GetProcessImageFileNameW(process, image, _countof(image));
                if (!len || len >= _countof(image))
                    image[0] = 0;
            }
            CloseHandle(process);
        }
        const WCHAR* base = wcsrchr(image, L'\\');
        base = base ? base + 1 : image;
        WCHAR token[MAX_PATH + 40];
        if (*base)
            swprintf_s(token, L"%s (PID %lu)", base, pid);
        else
            swprintf_s(token, L"PID %lu", pid);
        const WCHAR* prefix = i ? L", " : L" [Open handles: ";
        const size_t required = text.size() + wcslen(prefix) + 1; // Closing bracket
        if (required + wcslen(token) > API_LOG_MESSAGE_MAX_LEN / sizeof(WCHAR)) {
            swprintf_s(token, L"PID %lu", pid);
            if (required + wcslen(token) > API_LOG_MESSAGE_MAX_LEN / sizeof(WCHAR))
                break;
        }
        text += prefix;
        text += token;
    }
    if (i)
        text += L"]";
}


static void LogHiveUnloadFailure(const API_HIVE_RECOVERY_INFO& info)
{
    WCHAR status[16];
    swprintf_s(status, L"[%08X] ", (ULONG)info.result);
    std::wstring text(status);
    text += info.root;
    if (info.recovery == HIVE_RECOVERY_EXHAUSTED)
        AppendHiveOwners(info, text);
    SbieApi_LogMsgEx(info.session_id, 2208, text.c_str(), (USHORT)(text.size() * sizeof(WCHAR)));
}


void DriverAssist::HiveWorker()
{
    HANDLE events[] = { m_HiveStop, m_HiveWake };
    int recoverySupported = -1;
    struct PendingCompletion {
        HiveRootLock::Guard guard;
        __declspec(align(8)) API_HIVE_RECOVERY_INFO claim;
        DWORD lastAttempt;
        bool logUnloadFailure;
    };
    // Guards are thread-affine. Destroy them here, including on worker exit.
    std::map<std::wstring, std::unique_ptr<PendingCompletion>, HiveRootLess> pending;
    __declspec(align(8)) API_HIVE_RECOVERY_INFO info = {};
    info.version = HIVE_RECOVERY_VERSION;
    while (WaitForMultipleObjects(2, events, FALSE, 1000) != WAIT_OBJECT_0) {
        for (auto it = pending.begin(); it != pending.end();) {
            PendingCompletion& entry = *it->second;
            if (GetTickCount() - entry.lastAttempt < 1000UL) {
                ++it;
                continue;
            }
            // Replay only the acknowledgement, never unload or finalization.
            LONG rc = SbieApi_Call(API_HIVE_RECOVERY, 3,
                (ULONG_PTR)HIVE_RECOVERY_COMPLETE, &entry.claim, (ULONG_PTR)sizeof(entry.claim));
            if (rc == 0) {
                entry.guard.Reset();
                if (entry.logUnloadFailure)
                    LogHiveUnloadFailure(entry.claim);
                it = pending.erase(it);
            }
            else {
                entry.lastAttempt = GetTickCount();
                ++it;
            }
        }

        // Readiness can be revoked after startup. It gates new work, never
        // completion of an already-owned root reservation.
        if (!m_DriverReady || !InterlockedCompareExchange(&m_HiveReady, 0, 0))
            continue;

        if (recoverySupported < 0) {
            LONG rc = SbieApi_Call(API_HIVE_RECOVERY, 3,
                (ULONG_PTR)HIVE_RECOVERY_INIT, &info, (ULONG_PTR)sizeof(info));
            if (rc == STATUS_INVALID_DEVICE_REQUEST || rc == STATUS_NOT_IMPLEMENTED ||
                    rc == STATUS_REVISION_MISMATCH) {
                // No wire-layout or DLL-export change is required by old drivers.
                recoverySupported = 0;
            }
            else if (rc != 0) {
                SbieApi_LogEx(0, 2208, L"[%08X]", rc);
                continue;
            }
            else
                recoverySupported = 1;
        }

        // Snapshot only root names. Cleanup can consume a registration before
        // this pass obtains its guard, even if the same path is mounted again.
        std::map<std::wstring, bool, HiveRootLess> retries;
        EnterCriticalSection(&m_HiveRegistrationLock);
        for (const HiveRegistration& registration : m_HiveRegistrations) {
            if (registration.retry)
                retries[registration.regRoot] = true;
        }
        LeaveCriticalSection(&m_HiveRegistrationLock);
        for (const auto& retry : retries) {
            if (pending.count(retry.first))
                continue; // The worker could recursively enter its own guard.
            HiveRootLock::Guard guard;
            guard.Acquire(GetHiveRootLock(retry.first.c_str()));
            ApplyHiveRegistrations(retry.first.c_str());
        }

        std::vector<SVC_REGHIVE_MSG> messages;
        EnterCriticalSection(&m_HiveMessagesLock);
        messages.swap(m_HiveMessages);
        LeaveCriticalSection(&m_HiveMessagesLock);
        for (const SVC_REGHIVE_MSG& message : messages) {
            if (WaitForSingleObject(m_HiveStop, 0) == WAIT_OBJECT_0)
                return;
            if (recoverySupported == 0)
                UnmountHive((void*)&message);
        }
        if (!recoverySupported)
            continue;

        // Pending state lives in the driver; missed datagrams do not lose work.
        ULONG64 cursor = 0;
        while (WaitForSingleObject(m_HiveStop, 0) != WAIT_OBJECT_0) {
            info.cookie = cursor;
            LONG rc = SbieApi_Call(API_HIVE_RECOVERY, 3,
                (ULONG_PTR)HIVE_RECOVERY_QUERY, &info, (ULONG_PTR)sizeof(info));
            if (rc == STATUS_OBJECT_NAME_NOT_FOUND)
                break;
            if (rc != 0) {
                SbieApi_LogEx(0, 2208, L"[%08X]", rc);
                break;
            }
            cursor = info.cookie;
            ULONG count = 0;
            rc = SbieApi_EnumProcessEx(info.boxname, FALSE, info.session_id, NULL, &count);
            if (rc != 0 || count != 0)
                continue;

            // Query is non-reserving: an existing child must be detected before
            // we publish busy state that would reject its first hive reference.
            if (pending.count(info.root))
                continue;
            std::unique_ptr<PendingCompletion> entry(new PendingCompletion);
            entry->guard.Acquire(GetHiveRootLock(info.root));
            rc = SbieApi_Call(API_HIVE_RECOVERY, 3,
                (ULONG_PTR)HIVE_RECOVERY_CLAIM, &info, (ULONG_PTR)sizeof(info));
            if (rc == STATUS_OBJECT_NAME_NOT_FOUND)
                continue; // The mount generation or eligibility changed.
            if (rc != 0) {
                SbieApi_LogEx(0, 2208, L"[%08X]", rc);
                break;
            }
            // A captured producer may be paused before its root wait. Apply its
            // owned paths here rather than waiting for that producer to run.
            entry->logUnloadFailure = false;
            if (ApplyHiveRegistrations(info.root))
                entry->logUnloadFailure = RecoverHive(info);
            else
                info.result = STATUS_PENDING;
            rc = SbieApi_Call(API_HIVE_RECOVERY, 3,
                (ULONG_PTR)HIVE_RECOVERY_COMPLETE, &info, (ULONG_PTR)sizeof(info));
            if (rc != 0) {
                SbieApi_LogEx(info.session_id, 2208, L"[%08X] %S", rc, info.root);
                entry->claim = info;
                entry->lastAttempt = GetTickCount();
                pending[info.root] = std::move(entry);
            }
            else if (entry->logUnloadFailure) {
                entry->guard.Reset();
                LogHiveUnloadFailure(info);
            }
        }
    }
}


// Return true only for an unload error whose log needs the driver's
// completion result. An open or backing-path failure is not an unload.
bool DriverAssist::RecoverHive(API_HIVE_RECOVERY_INFO& info)
{
    ULONG processCount = 0;
    LONG query = SbieApi_EnumProcessEx(info.boxname, FALSE, info.session_id,
        NULL, &processCount);
    if (query != 0 || processCount != 0) {
        // Start.exe can exit before its child has acquired a hive reference.
        // Defer without spending an unload-failure retry or touching history.
        info.result = STATUS_PENDING;
        return false;
    }

    bool unloadAttempted = false;
    UNICODE_STRING root;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    RtlInitUnicodeString(&root, info.root);
    InitializeObjectAttributes(&attributes, &root, OBJ_CASE_INSENSITIVE, NULL, NULL);
    LONG rc = NtOpenKey(&key, KEY_READ, &attributes);
    bool hadHive = rc == 0;
    REGISTRY_HISTORY_CAPTURE capture;

    if (rc == STATUS_OBJECT_NAME_NOT_FOUND || rc == STATUS_OBJECT_PATH_NOT_FOUND)
        rc = 0;
    else if (rc == 0) {
        NtClose(key);
        // The driver supplies a previously mounted backing path, not a name
        // prefix or the new path from the launch that reported the collision.
        rc = CheckHiveBackingPath(info.root, info.hive_path);

        if (rc == 0) {
            // Stale/startup cleanup must not manufacture a new close generation
            // or write history through an obsolete drive-letter mapping.
            if (info.recovery != HIVE_RECOVERY_STALE)
                RegistryHistory_Prepare(info.boxname, info.root, capture);
            unloadAttempted = true;
            for (ULONG attempt = 0; attempt < 25; ++attempt) {
                rc = NtUnloadKey(&attributes);
                if (rc == 0)
                    break;
                LONG probe = NtOpenKey(&key, KEY_READ, &attributes);
                if (probe == STATUS_OBJECT_NAME_NOT_FOUND ||
                        probe == STATUS_OBJECT_PATH_NOT_FOUND) {
                    rc = 0;
                    break;
                }
                if (probe == 0)
                    NtClose(key);
                if (WaitForSingleObject(m_HiveStop, 100) == WAIT_OBJECT_0)
                    break;
            }
        }
    }

    if (rc == 0) {
        if (hadHive && info.recovery != HIVE_RECOVERY_STALE) {
            RegistryHistory_Commit(info.boxname, capture);
            FileStateHistory_Capture(info.boxname, info.root);
        }
        MountManager::GetInstance()->ReleaseBoxRoot(info.root, false, info.session_id);
        HistoryPath_Forget(info.root);
    }
    else {
        RegistryHistory_Discard(capture);
        if (!unloadAttempted || rc != STATUS_CANNOT_DELETE)
            SbieApi_LogEx(info.session_id, 2208, L"[%08X] %S", rc, info.root);
    }
    // Keep the root reserved until history/container bookkeeping is finished.
    info.result = rc;
    return unloadAttempted && rc == STATUS_CANNOT_DELETE;
}


void DriverAssist::UnmountHive(void *_msg)
{
    SVC_REGHIVE_MSG *msg = (SVC_REGHIVE_MSG *)_msg;
    ULONG rc, retries;

    //
    // we got a message that specifies the pid of the last process in
    // a box, we're going to wait until that process disappears
    //

    bool ended = false;

    HANDLE hProcess = OpenProcess(SYNCHRONIZE, FALSE, msg->process_id);
    if (hProcess) {

        if (WaitForSingleObject(hProcess, 2 * 1000) == STATUS_SUCCESS) {

            ended = true;
        }

        CloseHandle(hProcess);
    }

    if (! ended) {

        for (retries = 0; retries < 20; ++retries) {

            rc = SbieApi_QueryProcess((HANDLE)(ULONG_PTR)msg->process_id,
                                      NULL, NULL, NULL, NULL);
            if (rc != 0)
                break;

            Sleep(100);
        }
    }

    //
    // it could be that we are invoked because Start.exe terminated, but
    // its spawned child process has not yet asked to mount the registry
    // for it.  I.e.,  the registry use count has dropped to zero, even
    // though another process is going to ask for that registry very soon.
    //
    // to make sure we don't unmount in this case, only to re-mount,
    // we check that the sandbox is empty, before issuing the unmount
    //

    bool ShouldUnmount = false;

    for (retries = 0; retries < 20; ++retries) {

        ULONG count = 0;
        rc = SbieApi_EnumProcessEx(
                            msg->boxname, FALSE, msg->session_id, NULL, &count);
        if (rc == 0 && count == 0) {

            ShouldUnmount = true;
            break;
        }

        Sleep(100);
    }


    //
    // unmount.  on Windows 2000, the process may appear to disappear
    // even before its handles were all closed (in particular, registry
    // handles), which could lead to SBIE2208 being reported.  so we
    // retry the operation
    //

    while (ShouldUnmount) {

        WCHAR root_path[MAX_REG_ROOT_LEN];
        UNICODE_STRING root_uni;
        OBJECT_ATTRIBUTES root_objattrs;
        HANDLE root_key;
        REGISTRY_HISTORY_CAPTURE historyCapture;

        SbieApi_GetUnmountHive(root_path);
        if (! root_path[0])
            break;

        HiveRootLock::Guard rootGuard;
        rootGuard.Acquire(GetHiveRootLock(root_path));
        // Legacy dequeue is destructive. Never leave retries past this close.
        ApplyHiveRegistrations(root_path, false);
        RegistryHistory_Prepare(msg->boxname, root_path, historyCapture);

        RtlInitUnicodeString(&root_uni, root_path);
        InitializeObjectAttributes(&root_objattrs,
            &root_uni, OBJ_CASE_INSENSITIVE, NULL, NULL);

        for (retries = 0; retries < 25; ++retries) {

            rc = NtUnloadKey(&root_objattrs);
            if (rc == 0)
                break;

            Sleep(100);

            NTSTATUS probe = NtOpenKey(&root_key, KEY_READ, &root_objattrs);
            if (probe == STATUS_OBJECT_NAME_NOT_FOUND ||
                probe == STATUS_OBJECT_PATH_NOT_FOUND) {
                rc = 0;
                break;
            }
            if (probe == 0)
                NtClose(root_key);
        }

        if (rc == 0) {

            RegistryHistory_Commit(msg->boxname, historyCapture);
            FileStateHistory_Capture(msg->boxname, root_path);

            //
            // unmount box container if present
            //

            MountManager::GetInstance()->ReleaseBoxRoot(root_path, false, msg->session_id);
            HistoryPath_Forget(root_path);
        }
        else {
            RegistryHistory_Discard(historyCapture);
        }

        if (rc != 0)
            SbieApi_LogEx(msg->session_id, 2208, L"[%08X]", rc);

        break;
    }
}


//---------------------------------------------------------------------------
// SbieLow Injection
//---------------------------------------------------------------------------


#include "DriverAssistStart.cpp"
#include "DriverAssistInject.cpp"
#include "DriverAssistLog.cpp"
