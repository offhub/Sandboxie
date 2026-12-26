#pragma once

#include "../qsbieapi_global.h"
#include <QVariant>

struct QSBIEAPI_EXPORT SNtObject
{
	SNtObject(const std::wstring& Name, HANDLE parent = NULL)
	{
		name = Name;
		RtlInitUnicodeString(&uni, name.c_str());
		InitializeObjectAttributes(&attr, &uni, OBJ_CASE_INSENSITIVE, parent, 0);
	}

	POBJECT_ATTRIBUTES Get() { return &attr; }

	std::wstring name;
	UNICODE_STRING uni;
	OBJECT_ATTRIBUTES attr;

private:
	SNtObject(const SNtObject&) {}
	SNtObject& operator=(const SNtObject&) { return *this; }
};


QSBIEAPI_EXPORT bool NtIo_WaitForFolder(POBJECT_ATTRIBUTES objattrs, int seconds = 10, bool (*cb)(const WCHAR* info, void* param) = NULL, void* param = NULL);

QSBIEAPI_EXPORT BOOLEAN NtIo_FileExists(POBJECT_ATTRIBUTES objattrs);

QSBIEAPI_EXPORT NTSTATUS NtIo_RemoveProblematicAttributes(POBJECT_ATTRIBUTES objattrs);

QSBIEAPI_EXPORT NTSTATUS NtIo_RemoveJunction(POBJECT_ATTRIBUTES objattrs);

QSBIEAPI_EXPORT NTSTATUS NtIo_DeleteFile(SNtObject& ntObject, bool (*cb)(const WCHAR* info, void* param) = NULL, void* param = NULL);

void NtIo_AddProcessOwner(QVariantMap& owners, DWORD id, const FILETIME& snapshot);

struct SNtDeleteFailure
{
	std::wstring relativePath;
	bool queryOwners = false;
	QByteArray fileId;
	QVariantMap owners;
};

bool NtIo_QueryCleanupOwners(const QString& nativeRoot, const QString& relative, QByteArray& fileId, QVariantMap& owners);

NTSTATUS NtIo_DeleteFileEx(SNtObject& ntObject, SNtDeleteFailure* failure, bool (*cb)(const WCHAR* info, void* param), void* param);
QSBIEAPI_EXPORT NTSTATUS NtIo_DeleteFolderRecursively(POBJECT_ATTRIBUTES objattrs, bool (*cb)(const WCHAR* info, void* param) = NULL, void* param = NULL);

QSBIEAPI_EXPORT NTSTATUS NtIo_RenameFile(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs, const WCHAR* DestName);
QSBIEAPI_EXPORT NTSTATUS NtIo_RenameFolder(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs, const WCHAR* DestName);
QSBIEAPI_EXPORT NTSTATUS NtIo_RenameJunction(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs, const WCHAR* DestName);

QSBIEAPI_EXPORT NTSTATUS NtIo_MergeFolder(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs, bool (*cb)(const WCHAR* info, void* param) = NULL, void* param = NULL);

typedef bool (*P_NtIoCopyFilter)(const WCHAR* name, ULONG attributes, ULONG depth, void* param);

QSBIEAPI_EXPORT NTSTATUS NtIo_CopyFolder(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs, bool (*cb)(const WCHAR* info, void* param), void* param);
QSBIEAPI_EXPORT NTSTATUS NtIo_CopyFolderEx(POBJECT_ATTRIBUTES src_objattrs, POBJECT_ATTRIBUTES dest_objattrs,
	bool (*cb)(const WCHAR* info, void* param), void* param, P_NtIoCopyFilter filter, void* filter_param);
