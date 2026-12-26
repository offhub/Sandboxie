/*
 *
 * Copyright (c) 2020, David Xanatos
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "stdafx.h"
#include <QtConcurrent>
#include <QCoreApplication>
#include <limits>
#include "../../QBoxBase/Sandboxie/SandBox.h"
#include "../SbieAPI.h"

#include <ntstatus.h>
#define WIN32_NO_STATUS
typedef long NTSTATUS;

#include <windows.h>
#include "..\..\Sandboxie\common\win32_ntddk.h"
#include "..\..\Sandboxie\core\drv\api_flags.h"

#include "..\..\Sandboxie\common\ini.cpp"

#include "../Helpers/NtIO.h"

static void CSandBox__DeleteSnapshotAsync(const CSbieProgressPtr& pProgress, const QString& BoxPath, const QString& ID);
static void CSandBox__MergeSnapshotAsync(const CSbieProgressPtr& pProgress, const QString& BoxPath, const QString& TargetID, const QString& SourceID, const QPair<const QString, class CSbieAPI*>& params);

//
// Sandboxie's side of a box: what CSandBox hands to its API object. The rest
// of the class, the same for every backend, is in QBoxBase.
//

void CSbieAPI::BoxInitConfig(CSandBox* pBox)
{
	// when loading a sandbox that is not initialized, initialize it
	int cfglvl = pBox->GetNum("ConfigLevel");
	if (cfglvl >= 10)
		return;

	if (cfglvl == 0)
	{
		pBox->SetBool("BlockNetworkFiles", true);

		// recovery
		pBox->AppendText("RecoverFolder", "%Desktop%");
		//pBox->AppendText("RecoverFolder", "%Favorites%"); // obsolete
		pBox->AppendText("RecoverFolder", "%Personal%");
		pBox->AppendText("RecoverFolder", "%{374DE290-123F-4565-9164-39C4925E467B}%"); // %USERPROFILE%\Downloads

		pBox->SetText("BorderColor", "#00FFFF,ttl"); // "#00FFFF,off"
	}

	if (cfglvl < 6)
	{
		// templates L6
		pBox->AppendText("Template", "AutoRecoverIgnore");
		//pBox->AppendText("Template", "Firefox_Phishing_DirectAccess");
		//pBox->AppendText("Template", "Chrome_Phishing_DirectAccess");
		pBox->AppendText("Template", "LingerPrograms");
	}

	if (cfglvl < 7)
	{
		// templates L7
		pBox->AppendText("Template", "BlockPorts");
		//pBox->AppendText("Template", "WindowsFontCache"); // since 5.46.3 open by driver
		pBox->AppendText("Template", "qWave");
	}

	if (cfglvl < 8)
	{
		// templates L8
		pBox->AppendText("Template", "FileCopy");
		pBox->AppendText("Template", "SkipHook");
	}
	
	if (cfglvl < 9)
	{
		// fix the unfortunate typo
		if (pBox->GetTextList("Template", false).contains("FileCppy"))
		{
			pBox->AppendText("Template", "FileCopy");
			pBox->DelValue("Template", "FileCppy");
		}

		pBox->DelValue("Template", "WindowsFontCache");

		// templates L9
		if (pBox->GetBool("DropAdminRights", false) == false) 
		{
			// enable those templates only for non hardened boxes
			pBox->AppendText("Template", "OpenBluetooth");
		}
	}

	if (cfglvl < 10)
	{
		// starting with 5.62.3 OpenProtectedStorage is a template
		if (pBox->GetBool("OpenProtectedStorage")) {
			pBox->DelValue("OpenProtectedStorage");
			pBox->AppendText("Template", "OpenProtectedStorage");
		}
	}

	pBox->SetNum("ConfigLevel", 10);
}

void CSbieAPI::BoxUpdateDetails(CSandBox* pBox)
{
	if (pBox->GetBool("UseRamDisk") || pBox->GetBool("UseFileImage"))
	{
		auto res = ImBoxQuery(pBox->m_RegPath);
		if (res.IsError()) {
			pBox->m_Mount.clear();
			return;
		}
		QVariantMap Info = res.GetValue();
		pBox->m_Mount = Info["DiskRoot"].toString();
	}
	else if(!pBox->m_Mount.isEmpty())
		pBox->m_Mount.clear();
}

void CSbieAPI::BoxOpenBox(CSandBox* pBox)
{
	HANDLE hFile = CreateFileW((LPCWSTR)pBox->m_FilePath.utf16(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
	if (hFile != INVALID_HANDLE_VALUE) 
	{
		WCHAR targetPath[MAX_PATH];
		if(GetFinalPathNameByHandleW(hFile, targetPath, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_NT))
			pBox->m_FileRePath = QString::fromWCharArray(targetPath);
		CloseHandle(hFile);
	}
}

SB_PROGRESS CSbieAPI::BoxCleanBoxFolders(CSandBox* pBox, const QStringList& BoxFolders)
{
	return BoxCleanBoxFoldersEx(pBox, BoxFolders, QString());
}

struct SCleanupBoxContext
{
	QString name;
	QString regRoot;
	QString fileRoot;
};

static void CSandBox__CleanBoxAsync(const CSbieProgressPtr& pProgress, const QStringList& BoxFolders, const QString& RemoveRoot,
	const SCleanupBoxContext& boxContext);

SB_PROGRESS CSbieAPI::BoxCleanBoxFoldersEx(CSandBox* pBox, const QStringList& BoxFolders, const QString& RemoveRoot)
{
	CSbieProgressPtr pProgress = CSbieProgressPtr(new CSbieProgress());
	const SCleanupBoxContext boxContext = { pBox->GetName(), pBox->GetRegRoot(), pBox->GetFileRoot() };
	QtConcurrent::run(CSandBox__CleanBoxAsync, pProgress, BoxFolders, RemoveRoot, boxContext);
	return SB_PROGRESS(OP_ASYNC, pProgress);
}

SB_STATUS CSandBox__DeleteFolder(const CSbieProgressPtr& pProgress, const QString& Folder, bool queryOwners = false)
{
	const QString NativeFolder = QDir::toNativeSeparators(Folder);
	QFileInfo FileInfo(NativeFolder);
	if (!FileInfo.exists() && !FileInfo.isSymLink())
		return SB_OK;

	SNtObject ntObject(L"\\??\\" + NativeFolder.toStdWString());

	if (FileInfo.isDir() && !FileInfo.isSymLink()) {
		pProgress->ShowMessage(CSandBox::tr("Waiting for folder: %1").arg(Folder));
		NtIo_WaitForFolder(&ntObject.attr, 10, [](const WCHAR* info, void* param) {
			return !((CSbieProgress*)param)->IsCanceled();
		}, pProgress.data());
	}

	if (pProgress->IsCanceled())
		return SB_ERR(SB_DeleteError, QVariantList() << Folder, STATUS_CANCELLED);

	pProgress->ShowMessage(CSandBox::tr("Deleting: %1").arg(Folder));

	SNtDeleteFailure failure;
	failure.queryOwners = queryOwners;
	NTSTATUS status = NtIo_DeleteFileEx(ntObject, &failure, [](const WCHAR* info, void* param) {
		CSbieProgress* pProgress = (CSbieProgress*)param;
		pProgress->ShowMessage(CSandBox::tr("Deleting folder: %1").arg(QString::fromWCharArray(info)));
		return !pProgress->IsCanceled(); 
	}, pProgress.data());

	if (!NT_SUCCESS(status)) {
		QString failedPath = NativeFolder;
		if (!failure.relativePath.empty()) {
			if (!failedPath.endsWith('\\'))
				failedPath += '\\';
			failedPath += QString::fromStdWString(failure.relativePath);
		}
		QVariantList args;
		args << failedPath;
		if (!failure.owners.isEmpty() || !failure.fileId.isEmpty())
			args << failure.owners << failure.fileId;
		return SB_ERR(SB_DeleteError, args, status);
	}
	return SB_OK;
}

static void CSandBox__CleanBoxAsync(const CSbieProgressPtr& pProgress, const QStringList& BoxFolders, const QString& RemoveRoot,
	const SCleanupBoxContext& boxContext)
{
	SB_STATUS Status = SB_OK;

	foreach(const QString& Folder, BoxFolders)
	{
		const int attempts = 10;
		for (int i = 0; i < attempts; i++) {
			Status = CSandBox__DeleteFolder(pProgress, Folder, i == attempts - 1);
			if (!Status.IsError() || Status.GetStatus() == STATUS_CANCELLED)
				break;
			
			QThread::sleep(1); // wait a second and retry
		}

		if (Status.IsError())
			break;
	}
	// Carry values, not the box or API object, across asynchronous cleanup.
	if (Status.GetMsgCode() == SB_DeleteError && Status.GetStatus() != STATUS_CANCELLED &&
		!boxContext.fileRoot.isEmpty()) {
		QVariantList args = Status.GetArgs();
		const QByteArray fileId = args.size() == 3 ? args.takeLast().toByteArray() : QByteArray();
		const QString path = args.value(0).toString();
		const QString hive = QDir::toNativeSeparators(boxContext.fileRoot) + "\\RegHive";
		if (path.compare(hive, Qt::CaseInsensitive) == 0 ||
			path.compare(hive + ".LOG", Qt::CaseInsensitive) == 0 ||
			path.compare(hive + ".LOG1", Qt::CaseInsensitive) == 0 ||
			path.compare(hive + ".LOG2", Qt::CaseInsensitive) == 0) {
			if (args.size() == 1)
				args << QVariantMap();
			args << boxContext.name << boxContext.regRoot << boxContext.fileRoot;
		}
		// Keep the existing five-field hive discriminator for the troubleshooting wizard.
		if (!fileId.isEmpty())
			args << QVariantMap{{"box", boxContext.name}, {"root", boxContext.fileRoot},
				{"key", boxContext.regRoot}, {"id", fileId}};
		Status = SB_ERR(SB_DeleteError, args, Status.GetStatus());
	}
	if (!Status.IsError() && !RemoveRoot.isEmpty() &&
		!QDir().rmdir(RemoveRoot) && QFileInfo(RemoveRoot).exists())
		Status = SB_ERR(SB_DeleteError, QVariantList() << RemoveRoot, STATUS_UNSUCCESSFUL);

	pProgress->Finish(Status);
}

SB_STATUS CSandBox__MoveFolder(const QString& SourcePath, const QString& ParentFolder, const QString& TargetName);

QMap<QString, SBoxSnapshot> CSbieAPI::BoxGetSnapshots(CSandBox* pBox, QString* pCurrent, QString* pDefault)
{
	return GetSnapshots(pBox->m_FilePath, pCurrent, pDefault);
}

QMap<QString, SBoxSnapshot> CSbieAPI::GetSnapshots(const QString& FileRoot, QString* pCurrent, QString* pDefault)
{
	QSettings ini(FileRoot + "\\Snapshots.ini", QSettings::IniFormat);

	QMap<QString, SBoxSnapshot> Snapshots;

	foreach(const QString& Snapshot, ini.childGroups())
	{
		if (Snapshot.indexOf("Snapshot_") != 0)
			continue;

		SBoxSnapshot BoxSnapshot;
		BoxSnapshot.ID = Snapshot.mid(9);
		BoxSnapshot.Parent = ini.value(Snapshot + "/Parent").toString();

		BoxSnapshot.NameStr = ini.value(Snapshot + "/Name").toString();
		BoxSnapshot.InfoStr = ini.value(Snapshot + "/Description").toString();
		BoxSnapshot.SnapDate = QDateTime::fromSecsSinceEpoch(ini.value(Snapshot + "/SnapshotDate").toULongLong());

		Snapshots.insert(BoxSnapshot.ID, BoxSnapshot);
	}

	if(pCurrent)
		*pCurrent = ini.value("Current/Snapshot").toString();
	if(pDefault)
		*pDefault = ini.value("Current/Default").toString();

	return Snapshots;
}

void CSbieAPI::BoxSetDefaultSnapshot(CSandBox* pBox, QString Default)
{
	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	ini.setValue("Current/Default", Default);
	ini.sync();
}

QString CSbieAPI::BoxGetDefaultSnapshot(CSandBox* pBox, QString* pCurrent)
{
	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	if(pCurrent)
		*pCurrent = ini.value("Current/Snapshot").toString();

	return ini.value("Current/Default").toString();
}

QStringList CSandBox__BoxSubFolders = QStringList() << "drive" << "user" << "share";

struct SBoxDataFile
{
	SBoxDataFile(QString name, bool required, bool recursive) : Name(name), Required(required), Recursive(recursive) {}
	QString Name;
	bool Required; // fail on fail
	bool Recursive;
};

QList<SBoxDataFile> CSandBox__BoxDataFiles = QList<SBoxDataFile>() 
	<< SBoxDataFile("RegHive", true, false) 
	<< SBoxDataFile("RegPaths.dat", false, false) 
	<< SBoxDataFile("FilePaths.dat", false, true)
	<< SBoxDataFile("RegPaths_v3.dat", false, false)
	<< SBoxDataFile("RegPaths_v3.sbie", false, false)
	<< SBoxDataFile("FilePaths_v3.dat", false, true)
	<< SBoxDataFile("FilePaths_v3.sbie", false, true)
;

bool CSbieAPI::BoxIsInitialized(CSandBox* pBox)
{
	if (pBox->IsEmpty())
		return false;

	foreach(const QString & BoxSubFolder, CSandBox__BoxSubFolders) {
		if (QDir(pBox->m_FilePath + "\\" + BoxSubFolder).exists())
			return true;
	}
	foreach(const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) {
		if (BoxDataFile.Required && QFile::exists(pBox->m_FilePath + "\\" + BoxDataFile.Name))
			return true;
	}
	return false;
}

bool CSbieAPI::BoxHasSnapshots(CSandBox* pBox)
{
	return !pBox->m_FilePath.isEmpty() && QFileInfo(QDir(pBox->m_FilePath).filePath("Snapshots.ini")).isFile();
}

SB_STATUS CSandBox__MoveFolder(const QString& SourcePath, const QString& ParentFolder, const QString& TargetName)
{
	SNtObject src_dir(L"\\??\\" + SourcePath.toStdWString());
	SNtObject dest_dir(L"\\??\\" + ParentFolder.toStdWString());
	NTSTATUS status = NtIo_RenameFolder(&src_dir.attr, &dest_dir.attr, TargetName.toStdWString().c_str());
	if (!NT_SUCCESS(status) && status != STATUS_OBJECT_NAME_NOT_FOUND && status != STATUS_OBJECT_PATH_NOT_FOUND)
		return SB_ERR(SB_FailedMoveDir, QVariantList() <<SourcePath << (ParentFolder + "\\" + TargetName), status);
	return SB_OK;
}

static bool CSandBox__GetSnapshotCopySize(const QString& SourceFolder, quint64& RequiredBytes, quint64& FileCount);
static bool CSandBox__GetSnapshotRestoreSize(const QString& SnapshotFolder, quint64& RequiredBytes, quint64& FileCount);
static bool CSandBox__HasMetadataSpace(const QString& TargetFolder, quint64 RequiredBytes, quint64 FileCount, quint64 ReclaimableBytes = 0);

static bool CSandBox__RestoreDataFiles(const QString& SnapshotFolder, const QString& BoxFolder)
{
	struct SRestore {
		QString Target;
		QString Stage;
		QString Backup;
		bool HasSource = false;
		bool Published = false;
	};
	QList<SRestore> Restores;
	int index = 0;
	foreach (const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) {
		SRestore Restore;
		Restore.Target = BoxFolder + "\\" + BoxDataFile.Name;
		Restore.Stage = Restore.Target + ".restore-stage-" + QString::number(QCoreApplication::applicationPid()) + "-" + QString::number(index);
		Restore.Backup = Restore.Target + ".restore-backup-" + QString::number(QCoreApplication::applicationPid()) + "-" + QString::number(index++);
		Restore.HasSource = !SnapshotFolder.isEmpty() && !BoxDataFile.Recursive && QFile::exists(SnapshotFolder + "\\" + BoxDataFile.Name);
		if (!SnapshotFolder.isEmpty() && BoxDataFile.Required && !Restore.HasSource)
			goto rollback;
		QFile::remove(Restore.Stage);
		QFile::remove(Restore.Backup);
		if (Restore.HasSource && !QFile::copy(SnapshotFolder + "\\" + BoxDataFile.Name, Restore.Stage)) {
			QFile::remove(Restore.Stage);
			goto rollback;
		}
		Restores.append(Restore);
	}

	for (SRestore& Restore : Restores) {
		if (QFile::exists(Restore.Target) && !QFile::rename(Restore.Target, Restore.Backup))
			goto rollback;
	}
	for (SRestore& Restore : Restores) {
		if (Restore.HasSource) {
			if (!QFile::rename(Restore.Stage, Restore.Target))
				goto rollback;
			Restore.Published = true;
		}
	}
	for (const SRestore& Restore : qAsConst(Restores))
		QFile::remove(Restore.Backup);
	return true;

rollback:
	for (SRestore& Restore : Restores) {
		if (Restore.Published && QFile::exists(Restore.Target))
			QFile::remove(Restore.Target);
		if (QFile::exists(Restore.Backup))
			QFile::rename(Restore.Backup, Restore.Target);
		QFile::remove(Restore.Stage);
	}
	return false;
}

SB_PROGRESS CSbieAPI::BoxTakeSnapshot(CSandBox* pBox, const QString& Name)
{
	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	if (this->HasProcesses(pBox->m_Name))
		return SB_ERR(SB_SnapIsRunning);

	if (!pBox->IsInitialized())
		return SB_ERR(SB_SnapIsEmpty);

	QStringList Snapshots = ini.childGroups();

	QString ID;
	for (int i = 1; ; i++)
	{
		ID = QString::number(i);
		if(!Snapshots.contains("Snapshot_" + ID))
			break;
	}

	QString SnapshotFolder = pBox->m_FilePath + "\\snapshot-" + ID;
	quint64 RequiredBytes = 0;
	quint64 FileCount = 0;
	if (!CSandBox__GetSnapshotCopySize(pBox->m_FilePath, RequiredBytes, FileCount)
		|| !CSandBox__HasMetadataSpace(pBox->m_FilePath, RequiredBytes, FileCount + 1))
		return SB_ERR(SB_SnapNoSpace, STATUS_DISK_FULL);

	if (!QDir().mkpath(SnapshotFolder))
		return SB_ERR(SB_SnapMkDirFail);

	bool copied = true;
	foreach(const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) 
	{
		QString SourceFile = pBox->m_FilePath + "\\" + BoxDataFile.Name;
		if (!QFile::exists(SourceFile)) {
			if (BoxDataFile.Required)
				copied = false;
		} else if (!QFile::copy(SourceFile, SnapshotFolder + "\\" + BoxDataFile.Name))
			copied = false;
		if (!copied)
			break;
	}
	if (!copied) {
		foreach(const SBoxDataFile& CleanupFile, CSandBox__BoxDataFiles)
			QFile::remove(SnapshotFolder + "\\" + CleanupFile.Name);
		QDir().rmdir(SnapshotFolder);
		return SB_ERR(SB_SnapCopyDatFail);
	}

	foreach(const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles)
	{
		if (!BoxDataFile.Recursive)
			continue;
		QString SourceFile = pBox->m_FilePath + "\\" + BoxDataFile.Name;
		if (QFile::exists(SourceFile) && !QFile::remove(SourceFile)) {
			foreach(const SBoxDataFile& RestoreFile, CSandBox__BoxDataFiles) {
				if (RestoreFile.Recursive && !QFile::exists(pBox->m_FilePath + "\\" + RestoreFile.Name))
					QFile::copy(SnapshotFolder + "\\" + RestoreFile.Name, pBox->m_FilePath + "\\" + RestoreFile.Name);
				QFile::remove(SnapshotFolder + "\\" + RestoreFile.Name);
			}
			QDir().rmdir(SnapshotFolder);
			return SB_ERR(SB_SnapDelDatFail);
		}
	}

	ini.setValue("Snapshot_" + ID + "/Name", Name);
	ini.setValue("Snapshot_" + ID + "/SnapshotDate", QDateTime::currentDateTime().toSecsSinceEpoch());
	QString Current = ini.value("Current/Snapshot").toString();
	if(!Current.isEmpty())
		ini.setValue("Snapshot_" + ID + "/Parent", Current);

	ini.setValue("Current/Snapshot", ID);
	ini.sync();

	foreach(const QString& BoxSubFolder, CSandBox__BoxSubFolders) 
	{
		SB_STATUS Status = CSandBox__MoveFolder(pBox->m_FilePath + "\\" + BoxSubFolder, pBox->m_FilePath + "\\snapshot-" + ID, BoxSubFolder);
		if (Status.IsError())
			return Status;
	}
	return SB_OK;
}

SB_PROGRESS CSbieAPI::BoxRemoveSnapshot(CSandBox* pBox, const QString& ID)
{
	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	if (!ini.childGroups().contains("Snapshot_" + ID))
		return SB_ERR(SB_SnapNotFound);

	if (this->HasProcesses(pBox->m_Name))
		return SB_ERR(SB_SnapIsRunning);
	
	QStringList ChildIDs;
	foreach(const QString& Snapshot, ini.childGroups())
	{
		if (Snapshot.indexOf("Snapshot_") != 0)
			continue;

		if (ini.value(Snapshot + "/Parent").toString() == ID)
			ChildIDs.append(Snapshot.mid(9));
	}

	QString Current = ini.value("Current/Snapshot").toString();
	bool IsCurrent = Current == ID;

	if (ChildIDs.count() >= 2 || (ChildIDs.count() == 1 && IsCurrent))
		return SB_ERR(SB_SnapIsShared);

	CSbieProgressPtr pProgress = CSbieProgressPtr(new CSbieProgress());
	if (ChildIDs.count() == 1 || IsCurrent)
		QtConcurrent::run(CSandBox__MergeSnapshotAsync, pProgress, pBox->m_FilePath, ID, IsCurrent ? QString() : ChildIDs.first(), qMakePair(pBox->m_Name, this));
	else
		QtConcurrent::run(CSandBox__DeleteSnapshotAsync, pProgress, pBox->m_FilePath, ID);
	return SB_PROGRESS(OP_ASYNC, pProgress);
}

static void CSandBox__DeleteSnapshotAsync(const CSbieProgressPtr& pProgress, const QString& BoxPath, const QString& ID)
{
	SB_STATUS Status = CSandBox__DeleteFolder(pProgress, BoxPath + "\\snapshot-" + ID);

	if (!Status.IsError())
	{
		QSettings ini(BoxPath + "\\Snapshots.ini", QSettings::IniFormat);

		ini.remove("Snapshot_" + ID);
		ini.sync();
	}

	pProgress->Finish(Status);
}

SB_STATUS CSandBox__MergeFolders(const CSbieProgressPtr& pProgress, const QString& TargetFolder, const QString& SourceFolder)
{
	if (!QDir().exists(SourceFolder))
		return SB_OK; // nothing to do

	pProgress->ShowMessage(CSandBox::tr("Waiting for folder: %1").arg(SourceFolder));

	SNtObject ntSource(L"\\??\\" + SourceFolder.toStdWString());

	NtIo_WaitForFolder(&ntSource.attr, 10, [](const WCHAR* info, void* param) {
		return !((CSbieProgress*)param)->IsCanceled(); 
	}, pProgress.data());

	if (!QDir().exists(TargetFolder))
		QDir().mkpath(TargetFolder); // just make it
	
	pProgress->ShowMessage(CSandBox::tr("Waiting for folder: %1").arg(TargetFolder));

	SNtObject ntTarget(L"\\??\\" + TargetFolder.toStdWString());

	NtIo_WaitForFolder(&ntTarget.attr, 10, [](const WCHAR* info, void* param) {
		return !((CSbieProgress*)param)->IsCanceled(); 
	}, pProgress.data());

	if (pProgress->IsCanceled())
		return SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, STATUS_CANCELLED);

	pProgress->ShowMessage(CSandBox::tr("Merging folders: %1 >> %2").arg(SourceFolder).arg(TargetFolder));

	NTSTATUS status = NtIo_MergeFolder(&ntSource.attr, &ntTarget.attr, [](const WCHAR* info, void* param) {
		CSbieProgress* pProgress = (CSbieProgress*)param;
		pProgress->ShowMessage(CSandBox::tr("Merging folder: %1").arg(QString::fromWCharArray(info)));
		return !pProgress->IsCanceled(); 
	}, pProgress.data());

	if (!NT_SUCCESS(status))
		return SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, status);
	return SB_OK;
}

SB_STATUS CSandBox__CleanupSnapshot(const QString& Folder)
{
	QFile::remove(Folder + "\\RetainedVersions.cache");

	// remove files which may be in the snapshot
	foreach(const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) 
		QFile::remove(Folder + "\\" + BoxDataFile.Name);

	// delete snapshot folder, at this stage it should be empty
	// when its not empty delete will fail
	SNtObject ntSnapshotFile(L"\\??\\" + Folder.toStdWString());
	NTSTATUS status = NtDeleteFile(&ntSnapshotFile.attr);
	if (!NT_SUCCESS(status))
		return SB_ERR(SB_SnapRmDirFail, QVariantList() << Folder, status);
	return SB_OK;
}

bool CSandBox__MoveDataFilesSafe(const QString& SourceFolder, const QString& TargetFolder, bool IncludeRecursive = true)
{
	struct SMove {
		QString Source;
		QString Target;
		QString Backup;
		bool Moved = false;
	};
	QList<SMove> Moves;
	int index = 0;
	foreach(const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles)
	{
		if (!IncludeRecursive && BoxDataFile.Recursive)
			continue;
		QString Source = SourceFolder + "\\" + BoxDataFile.Name;
		if (!QFile::exists(Source))
			continue;
		SMove Move;
		Move.Source = Source;
		Move.Target = TargetFolder + "\\" + BoxDataFile.Name;
		Move.Backup = Move.Target + ".merge-backup-" + QString::number(QCoreApplication::applicationPid()) + "-" + QString::number(index++);
		Moves.append(Move);
	}

	for (SMove& Move : Moves) {
		QFile::remove(Move.Backup);
		if (QFile::exists(Move.Target) && !QFile::rename(Move.Target, Move.Backup))
			goto rollback;
	}
	for (SMove& Move : Moves) {
		if (!QFile::rename(Move.Source, Move.Target))
			goto rollback;
		Move.Moved = true;
	}
	for (const SMove& Move : qAsConst(Moves))
		QFile::remove(Move.Backup);
	return true;

rollback:
	for (SMove& Move : Moves) {
		if (Move.Moved && QFile::exists(Move.Target))
			QFile::rename(Move.Target, Move.Source);
		if (QFile::exists(Move.Backup))
			QFile::rename(Move.Backup, Move.Target);
	}
	return false;
}

static bool CSandBox__AppendDataFile(const QString& SourceFile, const QString& TargetFile)
{
	QFile src(SourceFile);
	if (!src.open(QFile::ReadOnly))
		return false;

	QFile dst(TargetFile);
	if (!dst.open(QFile::ReadWrite)) {
		src.close();
		return false;
	}

	qint64 originalSize = dst.size();
	bool success = dst.seek(originalSize);
	while (success && !src.atEnd()) {
		QByteArray data = src.read(1024 * 1024);
		if (data.isEmpty() || dst.write(data) != data.size())
			success = false;
	}
	if (success)
		success = dst.flush();
	if (!success) {
		dst.resize(originalSize);
		dst.flush();
	}
	dst.close();
	src.close();

	return success && QFile::remove(SourceFile);
}

static bool CSandBox__GetAppendDataSize(const QString& SourceFolder, quint64& RequiredBytes)
{
	RequiredBytes = 0;
	const QStringList fileNames = QStringList()
		<< "FilePaths.dat" << "FilePaths_v3.dat"
		<< "FilePaths_v3.sbie" << "RegPaths_v3.sbie";
	foreach (const QString& fileName, fileNames) {
		QFileInfo fileInfo(SourceFolder + "\\" + fileName);
		if (!fileInfo.exists())
			continue;
		quint64 size = (quint64)fileInfo.size();
		if (RequiredBytes > (std::numeric_limits<quint64>::max)() - size)
			return false;
		RequiredBytes += size;
	}
	return true;
}

static bool CSandBox__GetSnapshotCopySize(const QString& SourceFolder, quint64& RequiredBytes, quint64& FileCount)
{
	RequiredBytes = 0;
	FileCount = 0;
	foreach (const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) {
		QFileInfo fileInfo(SourceFolder + "\\" + BoxDataFile.Name);
		if (!fileInfo.exists())
			continue;
		quint64 size = (quint64)fileInfo.size();
		if (RequiredBytes > (std::numeric_limits<quint64>::max)() - size)
			return false;
		RequiredBytes += size;
		++FileCount;
	}
	return true;
}

static bool CSandBox__GetSnapshotRestoreSize(const QString& SnapshotFolder, quint64& RequiredBytes, quint64& FileCount)
{
	RequiredBytes = 0;
	FileCount = 0;
	foreach (const SBoxDataFile& BoxDataFile, CSandBox__BoxDataFiles) {
		if (BoxDataFile.Recursive)
			continue;
		QFileInfo fileInfo(SnapshotFolder + "\\" + BoxDataFile.Name);
		if (!fileInfo.exists()) {
			if (BoxDataFile.Required)
				return false;
			continue;
		}
		quint64 size = (quint64)fileInfo.size();
		if (RequiredBytes > (std::numeric_limits<quint64>::max)() - size)
			return false;
		RequiredBytes += size;
		++FileCount;
	}
	return true;
}

static bool CSandBox__HasMetadataSpace(const QString& TargetFolder, quint64 RequiredBytes, quint64 FileCount, quint64 ReclaimableBytes)
{
	ULARGE_INTEGER availableBytes;
	if (!GetDiskFreeSpaceExW((LPCWSTR)TargetFolder.utf16(), &availableBytes, NULL, NULL))
		return false;

	DWORD sectorsPerCluster, bytesPerSector, numberOfFreeClusters, totalNumberOfClusters;
	if (GetDiskFreeSpaceW((LPCWSTR)TargetFolder.utf16(), &sectorsPerCluster, &bytesPerSector,
		&numberOfFreeClusters, &totalNumberOfClusters)) {
		quint64 allocationUnit = (quint64)sectorsPerCluster * bytesPerSector;
		// Every created or extended file can consume an extra allocation unit.
		if (allocationUnit && FileCount <= (std::numeric_limits<quint64>::max)() / allocationUnit
			&& RequiredBytes <= (std::numeric_limits<quint64>::max)() - allocationUnit * FileCount)
			RequiredBytes += allocationUnit * FileCount;
	}
	if (availableBytes.QuadPart >= RequiredBytes)
		return true;
	return ReclaimableBytes >= RequiredBytes - availableBytes.QuadPart;
}

// path flags, saved to file
#define FILE_DELETED_FLAG       0x0001
#define FILE_RELOCATION_FLAG    0x0002

static int CSandBox__FindUnescapedPipe(const QString& Line, int Start = 0)
{
	for (int i = Start; i < Line.length(); ++i) {
		const QChar Ch = Line.at(i);
		if (Ch == QLatin1Char('\\') && i + 1 < Line.length()) {
			++i;
			continue;
		}
		if (Ch == QLatin1Char('|'))
			return i;
	}
	return -1;
}

static QString CSandBox__UnescapeDeleteV3Field(const QString& Field)
{
	QString Result;
	Result.reserve(Field.length());

	for (int i = 0; i < Field.length(); ++i) {
		const QChar Ch = Field.at(i);
		if (Ch == QLatin1Char('\\') && i + 1 < Field.length()) {
			const QChar Esc = Field.at(++i);
			if (Esc == QLatin1Char('|') || Esc == QLatin1Char('\\'))
				Result.append(Esc);
			else if (Esc == QLatin1Char('r'))
				Result.append(QChar('\r'));
			else if (Esc == QLatin1Char('n'))
				Result.append(QChar('\n'));
			else {
				Result.append(QLatin1Char('\\'));
				Result.append(Esc);
			}
		}
		else
			Result.append(Ch);
	}

	return Result;
}

static bool CSandBox__ParseDeletePathLine(const QString& Line, bool IsV3, QString& Path, int& Flags, QString& Relocation)
{
	Path.clear();
	Relocation.clear();
	Flags = 0;

	if (!IsV3) {
		QStringList Data = Line.trimmed().split("|");
		Path = Data.value(0);
		if (Path.isEmpty())
			return false;
		Flags = Data.size() >= 2 ? Data[1].toInt() : 0;
		if (Data.size() >= 3)
			Relocation = Data[2];
		return true;
	}

	QString DataLine = Line;
	if (DataLine.endsWith(QLatin1Char('\r')))
		DataLine.chop(1);
	if (DataLine.isEmpty())
		return false;

	const int Sep1 = CSandBox__FindUnescapedPipe(DataLine);
	if (Sep1 < 0)
		return false;

	const QString OpAndTail = DataLine.mid(Sep1 + 1);
	const int Sep2 = CSandBox__FindUnescapedPipe(OpAndTail);
	const QString Op = Sep2 >= 0 ? OpAndTail.left(Sep2) : OpAndTail;

	bool Ok = false;
	Flags = Op.toInt(&Ok);
	if (!Ok || (Flags != FILE_DELETED_FLAG && Flags != FILE_RELOCATION_FLAG))
		return false;

	Path = CSandBox__UnescapeDeleteV3Field(DataLine.left(Sep1));
	if (Path.isEmpty())
		return false;

	if (Flags & FILE_RELOCATION_FLAG) {
		if (Sep2 < 0)
			return false;
		Relocation = CSandBox__UnescapeDeleteV3Field(OpAndTail.mid(Sep2 + 1));
	}

	return true;
}

static void CSandBox__MergeSnapshotAsync(const CSbieProgressPtr& pProgress, const QString& BoxPath, const QString& TargetID, const QString& SourceID, const QPair<const QString, class CSbieAPI*>& params)
{
	//
	// Targe is to be removed;
	// Source is the child snpshot that has to remain
	// we merge target with source by overwrite target with source
	// than we rename target to source
	// finally we adapt the ini
	//

	bool IsCurrent = SourceID.isEmpty();
	QString SourceFolder = IsCurrent ? BoxPath : (BoxPath + "\\snapshot-" + SourceID);
	QString TargetFolder = BoxPath + "\\snapshot-" + TargetID;

	auto GetBoxedPath = [BoxPath, params](const QString& Path, const QString& TargetFolder) {
		QString SubPath = params.second->GetBoxedPath(params.first, Path).mid(BoxPath.length());
		return TargetFolder + SubPath;
	};

	SB_STATUS Status = SB_OK;
	quint64 RequiredBytes = 0;
	if (!CSandBox__GetAppendDataSize(SourceFolder, RequiredBytes)
		|| !CSandBox__HasMetadataSpace(TargetFolder, RequiredBytes, 4))
	{
		pProgress->Finish(SB_ERR(SB_SnapNoSpace, STATUS_DISK_FULL));
		return;
	}

	// apply source FilePaths*.dat on the target folder (handles both v2 and v3 file names)
	QStringList datFileNames = QStringList() << "FilePaths.dat" << "FilePaths_v3.dat";
	foreach (const QString& datFileName, datFileNames) {
	const bool IsDeleteV3 = datFileName == "FilePaths_v3.dat";
	if (QFile::exists(SourceFolder + "\\" + datFileName))
	{
		QFile datSource(SourceFolder + "\\" + datFileName);
		if (datSource.open(QFile::ReadOnly)) 
		{
			QByteArray datBin = datSource.readAll();

			QStringList datData = QString::fromWCharArray((wchar_t*)datBin.data(), datBin.size() / sizeof(wchar_t)).split("\n");

			// process relocations
			foreach (const QString& Line, datData) {
				QString Path;
				QString RelocationPath;
				int Flags = 0;
				if (!CSandBox__ParseDeletePathLine(Line, IsDeleteV3, Path, Flags, RelocationPath))
					continue;
				Path = GetBoxedPath(Path, TargetFolder);
				if (Path.isEmpty()) continue;

				if (Flags & FILE_RELOCATION_FLAG)
				{
					QString Relocation = !RelocationPath.isEmpty() ? GetBoxedPath(RelocationPath, TargetFolder) : QString();
					
					SNtObject ntSrc(L"\\??\\" + Relocation.toStdWString());

					if (NtIo_FileExists(&ntSrc.attr)) {

						SNtObject ntOld(L"\\??\\" + Path.toStdWString());

						NTSTATUS status = NtIo_DeleteFolderRecursively(&ntOld.attr, [](const WCHAR* info, void* param) {
							CSbieProgress* pProgress = (CSbieProgress*)param;
							pProgress->ShowMessage(CSandBox::tr("Deleting folder: %1").arg(QString::fromWCharArray(info)));
							return !pProgress->IsCanceled();
						}, pProgress.data());

						if (NT_SUCCESS(status))
						{
							QStringList PathX = Path.split("\\");
							QString Name = PathX.takeLast();
							SNtObject ntDest(L"\\??\\" + PathX.join("\\").toStdWString());

							status = NtIo_RenameFolder(&ntSrc.attr, &ntDest.attr, Name.toStdWString().c_str());
						}
					}
				}
			}

			// process deletions
			foreach (const QString& Line, datData) {
				QString Path;
				QString RelocationPath;
				int Flags = 0;
				if (!CSandBox__ParseDeletePathLine(Line, IsDeleteV3, Path, Flags, RelocationPath))
					continue;
				Path = GetBoxedPath(Path, TargetFolder);
				if (Path.isEmpty()) continue;

				if (Flags & FILE_DELETED_FLAG)
				{
					SNtObject ntPath(L"\\??\\" + Path.toStdWString());

					NTSTATUS status = NtIo_DeleteFile(ntPath, [](const WCHAR* info, void* param) {
						CSbieProgress* pProgress = (CSbieProgress*)param;
						pProgress->ShowMessage(CSandBox::tr("Deleting: %1").arg(QString::fromWCharArray(info)));
						return !pProgress->IsCanceled(); 
					}, pProgress.data());
				}
			}

			// merge DeleteV2/V3 file entries to the Target dat file
			QFile datTarget(TargetFolder + "\\" + datFileName);
			bool merged = datTarget.open(QFile::ReadWrite);
			qint64 originalSize = merged ? datTarget.size() : 0;
			if (merged)
				merged = datTarget.seek(originalSize) && datTarget.write(datBin) == datBin.size() && datTarget.flush();
			if (!merged && datTarget.isOpen()) {
				datTarget.resize(originalSize);
				datTarget.flush();
			}
			datTarget.close();

			datSource.close();
			if (!merged || !datSource.remove()) {
				Status = SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, STATUS_UNSUCCESSFUL);
				break;
			}
		} else {
			Status = SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, STATUS_UNSUCCESSFUL);
			break;
		}
	}
	} // end foreach datFileName

	// merge file/reg journals by concatenating source onto target.
	// source is the newer layer, so its entries must come last.
	if (!Status.IsError()) {
		if (QFile::exists(SourceFolder + "\\FilePaths_v3.sbie"))
			if (!CSandBox__AppendDataFile(SourceFolder + "\\FilePaths_v3.sbie", TargetFolder + "\\FilePaths_v3.sbie"))
				Status = SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, STATUS_UNSUCCESSFUL);

		// Registry metadata is cumulative across snapshots (both V3 files are
		// non-recursive), so it is moved as a pair below rather than appended.
	}

	// merge source folders to the target snapshot
	if (!Status.IsError()) {
		foreach(const QString& BoxSubFolder, CSandBox__BoxSubFolders)
		{
			Status = CSandBox__MergeFolders(pProgress, TargetFolder + "\\" + BoxSubFolder, SourceFolder + "\\" + BoxSubFolder);
			if (Status.IsError())
				break;
		}
	}

	pProgress->ShowMessage(CSandBox::tr("Finishing Snapshot Merge..."));

	if(!Status.IsError())
	{
		// copy other data files from source to target
		// Recursive file metadata was merged above.  Moving it here would
		// overwrite the merged checkpoint/journal in the target.
		if (!CSandBox__MoveDataFilesSafe(SourceFolder, TargetFolder, false))
			Status = SB_ERR(SB_SnapMergeFail, QVariantList() << TargetFolder << SourceFolder, STATUS_UNSUCCESSFUL);

		if (!Status.IsError() && IsCurrent)
		{
			// move all folders out of the snapshot to root
			foreach(const QString& BoxSubFolder, CSandBox__BoxSubFolders) 
			{
				Status = CSandBox__MoveFolder(TargetFolder + "\\" + BoxSubFolder, SourceFolder, BoxSubFolder);
				if (Status.IsError())
					break;
			}

			// move all data files out of the snapshot to root
			if (!CSandBox__MoveDataFilesSafe(TargetFolder, SourceFolder))
				Status = SB_ERR(SB_SnapMergeFail, QVariantList() << SourceFolder << TargetFolder, STATUS_UNSUCCESSFUL);
			
			// delete snapshot rest
			if (!Status.IsError())
				Status = CSandBox__CleanupSnapshot(TargetFolder);
		}
		else if (!Status.IsError())
		{
			// delete rest of source snpshot
			Status = CSandBox__CleanupSnapshot(SourceFolder);

			// rename target snapshot to source snapshot
			if (!Status.IsError())
				Status = CSandBox__MoveFolder(TargetFolder, BoxPath, "snapshot-" + SourceID);
		}
	}

	// save changes to the ini
	if (!Status.IsError())
	{
		QSettings ini(BoxPath + "\\Snapshots.ini", QSettings::IniFormat);

		QString TargetParent = ini.value("Snapshot_" + TargetID + "/Parent").toString();
		if (IsCurrent)
			ini.setValue("Current/Snapshot", TargetParent);
		else
			ini.setValue("Snapshot_" + SourceID + "/Parent", TargetParent);

		ini.remove("Snapshot_" + TargetID);
		ini.sync();
	}

	pProgress->Finish(Status);
}

SB_PROGRESS CSbieAPI::BoxSelectSnapshot(CSandBox* pBox, const QString& ID)
{
	return BoxSelectSnapshotEx(pBox, ID, false, false, false);
}

SB_PROGRESS CSbieAPI::BoxSelectSnapshotEx(CSandBox* pBox, const QString& ID, bool DeleteFileHistory, bool DeleteRegistryHistory, bool DeleteFileStateHistory)
{
	if (pBox->m_FilePath.isEmpty())
		return SB_ERR(SB_PathFail);

	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	if (!ID.isEmpty() && !ini.childGroups().contains("Snapshot_" + ID))
		return SB_ERR(SB_SnapNotFound);

	if (this->HasProcesses(pBox->m_Name))
		return SB_ERR(SB_SnapIsRunning);

	if (!ID.isEmpty()) {
		quint64 RequiredBytes = 0;
		quint64 FileCount = 0;
		QString SnapshotFolder = pBox->m_FilePath + "\\snapshot-" + ID;
		if (!CSandBox__GetSnapshotRestoreSize(SnapshotFolder, RequiredBytes, FileCount))
			return SB_ERR(SB_SnapCopyDatFail);
		// Restore stages replacement files before old metadata can be moved aside,
		// so only currently free space can satisfy this preflight.
		if (!CSandBox__HasMetadataSpace(pBox->m_FilePath, RequiredBytes, FileCount))
			return SB_ERR(SB_SnapNoSpace, STATUS_DISK_FULL);
	}

	QString SnapshotFolder = ID.isEmpty() ? QString() : (pBox->m_FilePath + "\\snapshot-" + ID);
	if (!CSandBox__RestoreDataFiles(SnapshotFolder, pBox->m_FilePath))
		return SB_ERR(SB_SnapCopyDatFail);

	ini.setValue("Current/Snapshot", ID);
	ini.sync();

	QStringList BoxFolders;
	foreach(const QString& BoxSubFolder, CSandBox__BoxSubFolders)
		BoxFolders.append(pBox->m_FilePath + "\\" + BoxSubFolder);
	if (DeleteFileHistory)
	{
		BoxFolders.append(pBox->m_FilePath + "\\FileHistory");
		BoxFolders.append(pBox->m_FilePath + "\\RetainedVersions.cache");
	}
	if (DeleteRegistryHistory)
		BoxFolders.append(pBox->m_FilePath + "\\RegistryHistory");
	if (DeleteFileStateHistory)
		BoxFolders.append(pBox->m_FilePath + "\\FileStateHistory");
	return BoxCleanBoxFolders(pBox, BoxFolders);
}

SB_STATUS CSbieAPI::BoxSetSnapshotInfo(CSandBox* pBox, const QString& ID, const QString& Name, const QString& Description)
{
	QSettings ini(pBox->m_FilePath + "\\Snapshots.ini", QSettings::IniFormat);

	if (!ini.childGroups().contains("Snapshot_" + ID))
		return SB_ERR(SB_SnapNotFound);

	if (!Name.isNull())
		ini.setValue("Snapshot_" + ID + "/Name", Name);
	if (!Description.isNull())
		ini.setValue("Snapshot_" + ID + "/Description", Description);

	return SB_OK;
}

void CSbieAPI::BoxCommitIniChanges(CSandBox* pBox)
{
	if (pBox->m_pIniFile)
	{
		pBox->m_pIniFile->SaveIni((WCHAR*)pBox->m_PortablePath.utf16());
		pBox->m_pIniFile.reset();

		this->ReloadConfig();
		return;
	}
	pBox->CSbieIni::CommitIniChanges();
}

SB_STATUS CSbieAPI::BoxCommitIniChangesEx(CSandBox* pBox)
{
	if (pBox->m_pIniFile)
	{
		NTSTATUS status = pBox->m_pIniFile->SaveIni((WCHAR*)pBox->m_PortablePath.utf16());
		if (!NT_SUCCESS(status))
			return SB_ERR(status);
		SB_STATUS reloadStatus = this->ReloadConfig();
		if (!reloadStatus)
			return reloadStatus;
		pBox->m_pIniFile.reset();

		return SB_OK;
	}
	return this->CommitIniChangesEx();
}

SB_STATUS CSbieAPI::BoxSbieIniSet(CSandBox* pBox, const QString& Section, const QString& Setting, const QString& Value, CSbieIni::ESetMode Mode, bool bRefresh)
{
	if (!pBox->m_IsVirtual && !pBox->m_PortablePath.isEmpty())
	{
		NTSTATUS status = STATUS_SUCCESS;

		if (!pBox->m_pIniFile) {
			pBox->m_pIniFile = std::make_shared<CIniFile>();
			status = pBox->m_pIniFile->LoadIni((WCHAR*)pBox->m_PortablePath.utf16());
		}

		if(NT_SUCCESS(status)) {
			if(Mode == CSbieIni::eIniUpdate && Setting == "*" && Value.isEmpty())
				status = pBox->m_pIniFile->RemoveSection((WCHAR*)Section.utf16());
			else if(Mode == CSbieIni::eIniAppend || Mode == CSbieIni::eIniInsert)
				status = pBox->m_pIniFile->AddValue((WCHAR*)Section.utf16(), (WCHAR*)Setting.utf16(), (WCHAR*)Value.utf16(), Mode == CSbieIni::eIniInsert);
			else if(Mode == CSbieIni::eIniDelete)
				status = pBox->m_pIniFile->RemoveValue((WCHAR*)Section.utf16(), (WCHAR*)Setting.utf16(), (WCHAR*)Value.utf16());
			else
				status = pBox->m_pIniFile->SetValue((WCHAR*)Section.utf16(), (WCHAR*)Setting.utf16(), (WCHAR*)Value.utf16(), Value.length());
		}

		if(!NT_SUCCESS(status))
			return SB_ERR(status);

		if (bRefresh) {
			status = pBox->m_pIniFile->SaveIni((WCHAR*)pBox->m_PortablePath.utf16());
			if (!NT_SUCCESS(status)) return SB_ERR(status);
			return this->ReloadConfig();
		}

		return SB_OK;
	}
	return pBox->CSbieIni::SbieIniSet(Section, Setting, Value, Mode, bRefresh);
}

QString CSbieAPI::BoxSbieIniGetEx(CSandBox* pBox, const QString& Section, const QString& Setting)
{
	if (!pBox->m_IsVirtual && !pBox->m_PortablePath.isEmpty())
	{
		NTSTATUS status = STATUS_SUCCESS;

		if (!pBox->m_pIniFile) {
			pBox->m_pIniFile = std::make_shared<CIniFile>();
			status = pBox->m_pIniFile->LoadIni((WCHAR*)pBox->m_PortablePath.utf16());
		}

		std::wstring iniData;
		if (NT_SUCCESS(status)) {
			status = pBox->m_pIniFile->GetValue((WCHAR*)Section.utf16(), (WCHAR*)Setting.utf16(), iniData);
			if (NT_SUCCESS(status))
				return QString::fromStdWString(iniData);
		}
		return QString();
	}
	return pBox->CSbieIni::SbieIniGetEx(Section, Setting);
}
