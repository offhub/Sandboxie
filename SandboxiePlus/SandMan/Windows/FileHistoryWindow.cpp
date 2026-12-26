#include "stdafx.h"
#include "FileHistoryWindow.h"
#include "FileStateHistoryWidget.h"
#include "HistoryWindowUtils.h"
#include "SandMan.h"
#include "../Helpers/ReadDirectoryChanges.h"
#include "../../MiscHelpers/Common/Finder.h"
#include "../../MiscHelpers/Common/PanelView.h"
#include "../../MiscHelpers/Common/TreeWidgetEx.h"
#include <algorithm>
#include <vector>
#include <QCryptographicHash>
#include <QEventLoop>
#include <QFileDialog>
#include <QItemSelectionModel>
#include <QProgressDialog>
#include <QScopeGuard>
#include <QScreen>
#include <QScrollArea>
#include <QStackedLayout>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QtConcurrent>
#include <ntstatus.h>
#define WIN32_NO_STATUS
typedef long NTSTATUS;
#include <windows.h>
#include "../../../Sandboxie/common/win32_ntddk.h"
#include "../../../Sandboxie/common/file_versioning_presets.h"


class CRetainedVersionsWatcher : public CReadDirectoryChanges
{
public:
	explicit CRetainedVersionsWatcher(CFileHistoryWindow* pWindow)
		: m_pWindow(pWindow), m_Generation(0),
		  m_ChangeSequence(new std::atomic<quint64>(0)),
		  m_NotificationsSuppressed(new std::atomic_bool(false)) {}

	quint64 Start(const QString& Path)
	{
		Terminate();
		quint64 Generation = m_Generation.fetch_add(1) + 1;
		// Watch outside the sandbox so archive and sandbox deletion can release their directories.
		QString WatchPath = QFileInfo(QFileInfo(Path).absolutePath()).absolutePath();
		m_RelativePath = QDir::fromNativeSeparators(QDir(WatchPath).relativeFilePath(Path));
		if (QDir(WatchPath).exists())
			AddDirectory((LPCWSTR)WatchPath.utf16(), TRUE,
				FILE_NOTIFY_CHANGE_FILE_NAME |
				FILE_NOTIFY_CHANGE_DIR_NAME |
				FILE_NOTIFY_CHANGE_SIZE |
				FILE_NOTIFY_CHANGE_LAST_WRITE |
				FILE_NOTIFY_CHANGE_CREATION |
				FILE_NOTIFY_CHANGE_ATTRIBUTES);
		return Generation;
	}

	quint64 ChangeSequence() const
	{
		return m_ChangeSequence->load();
	}

	std::shared_ptr<std::atomic<quint64>> ChangeSequenceState() const
	{
		return m_ChangeSequence;
	}

	std::shared_ptr<std::atomic_bool> NotificationSuppressionState() const
	{
		return m_NotificationsSuppressed;
	}

protected:
	void NotifyChanges(const std::wstring& Directory, const BYTE* Data, DWORD Size) override
	{
		const DWORD HeaderSize = offsetof(FILE_NOTIFY_INFORMATION, FileName);
		DWORD Offset = 0;
		while (Size - Offset >= HeaderSize) {
			const FILE_NOTIFY_INFORMATION* Entry =
				reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(Data + Offset);
			DWORD Remaining = Size - Offset;
			if (Entry->FileNameLength > Remaining - HeaderSize ||
					Entry->FileNameLength % sizeof(WCHAR))
				break;
			QString Name = QDir::fromNativeSeparators(QString::fromWCharArray(
				Entry->FileName, Entry->FileNameLength / sizeof(WCHAR)));
			if (Name.compare(m_RelativePath, Qt::CaseInsensitive) == 0 ||
					Name.startsWith(m_RelativePath + '/', Qt::CaseInsensitive) ||
					(Entry->Action != FILE_ACTION_MODIFIED &&
					m_RelativePath.startsWith(Name + '/', Qt::CaseInsensitive))) {
				Notify(Directory);
				return;
			}
			if (!Entry->NextEntryOffset)
				return;
			if (Entry->NextEntryOffset < HeaderSize + Entry->FileNameLength ||
					Entry->NextEntryOffset > Remaining || Entry->NextEntryOffset % sizeof(DWORD))
				break;
			Offset += Entry->NextEntryOffset;
		}
		Notify(Directory);
	}

	void Notify(const std::wstring&) override
	{
		if (m_NotificationsSuppressed->load())
			return;
		quint64 Sequence = m_ChangeSequence->fetch_add(1) + 1;
		quint64 Generation = m_Generation.load();
		if (m_pWindow)
			QMetaObject::invokeMethod(m_pWindow, "HistoryChanged",
				Qt::QueuedConnection, Q_ARG(quint64, Generation),
				Q_ARG(quint64, Sequence));
	}

private:
	CFileHistoryWindow* m_pWindow;
	QString m_RelativePath;
	std::atomic<quint64> m_Generation;
	std::shared_ptr<std::atomic<quint64>> m_ChangeSequence;
	std::shared_ptr<std::atomic_bool> m_NotificationsSuppressed;
};


namespace
{
	enum EHistoryRole
	{
		eFolderPath = Qt::UserRole,
		eBinaryPath,
		eMetadataPath,
		eLogicalPath,
		eTruePath,
		eOperation,
		eProcess,
		eState,
		eSize,
		eDate,
		eExtension,
		eHash,
		eHashValue,
		eProcessName,
		eIsEmpty,
		eIsReused,
		eIsPending,
		eIsEvidence,
		eIsGroup,
		eLineage,
		eCaptureFraction,
		eSortValue
	};

	enum EFilterScope
	{
		eAllFields,
		ePathField,
		eVersionField,
		eOperationField,
		eProcessField,
		eStateField,
		eSizeField,
		eDateField,
		eExtensionField,
		eHashField
	};

	struct SHistoryFilePair
	{
		QString BinaryPath;
		QString MetadataPath;
	};

	struct SSelectedEvidence
	{
		QString Path;
		QString LogicalPath;
		quint64 Captured = 0;
		quint64 Fraction = 0;

		bool operator<(const SSelectedEvidence& Other) const
		{
			if (Captured != Other.Captured)
				return Captured < Other.Captured;
			if (Fraction != Other.Fraction)
				return Fraction < Other.Fraction;
			int Compare = LogicalPath.compare(Other.LogicalPath, Qt::CaseInsensitive);
			return Compare ? Compare < 0 : Path.compare(Other.Path, Qt::CaseInsensitive) < 0;
		}
	};

	SSelectedEvidence SelectedEvidence(QTreeWidgetItem* Item)
	{
		return { Item->data(0, eBinaryPath).toString(),
			Item->data(0, eLogicalPath).toString(),
			Item->data(2, eSortValue).toULongLong(),
			Item->data(2, eCaptureFraction).toULongLong() };
	}

	QString FileHistoryKey(QTreeWidgetItem* Item)
	{
		QString Lineage = Item->data(0, eLineage).toString();
		return Lineage.isEmpty()
			? QStringLiteral("path:") + Item->data(0, eLogicalPath).toString().toLower()
			: QStringLiteral("lineage:") + Lineage;
	}

	QString GetFileHistoryEditor()
	{
		QString Editor = theConf->GetString(
			"FileHistoryWindow/Editor").trimmed();
		return Editor.isEmpty()
			? theConf->GetString("Options/Editor", "notepad.exe")
			: Editor;
	}

	bool DetachSharedEvidence(const QString& Path)
	{
		static LONG Sequence = 0;
		BY_HANDLE_FILE_INFORMATION Info;
		if (QFileInfo(Path).fileName().compare(
				QStringLiteral("pending.bin"),
				Qt::CaseInsensitive) == 0)
			return false;

		HANDLE Handle = CreateFileW(
			(LPCWSTR)Path.utf16(), FILE_READ_ATTRIBUTES,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
		if (Handle == INVALID_HANDLE_VALUE)
			return false;

		bool Queried = GetFileInformationByHandle(Handle, &Info) != FALSE;
		CloseHandle(Handle);
		if (!Queried)
			return false;
		bool Shared = Info.nNumberOfLinks > 1;
		if (!Shared)
			return true;

		QString TempPath = Path + QStringLiteral(".edit.%1.%2")
			.arg(GetCurrentProcessId())
			.arg(InterlockedIncrement(&Sequence));
		if (!CopyFileW((LPCWSTR)Path.utf16(),
				(LPCWSTR)TempPath.utf16(), FALSE))
			return false;
		if (!MoveFileExW((LPCWSTR)TempPath.utf16(),
				(LPCWSTR)Path.utf16(),
				MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
			DeleteFileW((LPCWSTR)TempPath.utf16());
			return false;
		}
		return true;
	}

	void RemoveOrphanedBlobs(const QString& HistoryPath)
	{
		QDir Blobs(QDir::cleanPath(HistoryPath + "\\Blobs"));
		foreach(const QFileInfo& Blob, Blobs.entryInfoList(
				QDir::Files | QDir::Hidden | QDir::System |
				QDir::NoDotAndDotDot)) {
			BY_HANDLE_FILE_INFORMATION Info;
			HANDLE Handle = CreateFileW(
				(LPCWSTR)Blob.absoluteFilePath().utf16(),
				FILE_READ_ATTRIBUTES,
				FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
				NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
			if (Handle == INVALID_HANDLE_VALUE)
				continue;
			bool Orphaned =
				GetFileInformationByHandle(Handle, &Info) != FALSE &&
				Info.nNumberOfLinks <= 1;
			CloseHandle(Handle);
			if (Orphaned)
				QFile::remove(Blob.absoluteFilePath());
		}
	}

	class CHistoryTreeItem : public QTreeWidgetItem
	{
	public:
		CHistoryTreeItem() : QTreeWidgetItem() {}
		explicit CHistoryTreeItem(QTreeWidget* Tree)
			: QTreeWidgetItem(Tree) {}
		explicit CHistoryTreeItem(QTreeWidgetItem* Parent)
			: QTreeWidgetItem(Parent) {}

		bool operator<(const QTreeWidgetItem& Other) const override
		{
			int Column = treeWidget() ? treeWidget()->sortColumn() : 0;
			QVariant Left = data(Column, eSortValue);
			QVariant Right = Other.data(Column, eSortValue);
			if (Left.isValid() && Right.isValid())
				return Left.toULongLong() < Right.toULongLong();
			return QTreeWidgetItem::operator<(Other);
		}
	};

	void AppendTreeItems(
		QTreeWidgetItem* Item, QList<QTreeWidgetItem*>& Items)
	{
		Items.append(Item);
		for (int Index = 0; Index < Item->childCount(); ++Index)
			AppendTreeItems(Item->child(Index), Items);
	}

	QList<QTreeWidgetItem*> TreeItems(QTreeWidget* Tree)
	{
		QList<QTreeWidgetItem*> Items;
		for (int Index = 0; Index < Tree->topLevelItemCount(); ++Index)
			AppendTreeItems(Tree->topLevelItem(Index), Items);
		return Items;
	}

	void SortTreeChildren(
		QTreeWidgetItem* Item, int Column, Qt::SortOrder Order)
	{
		Item->sortChildren(Column, Order);
		for (int Index = 0; Index < Item->childCount(); ++Index) {
			QTreeWidgetItem* Child = Item->child(Index);
			if (!Child->data(0, eIsEvidence).toBool())
				SortTreeChildren(Child, Column, Order);
		}
	}

	bool IsArtifactId(const QString& Name)
	{
		if (Name.length() != 51)
			return false;

		for (int i = 0; i < Name.length(); ++i) {
			QChar Ch = Name.at(i);
			if (i == 16 || i == 33 || i == 42) {
				if (Ch != QLatin1Char('-'))
					return false;
			}
			else if (!((Ch >= QLatin1Char('0') && Ch <= QLatin1Char('9'))
					|| (Ch >= QLatin1Char('A') && Ch <= QLatin1Char('F'))
					|| (Ch >= QLatin1Char('a') && Ch <= QLatin1Char('f')))) {
				return false;
			}
		}

		return true;
	}

	bool IsSha256(const QString& Hash)
	{
		if (Hash.length() != 64)
			return false;

		foreach(const QChar& Ch, Hash) {
			if (!((Ch >= QLatin1Char('0') && Ch <= QLatin1Char('9'))
					|| (Ch >= QLatin1Char('A') && Ch <= QLatin1Char('F'))
					|| (Ch >= QLatin1Char('a') && Ch <= QLatin1Char('f'))))
				return false;
		}
		return true;
	}

	struct SEvidenceTask
	{
		QString Path;
		QString Description;
		QString Hash;
		bool Pending;
		QString ExportPath;
	};

	enum EEvidenceResult { eVerified, eMismatch, eMissing, eUnavailable, eNoHash, eSaveFailed, eSaved };

	struct SEvidenceResults
	{
		QList<EEvidenceResult> Status;
		QStringList Destinations;
	};

	// Compare the actual handles, not just the paths supplied by the history cache.
	QString HandlePath(HANDLE File, DWORD Volume = VOLUME_NAME_NT)
	{
		WCHAR Path[32768];
		DWORD Length = GetFinalPathNameByHandleW(File, Path, ARRAYSIZE(Path),
			FILE_NAME_NORMALIZED | Volume);
		return Length && Length < ARRAYSIZE(Path) ? QString::fromWCharArray(Path, Length) : QString();
	}

	using TFileHandle = std::unique_ptr<void, decltype(&CloseHandle)>;

	TFileHandle OpenDirectory(const QString& Path)
	{
		HANDLE Directory = CreateFileW((LPCWSTR)QDir::toNativeSeparators(Path).utf16(),
			FILE_READ_ATTRIBUTES | FILE_TRAVERSE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS, NULL);
		return TFileHandle(Directory == INVALID_HANDLE_VALUE ? NULL : Directory, CloseHandle);
	}

	bool SafeExportName(const QString& Name)
	{
		static const QRegularExpression Invalid(QStringLiteral("[<>:\"/\\\\|?*\\x00-\\x1f]"));
		static const QRegularExpression Reserved(
			QStringLiteral("\\A(?:con|prn|aux|nul|(?:com|lpt)[0-9\\x{b9}\\x{b2}\\x{b3}]|conin\\$|conout\\$) *(?:\\.|\\z)"),
			QRegularExpression::CaseInsensitiveOption);
		return !Name.isEmpty() && Name.size() <= 255 && !Name.endsWith('.') && !Name.endsWith(' ')
			&& !Invalid.match(Name).hasMatch() && !Reserved.match(Name).hasMatch();
	}

	QString ExportName(QTreeWidgetItem* Item, bool Preserve)
	{
		QString Path = Item->data(0, eLogicalPath).toString();
		if (Path.startsWith("\\Device\\", Qt::CaseInsensitive))
			Path = theAPI->Nt2DosPath(Path);
		Path = QDir::fromNativeSeparators(Path);
		QString Name = Path.section('/', -1);
		if (!SafeExportName(Name))
			return QString();
		// Always distinguish an export from the original, even if the latter no longer exists.
		int Dot = Name.lastIndexOf('.');
		if (Dot <= 0)
			Dot = Name.size();
		Name.insert(Dot, QStringLiteral(" (version %1)").arg(Item->data(2, eSortValue).toULongLong()));
		if (!Preserve)
			return Name;
		if (Path.startsWith("//"))
			Path = "UNC/" + Path.mid(2);
		else if (Path.size() >= 3 && Path.mid(1, 2) == ":/" && Path.at(0).isLetter())
			Path.remove(1, 1);
		else
			return QString();
		return Path.left(Path.lastIndexOf('/') + 1) + Name;
	}

	bool InBox(const QString& Path, const QStringList& Roots)
	{
		for (const QString& Root : Roots)
			if ((Path + "\\").startsWith(Root + "\\", Qt::CaseInsensitive))
				return true;
		return false;
	}

	// Pin each directory and open one component relative to its handle. Do not follow
	// links or re-resolve the assembled name when creating a child or the final file.
	bool CreateExport(QString& Destination, const QString& Relative, const QStringList& BoxRoots,
		std::vector<TFileHandle>& Parents, TFileHandle& Output, const std::shared_ptr<std::atomic_bool>& Cancel)
	{
		const bool Batch = !Relative.isNull();
		QString Folder = Batch ? Destination : QFileInfo(Destination).absolutePath();
		QStringList Parts = Batch ? Relative.split('/') : QStringList{ QFileInfo(Destination).fileName() };
		for (const QString& Part : Parts)
			if (!SafeExportName(Part))
				return false;
		Parents.push_back(OpenDirectory(Folder));
		if (!Parents.back())
			return false;
		QString ParentNT = HandlePath(Parents.back().get());
		if (ParentNT.isEmpty() || InBox(ParentNT, BoxRoots) ||
				HandlePath(Parents.back().get(), VOLUME_NAME_DOS).compare(
					"\\\\?\\" + QDir::toNativeSeparators(Folder), Qt::CaseInsensitive) != 0)
			return false;
		for (int i = 0; i < Parts.size(); ++i) {
			if (!ParentNT.endsWith('\\'))
				ParentNT += '\\';
			const bool Directory = i + 1 < Parts.size();
			const QString Base = Parts.at(i);
			QString Name = Base;
			for (int Attempt = 1; ; ++Attempt) {
				if (Cancel->load() || Name.size() > 255 || InBox(ParentNT + Name, BoxRoots)
						|| InBox(QDir::toNativeSeparators(QDir(Folder).filePath(Name)), BoxRoots))
					return false;
				UNICODE_STRING Component;
				RtlInitUnicodeString(&Component, (PCWSTR)Name.utf16());
				OBJECT_ATTRIBUTES Attributes;
				InitializeObjectAttributes(&Attributes, &Component, OBJ_CASE_INSENSITIVE, Parents.back().get(), NULL);
				HANDLE Target = NULL;
				IO_STATUS_BLOCK Io;
				NTSTATUS Status = NtCreateFile(&Target, FILE_READ_ATTRIBUTES | SYNCHRONIZE |
					(Directory ? FILE_TRAVERSE : GENERIC_WRITE | DELETE), &Attributes, &Io, NULL, 0,
					Directory ? FILE_SHARE_READ : 0, Directory ? FILE_OPEN_IF : FILE_CREATE,
					FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT |
					(Directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE), NULL, 0);
				if (Batch && !Directory && Status == STATUS_OBJECT_NAME_COLLISION && Attempt < 10000) {
					Name = Base;
					int Dot = Name.lastIndexOf('.');
					Name.insert(Dot > 0 ? Dot : Name.size(), QStringLiteral(" (%1)").arg(Attempt + 1));
					continue;
				}
				if (!NT_SUCCESS(Status) || !Target)
					return false;
				if (Directory)
					Parents.emplace_back(Target, CloseHandle);
				else
					Output.reset(Target);
				BY_HANDLE_FILE_INFORMATION Info;
				ParentNT += Name;
				if (GetFileType(Target) != FILE_TYPE_DISK || !GetFileInformationByHandle(Target, &Info)
						|| (Info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
						|| HandlePath(Target).compare(ParentNT, Qt::CaseInsensitive) != 0)
					return false;
				Folder = QDir(Folder).filePath(Name);
				break;
			}
		}
		Destination = Folder;
		return bool(Output);
	}

	EEvidenceResult ReadEvidence(const SEvidenceTask& Task, const QString& Root, const QString& RootNT,
		QString& Destination, const QStringList& BoxRoots, const std::shared_ptr<std::atomic_bool>& Cancel)
	{
		if (Task.Pending)
			return eUnavailable;
		if (Task.Path.isEmpty())
			return eMissing;
		QString Prefix = QDir(Root).filePath("FileHistory/Artifacts") + "/";
		QString Relative = QDir::fromNativeSeparators(Task.Path).mid(Prefix.size());
		static const QRegularExpression BinaryName(
			QStringLiteral("\\A[0-9a-f]{16}(?:-[0-9a-f]{16}){2,3}\\.bin\\z"),
			QRegularExpression::CaseInsensitiveOption);
		if (RootNT.isEmpty() || !QDir::fromNativeSeparators(Task.Path).startsWith(Prefix)
				|| !IsArtifactId(Relative.section('/', 0, 0))
				|| !BinaryName.match(Relative.section('/', 1)).hasMatch())
			return eUnavailable;
		HANDLE Source = CreateFileW((LPCWSTR)QDir::toNativeSeparators(Task.Path).utf16(),
			GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
			FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
		if (Source == INVALID_HANDLE_VALUE) {
			DWORD Error = GetLastError();
			return Error == ERROR_FILE_NOT_FOUND || Error == ERROR_PATH_NOT_FOUND ? eMissing : eUnavailable;
		}
		TFileHandle Input(Source, CloseHandle);
		BY_HANDLE_FILE_INFORMATION Info;
		if (GetFileType(Source) != FILE_TYPE_DISK || !GetFileInformationByHandle(Source, &Info)
				|| (Info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
				|| HandlePath(Source).compare(RootNT + "\\FileHistory\\Artifacts\\"
					+ QDir::toNativeSeparators(Relative), Qt::CaseInsensitive) != 0)
			return eUnavailable;

		std::vector<TFileHandle> Parents;
		TFileHandle Output(nullptr, CloseHandle);
		auto Discard = qScopeGuard([&Output]() {
			if (Output) {
				FILE_DISPOSITION_INFO Remove = { TRUE };
				SetFileInformationByHandle(Output.get(), FileDispositionInfo, &Remove, sizeof(Remove));
			}
		});
		if (!Destination.isEmpty()) {
			if (!CreateExport(Destination, Task.ExportPath, BoxRoots, Parents, Output, Cancel))
				return eSaveFailed;
		}
		else if (!IsSha256(Task.Hash))
			return eNoHash;

		QCryptographicHash Digest(QCryptographicHash::Sha256);
		QByteArray Buffer;
		Buffer.resize(256 * 1024);
		for (;;) {
			DWORD Count;
			if (Cancel->load() || !ReadFile(Source, Buffer.data(), (DWORD)Buffer.size(), &Count, NULL))
				return eUnavailable;
			if (!Count)
				break;
			if (Output) {
				DWORD Written;
				if (!WriteFile(Output.get(), Buffer.constData(), Count, &Written, NULL) || Written != Count)
					return eSaveFailed;
			}
			else
				Digest.addData(Buffer.constData(), (int)Count);
		}
		if (Output) {
			if (!FlushFileBuffers(Output.get()) || Cancel->load())
				return eSaveFailed;
			Discard.dismiss();
			return eSaved;
		}
		return QString::fromLatin1(Digest.result().toHex()).compare(Task.Hash, Qt::CaseInsensitive)
			? eMismatch : eVerified;
	}

	QString UnescapeField(const QString& Field)
	{
		QString Result;
		Result.reserve(Field.length());

		for (int i = 0; i < Field.length(); ++i) {
			QChar Ch = Field.at(i);
			if (Ch == QLatin1Char('\\') && i + 1 < Field.length()) {
				QChar Esc = Field.at(++i);
				if (Esc == QLatin1Char('|') || Esc == QLatin1Char('\\'))
					Ch = Esc;
				else if (Esc == QLatin1Char('r'))
					Ch = QLatin1Char('\r');
				else if (Esc == QLatin1Char('n'))
					Ch = QLatin1Char('\n');
				else {
					Result.append(QLatin1Char('\\'));
					Ch = Esc;
				}
			}
			Result.append(Ch);
		}

		return Result;
	}

	bool ReadFields(const QString& Path, QMap<QString, QString>& Fields)
	{
		QFile File(Path);
		if (!File.open(QFile::ReadOnly))
			return false;

		QByteArray Data = File.read(256 * 1024 + 1);
		if (Data.isEmpty() || Data.size() > 256 * 1024
				|| (Data.size() % sizeof(wchar_t)) != 0)
			return false;

		QString Text = QString::fromWCharArray(
			(const wchar_t*)Data.constData(), Data.size() / sizeof(wchar_t));
		QTextStream Stream(&Text);
		while (!Stream.atEnd()) {
			QString Line = Stream.readLine();
			int Separator = Line.indexOf(QLatin1Char('='));
			if (Separator <= 0)
				continue;
			Fields.insert(Line.left(Separator), Line.mid(Separator + 1));
		}

		return !Fields.isEmpty();
	}

	bool ReadMetadata(const QString& Path, QMap<QString, QString>& Fields)
	{
		return ReadFields(Path, Fields)
			&& Fields.contains("artifact") && Fields.contains("path");
	}

	QString ResolveCounterLineage(
		const QString& IndexPath, const QString& Counter)
	{
		if (!IsArtifactId(Counter))
			return QString();

		QString Current = Counter;
		QSet<QString> Visited;
		for (int Depth = 0; Depth < 256; ++Depth) {
			QString Key = Current.toLower();
			if (Visited.contains(Key))
				return QString();
			Visited.insert(Key);

			QMap<QString, QString> Fields;
			QString Path = QDir(IndexPath).filePath(
				QStringLiteral("counter.%1.cnt").arg(Current));
			if (!ReadFields(Path, Fields))
				return QString();

			QString Redirect = Fields.value("redirect");
			if (!Redirect.isEmpty()) {
				if (!IsArtifactId(Redirect)
						|| Redirect.compare(Current, Qt::CaseInsensitive) == 0)
					return QString();
				Current = Redirect;
				continue;
			}

			bool ValidVersions = false;
			Fields.value("versions").toULongLong(&ValidVersions);
			return ValidVersions ? Current : QString();
		}
		return QString();
	}

	QHash<QString, QString> ReadPathLineages(const QString& HistoryPath)
	{
		QString IndexPath = QDir::cleanPath(HistoryPath + "\\Index");
		QDir Index(IndexPath);
		QHash<QString, QString> Lineages;
		QSet<QString> AmbiguousPaths;
		foreach(const QFileInfo& Marker, Index.entryInfoList(
				QStringList() << QStringLiteral("*.idx"),
				QDir::Files | QDir::NoSymLinks, QDir::Name)) {
			QMap<QString, QString> Fields;
			if (!ReadMetadata(Marker.absoluteFilePath(), Fields))
				continue;
			if (!IsArtifactId(Fields.value("artifact")))
				continue;
			QString Path = UnescapeField(Fields.value("dos_path")).toLower();
			QString Lineage = ResolveCounterLineage(
				IndexPath, Fields.value("counter"));
			if (Path.isEmpty() || Lineage.isEmpty()
					|| AmbiguousPaths.contains(Path))
				continue;
			if (Lineages.contains(Path)
					&& Lineages.value(Path).compare(
						Lineage, Qt::CaseInsensitive) != 0) {
				Lineages.remove(Path);
				AmbiguousPaths.insert(Path);
			}
			else
				Lineages.insert(Path, Lineage.toLower());
		}
		return Lineages;
	}

	QString EscapeFileHistoryJournalField(const QString& Value)
	{
		QString Escaped;
		Escaped.reserve(Value.size());
		foreach(const QChar& Character, Value) {
			if (Character == QLatin1Char('\\')
					|| Character == QLatin1Char('|')) {
				Escaped.append(QLatin1Char('\\'));
				Escaped.append(Character);
			}
			else if (Character == QLatin1Char('\r'))
				Escaped.append(QStringLiteral("\\r"));
			else if (Character == QLatin1Char('\n'))
				Escaped.append(QStringLiteral("\\n"));
			else
				Escaped.append(Character);
		}
		return Escaped;
	}

	bool WriteFileHistoryDeletionJournal(
		const QString& HistoryPath, const QMap<QString, int>& Deltas)
	{
		static LONG Sequence = 0;
		const qint64 MaximumBytes = 128 * 1024;
		QDir DeltaDir(QDir::cleanPath(
			HistoryPath + QStringLiteral("\\Deltas")));
		if (!DeltaDir.exists() && !QDir().mkpath(DeltaDir.absolutePath()))
			return false;

		auto WriteChunk = [&DeltaDir](const QString& Text) {
			QString JournalPath = DeltaDir.filePath(
				QStringLiteral("delete-%1-%2-%3.jrn")
					.arg(GetCurrentProcessId())
					.arg(QDateTime::currentMSecsSinceEpoch())
					.arg(InterlockedIncrement(&Sequence)));
			QString TempPath = JournalPath + QStringLiteral(".tmp");
			QFile File(TempPath);
			qint64 Length = (qint64)Text.size() * sizeof(wchar_t);
			if (!File.open(QFile::WriteOnly)
					|| File.write((const char*)Text.constData(), Length) != Length
					|| !File.flush()) {
				File.close();
				QFile::remove(TempPath);
				return false;
			}
			File.close();
			if (!MoveFileExW((LPCWSTR)TempPath.utf16(),
					(LPCWSTR)JournalPath.utf16(),
					MOVEFILE_WRITE_THROUGH)) {
				QFile::remove(TempPath);
				return false;
			}
			return true;
		};

		QString Text;
		for (auto It = Deltas.constBegin(); It != Deltas.constEnd(); ++It) {
			QString Line = EscapeFileHistoryJournalField(It.key())
				+ QStringLiteral("|") + QString::number(It.value())
				+ QStringLiteral("\r\n");
			if (!Text.isEmpty()
					&& (Text.size() + Line.size()) * sizeof(wchar_t)
						> MaximumBytes) {
				if (!WriteChunk(Text))
					return false;
				Text.clear();
			}
			Text.append(Line);
		}
		return Text.isEmpty() || WriteChunk(Text);
	}

	QString FormatFileTime(const QString& Value)
	{
		bool Ok = false;
		quint64 FileTime = Value.toULongLong(&Ok, 16);
		const quint64 UnixEpoch = 116444736000000000ULL;
		if (!Ok || FileTime < UnixEpoch)
			return QString();

		qint64 Msecs = (qint64)((FileTime - UnixEpoch) / 10000);
		return QDateTime::fromMSecsSinceEpoch(Msecs, Qt::UTC)
			.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
	}

	QString FormatFileHistorySize(quint64 Size)
	{
		if (Size < 1024)
			return CFileHistoryWindow::tr("%1 B").arg(Size);
		if (Size < 1024 * 1024)
			return CFileHistoryWindow::tr("%1 KiB").arg(Size / 1024.0, 0, 'f', 1);
		if (Size < 1024ULL * 1024 * 1024)
			return CFileHistoryWindow::tr("%1 MiB").arg(Size / (1024.0 * 1024.0), 0, 'f', 1);
		return CFileHistoryWindow::tr("%1 GiB").arg(
			Size / (1024.0 * 1024.0 * 1024.0), 0, 'f', 1);
	}

	QString FormatLimitKB(quint64 SizeKB)
	{
		if (SizeKB == 0)
			return CFileHistoryWindow::tr("unlimited");
		if (SizeKB < 1024)
			return CFileHistoryWindow::tr("%1 KiB").arg(SizeKB);
		if (SizeKB < 1024 * 1024)
			return CFileHistoryWindow::tr("%1 MiB").arg(SizeKB / 1024.0, 0, 'f', 1);
		return CFileHistoryWindow::tr("%1 GiB").arg(SizeKB / (1024.0 * 1024.0), 0, 'f', 1);
	}

	QString FormatCountLimit(quint64 Count)
	{
		return Count == 0
			? CFileHistoryWindow::tr("unlimited")
			: QString::number(Count);
	}

	QString FilterValue(QTreeWidgetItem* Item, int Scope)
	{
		switch (Scope) {
		case ePathField:		return Item->data(0, eLogicalPath).toString();
		case eVersionField:		return Item->text(1);
		case eOperationField:	return Item->data(0, eOperation).toString();
		case eProcessField:		return Item->data(0, eProcess).toString();
		case eStateField:		return Item->data(0, eState).toString();
		case eSizeField:		return Item->data(0, eSize).toString();
		case eDateField:		return Item->data(0, eDate).toString();
		case eExtensionField:	return Item->data(0, eExtension).toString();
		case eHashField:		return Item->data(0, eHash).toString();
		default:
			return QStringLiteral("%1\n%2\n%3\n%4\n%5\n%6\n%7\n%8\n%9")
				.arg(Item->data(0, eLogicalPath).toString(),
					Item->text(1),
					Item->data(0, eOperation).toString(),
					Item->data(0, eProcess).toString(),
					Item->data(0, eState).toString(),
					Item->data(0, eSize).toString(),
					Item->data(0, eDate).toString(),
					Item->data(0, eExtension).toString(),
					Item->data(0, eHash).toString());
		}
	}

	int CompareArgumentCount(const QString& Command)
	{
		if (Command.trimmed().isEmpty())
			return 0;

		QRegularExpression Exp(QStringLiteral("%(\\d+)"));
		QStringList Parts = QProcess::splitCommand(Command);
		if (Parts.isEmpty() || Exp.match(Parts.first()).hasMatch())
			return -1;
		QRegularExpressionMatchIterator Matches = Exp.globalMatch(Command);
		QSet<int> Arguments;
		while (Matches.hasNext()) {
			bool Ok = false;
			int Argument = Matches.next().captured(1).toInt(&Ok);
			if (!Ok || Argument < 1 || Argument > 5)
				return -1;
			Arguments.insert(Argument);
		}
		int ArgumentCount = (int)Arguments.count();
		if (ArgumentCount < 2)
			return -1;
		for (int Argument = 1; Argument <= ArgumentCount; ++Argument) {
			if (!Arguments.contains(Argument))
				return -1;
		}
		return ArgumentCount;
	}

	QString QuoteCommandArgument(const QString& Argument)
	{
		if (!Argument.isEmpty()
				&& !Argument.contains(QRegularExpression(QStringLiteral("[\\s\"]"))))
			return Argument;

		QString Quoted = QStringLiteral("\"");
		int Backslashes = 0;
		foreach(const QChar& Ch, Argument) {
			if (Ch == QLatin1Char('\\')) {
				++Backslashes;
				continue;
			}
			if (Ch == QLatin1Char('"')) {
				Quoted += QString(Backslashes * 2 + 1, QLatin1Char('\\'));
				Quoted += Ch;
			}
			else {
				Quoted += QString(Backslashes, QLatin1Char('\\'));
				Quoted += Ch;
			}
			Backslashes = 0;
		}
		Quoted += QString(Backslashes * 2, QLatin1Char('\\'));
		Quoted += QLatin1Char('"');
		return Quoted;
	}

	QString BuildCompareCommand(
		const QString& Command, const QStringList& Paths)
	{
		QStringList Parts = QProcess::splitCommand(Command);
		if (Parts.isEmpty())
			return QString();

		QString ExpandedCommand = QuoteCommandArgument(Parts.takeFirst());
		QRegularExpression Exp(QStringLiteral("%(\\d+)"));
		int PathCount = (int)Paths.count();
		foreach(const QString& Part, Parts) {
			QRegularExpressionMatchIterator Matches = Exp.globalMatch(Part);
			QString ExpandedPart;
			int Offset = 0;
			bool SkipPart = false;
			while (Matches.hasNext()) {
				QRegularExpressionMatch Match = Matches.next();
				int Argument = Match.captured(1).toInt();
				if (Argument > PathCount) {
					SkipPart = true;
					break;
				}
				int Start = (int)Match.capturedStart();
				int End = (int)Match.capturedEnd();
				ExpandedPart += Part.mid(Offset, Start - Offset);
				ExpandedPart += QDir::toNativeSeparators(Paths[Argument - 1]);
				Offset = End;
			}
			if (SkipPart)
				continue;
			ExpandedPart += Part.mid(Offset);
			ExpandedCommand += QLatin1Char(' ')
				+ QuoteCommandArgument(ExpandedPart);
		}
		return ExpandedCommand;
	}

	bool StartExternalCommand(const QString& Command)
	{
		QStringList Parts = QProcess::splitCommand(Command);
		if (Parts.isEmpty())
			return false;
		std::wstring Program = Parts.takeFirst().toStdWString();
		QString Parameters;
		foreach(const QString& Part, Parts) {
			if (!Parameters.isEmpty())
				Parameters += QLatin1Char(' ');
			Parameters += QuoteCommandArgument(Part);
		}
		std::wstring NativeParameters = Parameters.toStdWString();

		SHELLEXECUTEINFOW Info = { 0 };
		Info.cbSize = sizeof(Info);
		Info.fMask = SEE_MASK_NOCLOSEPROCESS;
		Info.lpFile = Program.c_str();
		Info.lpParameters = NativeParameters.empty()
			? NULL : NativeParameters.c_str();
		Info.nShow = SW_SHOW;
		if (!ShellExecuteExW(&Info))
			return false;
		if (Info.hProcess)
			CloseHandle(Info.hProcess);
		return true;
	}

	int EvidenceLinkCount(const QString& Path)
	{
		BY_HANDLE_FILE_INFORMATION Info;
		HANDLE Handle = CreateFileW(
			(LPCWSTR)Path.utf16(), FILE_READ_ATTRIBUTES,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
		if (Handle == INVALID_HANDLE_VALUE)
			return -1;

		bool Queried = GetFileInformationByHandle(Handle, &Info) != FALSE;
		CloseHandle(Handle);
		return Queried ? (int)Info.nNumberOfLinks : -1;
	}

	void AppendUniqueCaseInsensitive(QStringList& Values, const QString& Value)
	{
		if (!Value.isEmpty() && !Values.contains(Value, Qt::CaseInsensitive))
			Values.append(Value);
	}

	bool ScanCancelled(const std::shared_ptr<std::atomic_bool>& Cancel)
	{
		return Cancel && Cancel->load();
	}

	SRetainedVersionsScanResult ScanRetainedVersions(
		const QString& HistoryPath, bool CleanOrphans,
		const std::shared_ptr<std::atomic_bool>& Cancel,
		const std::shared_ptr<std::atomic<int>>& Current,
		const std::shared_ptr<std::atomic<int>>& Total,
		const std::shared_ptr<std::atomic<quint64>>& ChangeSequence,
		const std::shared_ptr<std::atomic_bool>& NotificationsSuppressed)
	{
		SRetainedVersionsScanResult Result;
		if (ChangeSequence)
			Result.ChangeSequence = ChangeSequence->load();
		if (NotificationsSuppressed && CleanOrphans)
			NotificationsSuppressed->store(true);
		if (CleanOrphans)
			RemoveOrphanedBlobs(HistoryPath);
		if (NotificationsSuppressed && CleanOrphans)
			NotificationsSuppressed->store(false);
		if (ScanCancelled(Cancel))
			return Result;
		if (ChangeSequence)
			Result.ChangeSequence = ChangeSequence->load();

		QString InitialFingerprint = RetainedVersionsCache::CalculateFingerprint(
			HistoryPath, Cancel.get());
		if (InitialFingerprint.isEmpty())
			return Result;

		QDir Artifacts(QDir::cleanPath(HistoryPath + "\\Artifacts"));
		QFileInfoList ArtifactList = Artifacts.entryInfoList(
			QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks,
			QDir::Name);
		int ArtifactCount = 0;
		for (const QFileInfo& ArtifactInfo : ArtifactList)
			if (IsArtifactId(ArtifactInfo.fileName()))
				++ArtifactCount;
		if (Total)
			Total->store(ArtifactCount);
		Result.Data.PathLineages = ReadPathLineages(HistoryPath);
		auto AddSize = [](quint64& Total, quint64 Size) {
			const quint64 MaximumSize = ~quint64(0);
			Total = Size > MaximumSize - Total
				? MaximumSize : Total + Size;
		};
		int ArtifactIndex = 0;
		for (const QFileInfo& ArtifactInfo : ArtifactList) {
			if (ScanCancelled(Cancel))
				return Result;
			if (!IsArtifactId(ArtifactInfo.fileName()))
				continue;

			QDir ArtifactDir(ArtifactInfo.absoluteFilePath());
			QMap<QString, SHistoryFilePair> Pairs;
			foreach(const QFileInfo& FileInfo,
					ArtifactDir.entryInfoList(
						QStringList() << "*.bin" << "*.txt",
						QDir::Files | QDir::NoSymLinks,
						QDir::Name)) {
				if (ScanCancelled(Cancel))
					return Result;
				QString BaseName = FileInfo.completeBaseName();
				SHistoryFilePair& Pair = Pairs[BaseName];
				if (FileInfo.suffix().compare("bin", Qt::CaseInsensitive) == 0)
					Pair.BinaryPath = FileInfo.absoluteFilePath();
				else
					Pair.MetadataPath = FileInfo.absoluteFilePath();
			}

			for (auto PairIt = Pairs.constBegin(); PairIt != Pairs.constEnd();
					++PairIt) {
				if (ScanCancelled(Cancel))
					return Result;
				const SHistoryFilePair& Pair = PairIt.value();
				QMap<QString, QString> Fields;
				bool MetadataValid = !Pair.MetadataPath.isEmpty() &&
					ReadMetadata(Pair.MetadataPath, Fields);

				SRetainedVersionRecord Record;
				Record.Artifact = ArtifactInfo.fileName();
				Record.MetadataValid = MetadataValid;
				if (MetadataValid) {
					Record.TruePath = UnescapeField(Fields.value("path"));
					Record.LogicalPath = UnescapeField(Fields.value("dos_path"));
					if (Record.LogicalPath.isEmpty())
						Record.LogicalPath = UnescapeField(Fields.value("path"));
				}
				Record.Operation = Fields.value("operation");
				Record.State = Fields.value("state");
				Record.ProcessName = UnescapeField(Fields.value("image"));
				Record.Pid = Fields.value("pid");
				Record.Timestamp = Fields.value("timestamp");
				Record.Pending = PairIt.key().compare(
					"pending", Qt::CaseInsensitive) == 0 ||
					Record.State.startsWith("still-", Qt::CaseInsensitive) ||
					Record.State.compare("pending", Qt::CaseInsensitive) == 0;
				Record.Reused = Fields.value("content_reused").compare(
					"y", Qt::CaseInsensitive) == 0;
				Record.Hash = Fields.value("sha256");
				if (!IsSha256(Record.Hash))
					Record.Hash.clear();
				Record.Lineage = Result.Data.PathLineages.value(
					Record.LogicalPath.toLower());

				if (!Pair.BinaryPath.isEmpty()) {
					qint64 BinarySize = QFileInfo(Pair.BinaryPath).size();
					Record.Size = BinarySize > 0 ? (quint64)BinarySize : 0;
					Record.HasSize = true;
					Record.IsEmpty = BinarySize == 0;
					if (Record.Size)
						++Result.Data.UsedVersions;
					AddSize(Result.Data.AccountedSize, Record.Size);
					if (!Record.Reused)
						AddSize(Result.Data.StoredSize, Record.Size);
				}
				else
					Record.Size = Fields.value("size").toULongLong(
						&Record.HasSize);

				QFileInfo TimeInfo(!Pair.BinaryPath.isEmpty()
					? Pair.BinaryPath : Pair.MetadataPath);
				Record.TimestampFallback = TimeInfo.lastModified()
					.toMSecsSinceEpoch();
				QDateTime CapturedDate = QDateTime::fromMSecsSinceEpoch(
					Record.TimestampFallback);
				if (Record.Timestamp.size() == 16) {
					bool Ok = false;
					quint64 FileTime = Record.Timestamp.toULongLong(&Ok, 16);
					if (Ok && FileTime >= 116444736000000000ULL)
						CapturedDate = QDateTime::fromMSecsSinceEpoch(
							(qint64)((FileTime - 116444736000000000ULL) / 10000),
							Qt::UTC);
				}
				if (CapturedDate.isValid())
					Record.CapturedSort = CapturedDate.toMSecsSinceEpoch();

				if (!Record.Hash.isEmpty()) {
					QString BlobPath = QDir::cleanPath(
						HistoryPath + "\\Blobs\\" + Record.Hash + ".bin");
					Record.BlobAvailable = QFileInfo::exists(BlobPath);
				}
				Record.BinaryPath = Pair.BinaryPath.isEmpty()
					? QString() : QDir(HistoryPath).relativeFilePath(
						Pair.BinaryPath);
				Record.MetadataPath = Pair.MetadataPath.isEmpty()
					? QString() : QDir(HistoryPath).relativeFilePath(
						Pair.MetadataPath);
				Record.BinaryPath = QDir::fromNativeSeparators(
					Record.BinaryPath);
				Record.MetadataPath = QDir::fromNativeSeparators(
					Record.MetadataPath);
				if (Result.Data.Records.size() >=
						RetainedVersionsCache::MaximumRecords) {
					Result.TooLarge = true;
					return Result;
				}
				Result.Data.Records.append(Record);
			}
			if (Current)
				Current->store(++ArtifactIndex);
		}

		if (ScanCancelled(Cancel))
			return Result;
		QString FinalFingerprint = RetainedVersionsCache::CalculateFingerprint(
			HistoryPath, Cancel.get());
		if (FinalFingerprint.isEmpty())
			return Result;
		Result.Complete = true;
		Result.Stable = InitialFingerprint == FinalFingerprint;
		Result.Data.Fingerprint = FinalFingerprint;
		return Result;
	}

}


CFileHistoryWindow::CFileHistoryWindow(const CSandBoxPtr& pBox, QWidget* parent)
	: QDialog(parent), m_pBox(pBox), m_LastTab(0), m_Loading(false),
	  m_AbortRequested(false), m_Loaded(false), m_CacheChecking(false),
	  m_CacheDirty(false), m_RefreshPromptShown(false),
	  m_LoadRequested(false),
	  m_pCacheValidationWatcher(NULL), m_pScanWatcher(NULL),
	  m_pHistoryWatcher(NULL), m_HistoryGeneration(0),
	  m_HistoryChangeSequenceFloor(0), m_ReloadStartedWithDirty(false),
	  m_pReloadProgressTimer(NULL), m_pCacheAttentionTimer(NULL), m_pAutoLoadTimer(NULL),
	  m_CacheAttentionPhase(false),
	  m_TrackFileViewAdjusting(false),
	  m_TrackFileHideEmptyOverride(false),
	  m_TrackFileHideReusedOverride(false),
	  m_TrackFileHideEmptyValue(false),
	  m_TrackFileHideReusedValue(false)
{
	Qt::WindowFlags Flags = windowFlags();
	Flags |= Qt::CustomizeWindowHint | Qt::WindowMinimizeButtonHint
		| Qt::WindowMaximizeButtonHint;
	setWindowFlags(Flags);
	setWindowFlag(Qt::WindowStaysOnTopHint, theGUI->IsAlwaysOnTop());

	setWindowTitle(tr("%1 - File History").arg(CSandMan::GetBoxDisplayName(pBox)));

	QVBoxLayout* DialogLayout = new QVBoxLayout(this);
	QTabWidget* Tabs = new QTabWidget(this);
	m_pTabs = Tabs;
	QWidget* RetainedVersions = new QWidget(Tabs);
	QVBoxLayout* MainLayout = new QVBoxLayout(RetainedVersions);
	CFileStateHistoryWidget* FileChanges =
		new CFileStateHistoryWidget(pBox, Tabs);
	Tabs->addTab(FileChanges, tr("File Changes"));
	Tabs->addTab(RetainedVersions, tr("Retained Versions"));
	Tabs->addTab(new QWidget(Tabs), tr("Registry Changes"));
	int LastTab = theConf->GetInt("FileHistoryWindow/LastTab", 0);
	if (LastTab >= 0 && LastTab < 2)
		m_LastTab = LastTab;
	Tabs->setCurrentIndex(m_LastTab);
	connect(Tabs, &QTabWidget::currentChanged, this,
		[this, Tabs](int Index) {
			if (Index == 2) {
				emit OpenRegistryHistory();
				Tabs->setCurrentIndex(m_LastTab);
			}
			else if (Index >= 0)
				m_LastTab = Index;
		});
	DialogLayout->addWidget(Tabs);
	QHBoxLayout* ToolLayout = new QHBoxLayout();

	m_pFilterScope = new QComboBox(this);
	m_pFilterScope->addItem(tr("All fields"), eAllFields);
	m_pFilterScope->addItem(tr("Path"), ePathField);
	m_pFilterScope->addItem(tr("Version"), eVersionField);
	m_pFilterScope->addItem(tr("Operation"), eOperationField);
	m_pFilterScope->addItem(tr("Process"), eProcessField);
	m_pFilterScope->addItem(tr("State"), eStateField);
	m_pFilterScope->addItem(tr("Size"), eSizeField);
	m_pFilterScope->addItem(tr("Date"), eDateField);
	m_pFilterScope->addItem(tr("Extension"), eExtensionField);
	m_pFilterScope->addItem(tr("Hash / Blob"), eHashField);
	m_pFinder = new CFinder(this, this, CFinder::eRegExp | CFinder::eCaseSens);
	m_pFinder->SetCloseButtonAtEnd(false);
	QAbstractButton* SearchButton = m_pFinder->GetToggleButton();
	SearchButton->setText(tr("Search"));
	m_pViewOptionsButton = new QToolButton(this);
	m_pViewOptionsButton->setIcon(CSandMan::GetIcon("List"));
	m_pViewOptionsButton->setText(tr("Options"));
	m_pViewOptionsButton->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
	m_pViewOptionsButton->setCheckable(true);
	m_pViewOptionsButton->setAutoRaise(true);
	m_pViewOptionsButton->setToolTip(
		tr("Show or hide retained file history options."));
	m_pShowModify = new QCheckBox(tr("Modify"), this);
	m_pShowModify->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowModify", true));
	m_pShowModify->setToolTip(
		tr("Show versions captured before changes and periodic checkpoints of open files."));
	m_pShowClose = new QCheckBox(tr("Post-close"), this);
	m_pShowClose->setChecked(theConf->GetBool("FileHistoryWindow/ShowClose", true));
	m_pShowClose->setToolTip(tr("Show best-effort checkpoints captured after a writable handle closes. "
		"A checkpoint does not guarantee an application-complete file."));
	m_pShowDeleteOnClose = new QCheckBox(tr("Delete-on-close"), this);
	m_pShowDeleteOnClose->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowDeleteOnClose", true));
	m_pShowDeleteOnClose->setToolTip(
		tr("Show retained versions captured for delete-on-close operations."));
	m_pShowDelete = new QCheckBox(tr("Delete"), this);
	m_pShowDelete->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowDelete", true));
	m_pShowDelete->setToolTip(
		tr("Show retained versions captured before a file deletion."));
	m_pShowReplace = new QCheckBox(tr("Replace"), this);
	m_pShowReplace->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowReplace", true));
	m_pShowReplace->setToolTip(
		tr("Show versions captured before replacement and after a successful replacement."));
	m_pShowMigrate = new QCheckBox(tr("Migrate"), this);
	m_pShowMigrate->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowMigrate", true));
	m_pShowMigrate->setToolTip(
		tr("Show retained versions captured during file migration."));
	m_pShowAvailable = new QCheckBox(tr("Available"), this);
	m_pShowAvailable->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowAvailable", true));
	m_pShowAvailable->setToolTip(
		tr("Show retained versions with available evidence."));
	m_pShowPending = new QCheckBox(tr("Pending"), this);
	m_pShowPending->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowPending", true));
	m_pShowPending->setToolTip(
		tr("Show pending retained versions, including still-live, still-linked, "
			"and still-open evidence."));
	m_pShowFinalized = new QCheckBox(tr("Finalized"), this);
	m_pShowFinalized->setChecked(
		theConf->GetBool("FileHistoryWindow/ShowFinalized", true));
	m_pShowFinalized->setToolTip(
		tr("Show retained versions finalized after a delete-on-close operation."));
	m_pHighlightSame = new QCheckBox(tr("Highlight same"), this);
	m_pHighlightSame->setChecked(
		theConf->GetBool("FileHistoryWindow/HighlightSameHash", true));
	m_pHighlightSame->setToolTip(
		tr("Highlight retained versions matching any selected SHA-256 hash."));
	m_pHideEmpty = new QCheckBox(tr("Hide 0-byte files"), this);
	m_pHideEmpty->setChecked(
		theConf->GetBool("FileHistoryWindow/HideEmptyFiles", true));
	m_pHideEmpty->setToolTip(
		tr("Hide retained evidence with an empty binary file."));
	m_pHideReused = new QCheckBox(tr("Hide reused files"), this);
	m_pHideReused->setChecked(
		theConf->GetBool("FileHistoryWindow/HideReusedFiles", true));
	m_pHideReused->setToolTip(
		tr("Hide retained evidence whose content reuses an existing blob."));
	m_pMergeRenamed = new QCheckBox(tr("Merge renamed paths"), this);
	m_pMergeRenamed->setChecked(
		theConf->GetBool("FileHistoryWindow/MergeRenamedPaths", false));
	m_pMergeRenamed->setToolTip(tr(
		"Group paths that share the same rename-linked per-file limit."));
	m_pGroupByParent = new QCheckBox(tr("Group by parent folder"), this);
	m_pGroupByParent->setChecked(
		theConf->GetBool("FileHistoryWindow/GroupByParentFolder", false));
	m_pGroupByParent->setToolTip(
		tr("Place retained file paths under their immediate parent folder."));
	QWidget* ViewOptionsWidget = new QWidget(this);
	QVBoxLayout* ViewOptionsLayout = new QVBoxLayout(ViewOptionsWidget);
	ViewOptionsLayout->setContentsMargins(0, 0, 0, 0);
	QWidget* TopOptionsRow = new QWidget(ViewOptionsWidget);
	TopOptionsRow->setMinimumHeight(m_pHighlightSame->sizeHint().height());
	QHBoxLayout* TopOptionsLayout = new QHBoxLayout(TopOptionsRow);
	TopOptionsLayout->setContentsMargins(0, 0, 0, 0);
	TopOptionsLayout->addWidget(m_pShowModify);
	TopOptionsLayout->addWidget(m_pShowClose);
	TopOptionsLayout->addWidget(m_pShowDeleteOnClose);
	TopOptionsLayout->addWidget(m_pShowDelete);
	TopOptionsLayout->addWidget(m_pShowReplace);
	TopOptionsLayout->addWidget(m_pShowMigrate);
	QFrame* TopSeparator = new QFrame(TopOptionsRow);
	TopSeparator->setFrameShape(QFrame::VLine);
	TopSeparator->setFrameShadow(QFrame::Sunken);
	TopOptionsLayout->addWidget(TopSeparator);
	TopOptionsLayout->addWidget(m_pShowAvailable);
	TopOptionsLayout->addWidget(m_pShowPending);
	TopOptionsLayout->addWidget(m_pShowFinalized);
	TopOptionsLayout->addStretch();
	QWidget* BottomOptionsRow = new QWidget(ViewOptionsWidget);
	QHBoxLayout* BottomOptionsLayout = new QHBoxLayout(BottomOptionsRow);
	BottomOptionsLayout->setContentsMargins(0, 0, 0, 0);
	BottomOptionsLayout->addStretch();
	BottomOptionsLayout->addWidget(m_pHighlightSame);
    QFrame* separator = new QFrame(BottomOptionsRow);
    separator->setFrameShape(QFrame::VLine);
    separator->setFrameShadow(QFrame::Sunken);
	BottomOptionsLayout->addWidget(separator);
	BottomOptionsLayout->addWidget(m_pHideEmpty);
	BottomOptionsLayout->addWidget(m_pHideReused);
    QFrame* separator2 = new QFrame(BottomOptionsRow);
    separator2->setFrameShape(QFrame::VLine);
    separator2->setFrameShadow(QFrame::Sunken);
	BottomOptionsLayout->addWidget(separator2);
	BottomOptionsLayout->addWidget(m_pMergeRenamed);
	BottomOptionsLayout->addWidget(m_pGroupByParent);
	ViewOptionsLayout->addWidget(TopOptionsRow);
	ViewOptionsLayout->addWidget(BottomOptionsRow);
	ViewOptionsWidget->setVisible(false);
	QWidget* LoadControl = new QWidget(this);
	m_pAutoLoad = new QCheckBox(tr("Auto Load"), LoadControl);
	m_pAutoLoad->setChecked(
		theConf->GetBool("FileHistoryWindow/AutoLoad", true));
	m_pAutoLoad->setToolTip(
		tr("Automatically load retained versions when this window opens, "
			"and refresh the list when retained history changes."));
	m_pLoadIndicator = new QLabel(LoadControl);
	m_pLoadIndicator->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
	m_pLoadIndicator->setMinimumWidth(
		fontMetrics().horizontalAdvance(
			tr("Refreshing... 0000000000 / 0000000000 files")) + 8);
	m_pLoadStack = new QStackedLayout(LoadControl);
	m_pLoadStack->setContentsMargins(0, 0, 0, 0);
	m_pLoadStack->addWidget(m_pAutoLoad);
	m_pLoadStack->addWidget(m_pLoadIndicator);
	m_pLoadStack->setCurrentWidget(m_pAutoLoad);
	m_RefreshIcon = CSandMan::GetIcon("Refresh");
	m_WarningIcon = CSandMan::GetIcon("Warning");
	m_StopIcon = CSandMan::GetIcon("Stop");
	m_pRefreshButton = new QPushButton(m_RefreshIcon, tr("Refresh"), this);

	m_pLeaveHistory = new QPushButton(tr("Return to Filtered View"), this);
	m_pLeaveHistory->hide();
	connect(m_pLeaveHistory, &QPushButton::clicked, this, [this]() {
		m_FileHistoryKey.clear();
		ApplyFilter();
	});
	ToolLayout->addWidget(m_pLeaveHistory);
	ToolLayout->addWidget(SearchButton);
	ToolLayout->addWidget(m_pFilterScope);
	ToolLayout->addWidget(m_pFinder, 1);
	ToolLayout->addWidget(LoadControl);
	ToolLayout->addWidget(m_pRefreshButton);
	ToolLayout->addWidget(m_pViewOptionsButton);
	MainLayout->addLayout(ToolLayout);
	MainLayout->addWidget(ViewOptionsWidget);

	m_pTree = new QTreeWidgetEx(this);
	m_pTree->setColumnCount(8);
	m_pTree->setHeaderLabels(QStringList()
		<< tr("File / Evidence")
		<< tr("Version")
		<< tr("Captured")
		<< tr("Operation")
		<< tr("State")
		<< tr("Size")
		<< tr("Process")
		<< tr("Hash / Blob"));
	m_pTree->setAlternatingRowColors(theConf->GetBool("Options/AltRowColors", false));
	m_pTree->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_pTree->setSelectionMode(QAbstractItemView::ExtendedSelection);
	m_pTree->setUniformRowHeights(true);
	m_pTree->setSortingEnabled(true);
	m_pTree->setExpandsOnDoubleClick(false);
	m_pTree->setContextMenuPolicy(Qt::CustomContextMenu);
	m_pFinder->SetTree(m_pTree);
	MainLayout->addWidget(m_pTree, 1);

	QHBoxLayout* LimitsLayout = new QHBoxLayout();
	m_pLimits = new QLabel(this);
	m_pLimits->setWordWrap(true);
	QPushButton* ConfigureLimitsButton = new QPushButton(
		CSandMan::GetIcon("Settings"),
		tr("Configure Limits and Options..."), this);
	LimitsLayout->addWidget(m_pLimits, 1);
	LimitsLayout->addWidget(ConfigureLimitsButton);
	MainLayout->addLayout(LimitsLayout);

	QHBoxLayout* BottomLayout = new QHBoxLayout();
	m_pStatus = new QLabel(this);
	m_pCacheStatus = new QLabel(this);
	m_pCacheStatus->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
	m_pSelectionStatus = new QLabel(m_pHighlightSame->isChecked()
		? tr("Selected: 0; Highlighted: 0") : tr("Selected: 0"), this);
	m_pSelectionStatus->setToolTip(tr(
		"Visible selected rows and total rows matching any selected SHA-256 "
		"hash, including selected matches."));
	m_pRemoveHistory = new QPushButton(
		CSandMan::GetIcon("Erase"), tr("Remove Retained Versions..."), this);
	m_pOpenFolder = new QPushButton(CSandMan::GetIcon("Folder"), tr("Open Evidence Folder"), this);
	QPushButton* CloseButton = new QPushButton(tr("Close"), this);
	m_pOpenFolder->setEnabled(false);

	BottomLayout->addWidget(m_pStatus, 1);
	BottomLayout->addWidget(m_pCacheStatus);
	BottomLayout->addWidget(m_pSelectionStatus);
	BottomLayout->addWidget(m_pRemoveHistory);
	BottomLayout->addWidget(m_pOpenFolder);
	BottomLayout->addWidget(CloseButton);
	MainLayout->addLayout(BottomLayout);

	connect(m_pRefreshButton, SIGNAL(clicked(bool)), this, SLOT(Reload()));
	connect(m_pViewOptionsButton, &QToolButton::toggled,
		this, [ViewOptionsWidget](bool Expanded) {
			ViewOptionsWidget->setVisible(Expanded);
		});
	connect(m_pHighlightSame, &QCheckBox::toggled,
		this, [this](bool) { UpdateSelection(); });
	for (QCheckBox* Check : { m_pShowModify, m_pShowClose, m_pShowDeleteOnClose,
			m_pShowDelete, m_pShowReplace, m_pShowMigrate,
			m_pShowAvailable, m_pShowPending, m_pShowFinalized })
		connect(Check, &QCheckBox::toggled,
			this, [this](bool) { ApplyFilter(); });
	connect(m_pHideEmpty, &QCheckBox::toggled,
		this, [this](bool) {
			if (!m_TrackFileViewAdjusting)
				m_TrackFileHideEmptyOverride = false;
			ApplyFilter();
		});
	connect(m_pHideReused, &QCheckBox::toggled,
		this, [this](bool) {
			if (!m_TrackFileViewAdjusting)
				m_TrackFileHideReusedOverride = false;
			ApplyFilter();
		});
	connect(m_pMergeRenamed, &QCheckBox::toggled,
		this, [this](bool) { RebuildTree(true); });
	connect(m_pGroupByParent, &QCheckBox::toggled,
		this, [this](bool) { RebuildTree(true); });
	connect(SearchButton, SIGNAL(toggled(bool)),
		m_pFilterScope, SLOT(setVisible(bool)));
	connect(m_pFilterScope, SIGNAL(currentIndexChanged(int)), this, SLOT(UpdateFilterScope()));
	connect(m_pTree, SIGNAL(itemSelectionChanged()), this, SLOT(UpdateSelection()));
	connect(m_pTree, SIGNAL(itemDoubleClicked(QTreeWidgetItem*, int)), this, SLOT(OpenEvidenceFolder()));
	connect(m_pTree, SIGNAL(customContextMenuRequested(const QPoint&)), this, SLOT(ShowContextMenu(const QPoint&)));
	connect(m_pTree->header(), SIGNAL(sortIndicatorChanged(int, Qt::SortOrder)),
		this, SLOT(SortHistory(int, Qt::SortOrder)));
	connect(m_pRemoveHistory, SIGNAL(clicked(bool)), this, SLOT(RemoveHistory()));
	connect(m_pOpenFolder, SIGNAL(clicked(bool)), this, SLOT(OpenEvidenceFolder()));
	connect(ConfigureLimitsButton, SIGNAL(clicked(bool)), this, SLOT(ConfigureLimits()));
	connect(CloseButton, SIGNAL(clicked(bool)), this, SLOT(close()));

	m_pCacheValidationWatcher = new QFutureWatcher<QString>(this);
	connect(m_pCacheValidationWatcher, &QFutureWatcher<QString>::finished,
		this, &CFileHistoryWindow::CacheValidationFinished);
	m_pScanWatcher = new QFutureWatcher<SRetainedVersionsScanResult>(this);
	connect(m_pScanWatcher,
		&QFutureWatcher<SRetainedVersionsScanResult>::finished,
		this, &CFileHistoryWindow::ScanFinished);
	m_pAutoLoadTimer = new QTimer(this);
	m_pAutoLoadTimer->setSingleShot(true);
	m_pAutoLoadTimer->setInterval(1000);
	connect(m_pAutoLoadTimer, &QTimer::timeout, this, [this]() {
		if (m_pAutoLoad->isChecked() && !isMinimized() && !m_Loading && !m_CacheChecking
				&& (!m_Loaded || m_CacheDirty))
			Reload();
	});
	connect(m_pAutoLoad, &QCheckBox::toggled, this, [this](bool Checked) {
		if (Checked && (!m_Loaded || m_CacheDirty))
			m_pAutoLoadTimer->start();
		else if (!Checked)
			m_pAutoLoadTimer->stop();
	});
	m_pHistoryWatcher = new CRetainedVersionsWatcher(this);
	RestartHistoryWatcher();
	m_pReloadProgressTimer = new QTimer(this);
	m_pReloadProgressTimer->setInterval(100);
	connect(m_pReloadProgressTimer, &QTimer::timeout,
		this, &CFileHistoryWindow::UpdateReloadProgress);
	m_pCacheAttentionTimer = new QTimer(this);
	m_pCacheAttentionTimer->setInterval(500);
	connect(m_pCacheAttentionTimer, &QTimer::timeout, this, [this]() {
		m_CacheAttentionPhase = !m_CacheAttentionPhase;
		m_pRefreshButton->setIcon(
			m_CacheAttentionPhase ? m_WarningIcon : m_RefreshIcon);
	});

	m_pCopyCell = new QAction(CPanelView::m_CopyCell, this);
	m_pCopyRow = new QAction(CPanelView::m_CopyRow, this);
	m_pCopyPanel = new QAction(CPanelView::m_CopyPanel, this);
	m_pCopyRow->setShortcut(QKeySequence::Copy);
	m_pCopyRow->setShortcutContext(Qt::WidgetWithChildrenShortcut);
	addAction(m_pCopyRow);
	connect(m_pCopyCell, SIGNAL(triggered(bool)), this, SLOT(CopyCell()));
	connect(m_pCopyRow, SIGNAL(triggered(bool)), this, SLOT(CopyRow()));
	connect(m_pCopyPanel, SIGNAL(triggered(bool)), this, SLOT(CopyPanel()));

	QAction* ResizeColumnsAction = new QAction(
		tr("Resize All Columns to Contents"), this);
	ResizeColumnsAction->setShortcut(
		QKeySequence(QStringLiteral("Ctrl+Shift++")));
	ResizeColumnsAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
	addAction(ResizeColumnsAction);
	connect(ResizeColumnsAction, &QAction::triggered, this,
		[this, Tabs, FileChanges]() {
			if (Tabs->currentWidget() == FileChanges)
				FileChanges->ResizeColumns();
			else
				ResizeColumns();
		});

	QByteArray Geometry = theConf->GetBlob("FileHistoryWindow/Window_Geometry");
	if (Geometry.isEmpty())
		resize(1100, 600);
	else
		restoreGeometry(Geometry);
	if (!m_pTree->header()->restoreState(
			theConf->GetBlob("FileHistoryWindow/Tree_Columns"))) {
		m_pTree->setColumnWidth(0, 400);
		m_pTree->setColumnWidth(1, 80);
		m_pTree->setColumnWidth(2, 180);
		m_pTree->setColumnWidth(3, 110);
		m_pTree->setColumnWidth(4, 160);
		m_pTree->setColumnWidth(5, 90);
		m_pTree->setColumnWidth(7, 300);
	}

	connect(FileChanges, &CFileStateHistoryWidget::TrackFiles, this,
		[this, Tabs, RetainedVersions](const QStringList& Hashes,
			const QStringList& FileNames) {
			QDir RetainedArtifacts(QDir(m_pBox->GetFileRoot()).filePath(
				"FileHistory\\Artifacts"));
			if (!m_pBox->GetBool("FileVersioning", true, true, true) ||
					!RetainedArtifacts.exists() ||
					RetainedArtifacts.entryList(
						QDir::Dirs | QDir::NoDotAndDotDot).isEmpty()) {
				QMessageBox::information(this, tr("Retained File Versions"), tr(
					"Retained file history is disabled or no retained evidence "
					"exists for this sandbox."));
				return;
			}
			QStringList Values = Hashes;
			for (const QString& FileName : FileNames)
				AppendUniqueCaseInsensitive(Values, FileName);
			QString Expression;
			HistoryWindowUtils::EFilterBuildResult Result =
				HistoryWindowUtils::BuildSelectionFilter(
					Values, false, Expression);
			if (Result == HistoryWindowUtils::eFilterTooLarge) {
				QMessageBox::warning(this, tr("Retained File Versions"), tr(
					"The selected hashes and file names are too large to create "
					"a safe regular-expression filter."));
				return;
			}
			if (Result != HistoryWindowUtils::eFilterReady)
				return;
			Tabs->setCurrentWidget(RetainedVersions);
			PrepareTrackFileView();
			int Scope = Hashes.isEmpty() ? ePathField
				: FileNames.isEmpty() ? eHashField : eAllFields;
			int ScopeIndex = m_pFilterScope->findData(Scope);
			if (ScopeIndex >= 0)
				m_pFilterScope->setCurrentIndex(ScopeIndex);
			m_SelectionExcludePattern.clear();
			m_pFinder->SetSearchText(Expression, true);
		});

	m_pFinder->Open();
	QTimer::singleShot(100, this, [this]() {
		if (m_pAutoLoad->isChecked() && !isMinimized() && !m_LoadRequested && !m_Loaded
				&& !m_Loading && !m_CacheChecking) {
			Reload();
		}
	});
}


CFileHistoryWindow::~CFileHistoryWindow()
{
	if (m_EvidenceCancel)
		m_EvidenceCancel->store(true);
	if (m_pHistoryWatcher) {
		m_pHistoryWatcher->Terminate();
		delete m_pHistoryWatcher;
		m_pHistoryWatcher = NULL;
	}
	if (m_ReloadCancel)
		m_ReloadCancel->store(true);
	if (m_CacheValidationCancel)
		m_CacheValidationCancel->store(true);
	if (m_pScanWatcher)
		m_pScanWatcher->cancel();
	if (m_pCacheValidationWatcher)
		m_pCacheValidationWatcher->cancel();
	theConf->SetBlob("FileHistoryWindow/Window_Geometry", saveGeometry());
	theConf->SetBlob("FileHistoryWindow/Tree_Columns", m_pTree->header()->saveState());
	theConf->SetValue("FileHistoryWindow/LastTab", m_LastTab);
	theConf->SetValue("FileHistoryWindow/HideEmptyFiles",
		m_TrackFileHideEmptyOverride ? m_TrackFileHideEmptyValue
			: m_pHideEmpty->isChecked());
	theConf->SetValue("FileHistoryWindow/HideReusedFiles",
		m_TrackFileHideReusedOverride ? m_TrackFileHideReusedValue
			: m_pHideReused->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/MergeRenamedPaths", m_pMergeRenamed->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/GroupByParentFolder", m_pGroupByParent->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/HighlightSameHash", m_pHighlightSame->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowModify", m_pShowModify->isChecked());
	theConf->SetValue("FileHistoryWindow/ShowClose", m_pShowClose->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowDeleteOnClose",
		m_pShowDeleteOnClose->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowDelete", m_pShowDelete->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowReplace", m_pShowReplace->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowMigrate", m_pShowMigrate->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowAvailable", m_pShowAvailable->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowPending", m_pShowPending->isChecked());
	theConf->SetValue(
		"FileHistoryWindow/ShowFinalized", m_pShowFinalized->isChecked());
	theConf->SetValue("FileHistoryWindow/AutoLoad", m_pAutoLoad->isChecked());
}

void CFileHistoryWindow::SetProgressVisible(bool Visible)
{
	if (Visible)
		m_pLoadStack->setCurrentWidget(m_pLoadIndicator);
	else
		m_pLoadStack->setCurrentWidget(m_pAutoLoad);
}


void CFileHistoryWindow::SetHistoryTab(int Index)
{
	if (Index < 0 || Index >= 2)
		return;
	m_pTabs->setCurrentIndex(Index);
}


void CFileHistoryWindow::closeEvent(QCloseEvent* e)
{
	Q_UNUSED(e);
	emit Closed();
	deleteLater();
}


void CFileHistoryWindow::changeEvent(QEvent* e)
{
	QDialog::changeEvent(e);
	if (e->type() != QEvent::WindowStateChange || !m_pAutoLoadTimer)
		return;
	if (isMinimized())
		m_pAutoLoadTimer->stop();
	else if (m_pAutoLoad->isChecked() && (!m_Loaded || m_CacheDirty))
		m_pAutoLoadTimer->start();
}


void CFileHistoryWindow::SetLoadingState(bool Loading)
{
	if (Loading) {
		m_pRefreshButton->setIcon(m_StopIcon);
		m_pRefreshButton->setText(tr("Abort"));
		m_pRefreshButton->setEnabled(true);
		m_pViewOptionsButton->setEnabled(false);
		m_pMergeRenamed->setEnabled(false);
		m_pGroupByParent->setEnabled(false);
		SetProgressVisible(true);
		m_pLoadIndicator->setText(
			m_Loaded ? tr("Refreshing...") : tr("Loading..."));
		if (m_pReloadProgressTimer)
			m_pReloadProgressTimer->start();
	}
	else {
		m_pRefreshButton->setIcon(m_RefreshIcon);
		m_pRefreshButton->setText(tr("Refresh"));
		m_pRefreshButton->setEnabled(true);
		m_pViewOptionsButton->setEnabled(true);
		m_pMergeRenamed->setEnabled(true);
		m_pGroupByParent->setEnabled(true);
		SetProgressVisible(false);
		if (m_pReloadProgressTimer)
			m_pReloadProgressTimer->stop();
	}
	m_pRefreshButton->repaint();
	m_pLoadIndicator->repaint();
}


void CFileHistoryWindow::RestartHistoryWatcher()
{
	if (m_pHistoryWatcher)
		m_HistoryGeneration = m_pHistoryWatcher->Start(QDir::cleanPath(
			m_pBox->GetFileRoot() + "\\FileHistory"));
}


void CFileHistoryWindow::SetCacheStatus(
	const QString& Status, const QString& ToolTip)
{
	m_pCacheStatus->setText(Status);
	m_pCacheStatus->setToolTip(ToolTip.isEmpty() ? Status : ToolTip);
}


void CFileHistoryWindow::SetCacheAttention(bool Attention)
{
	if (!m_pCacheAttentionTimer)
		return;
	if (Attention) {
		m_pRefreshButton->setToolTip(tr(
			"Refresh retained versions because the cache is stale."));
		if (!m_pCacheAttentionTimer->isActive()) {
			m_CacheAttentionPhase = false;
			m_pRefreshButton->setIcon(m_RefreshIcon);
			m_pCacheAttentionTimer->start();
		}
	}
	else {
		m_pCacheAttentionTimer->stop();
		m_CacheAttentionPhase = false;
		m_pRefreshButton->setIcon(m_RefreshIcon);
		m_pRefreshButton->setToolTip(QString());
	}
}


void CFileHistoryWindow::UpdateReloadProgress()
{
	if (!m_Loading || !m_ReloadProgressCurrent ||
			!m_ReloadProgressTotal)
		return;
	int Current = m_ReloadProgressCurrent->load();
	int Total = m_ReloadProgressTotal->load();
	QString Prefix = m_Loaded ? tr("Refreshing...") : tr("Loading...");
	m_pLoadIndicator->setText(Total >= 0
		? tr("%1 %2 / %3 files").arg(Prefix).arg(Current).arg(Total)
		: Prefix);
	m_pLoadIndicator->repaint();
}


void CFileHistoryWindow::ApplyLoadedData(
	const SRetainedVersionsData& Data, bool PreserveState)
{
	QSet<QString> CollapsedItems;
	bool HadParents = m_pTree->topLevelItemCount() > 0;
	if (PreserveState) {
		foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
			if (Item->data(0, eIsEvidence).toBool() || Item->isExpanded())
				continue;
			QString Prefix = Item->data(0, eIsGroup).toBool()
				? QStringLiteral("group:") : QStringLiteral("path:");
			CollapsedItems.insert(
				Prefix + Item->data(0, eLogicalPath).toString().toLower());
		}
	}

	++m_EvidenceRevision;
	m_PathLineages = Data.PathLineages;
	m_pTree->setSortingEnabled(false);
	m_pTree->clear();
	m_EvidenceItems.clear();

	QString HistoryPath = QDir::cleanPath(
		m_pBox->GetFileRoot() + "\\FileHistory");
	for (const SRetainedVersionRecord& Record : Data.Records) {
		QString LogicalPath = Record.LogicalPath;
		if (LogicalPath.isEmpty())
			LogicalPath = tr("(Unknown path) [%1]").arg(Record.Artifact);

		QString Captured = FormatFileTime(Record.Timestamp);
		if (Captured.isEmpty() && Record.TimestampFallback > 0)
			Captured = QDateTime::fromMSecsSinceEpoch(
				Record.TimestampFallback).toLocalTime().toString(
					QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));

		QString State = Record.State;
		QString SizeText;
		if (Record.HasSize)
			SizeText = FormatFileHistorySize(Record.Size);

		QString Process = Record.ProcessName;
		if (!Record.Pid.isEmpty())
			Process += Process.isEmpty() ? tr("PID %1").arg(Record.Pid)
				: tr(" (PID %1)").arg(Record.Pid);

		QString BinaryPath = Record.BinaryPath.isEmpty()
			? QString() : QDir(HistoryPath).filePath(Record.BinaryPath);
		QString MetadataPath = Record.MetadataPath.isEmpty()
			? QString() : QDir(HistoryPath).filePath(Record.MetadataPath);
		QString EvidencePath = !BinaryPath.isEmpty()
			? BinaryPath : MetadataPath;

		CHistoryTreeItem* Item = new CHistoryTreeItem();
		m_EvidenceItems.append(Item);
		Item->setData(0, eLineage, Record.Lineage);
		Item->setText(0, Record.Pending
			? tr("Pending version") : tr("Captured version"));
		Item->setText(2, Captured);
		if (Record.CapturedSort)
			Item->setData(2, eSortValue, Record.CapturedSort);
		if (Record.Timestamp.size() == 16)
			Item->setData(2, eCaptureFraction, Record.Timestamp.toULongLong(nullptr, 16) % 10000);
		Item->setText(3, Record.Operation);
		Item->setText(4, State.isEmpty() ? tr("Available") : State);
		Item->setText(5, SizeText);
		if (Record.HasSize)
			Item->setData(5, eSortValue, Record.Size);
		Item->setText(6, Process);

		Item->setData(0, eFolderPath, QFileInfo(EvidencePath).absolutePath());
		Item->setData(0, eBinaryPath, BinaryPath);
		Item->setData(0, eMetadataPath, MetadataPath);
		Item->setData(0, eLogicalPath, LogicalPath);
		Item->setData(0, eTruePath, Record.TruePath);
		Item->setData(0, eOperation, Record.Operation);
		Item->setData(0, eProcess, Process);
		Item->setData(0, eState,
			State.isEmpty() ? tr("Available") : State);
		Item->setData(0, eSize, SizeText);
		Item->setData(0, eDate, Captured);
		Item->setData(0, eExtension, QFileInfo(LogicalPath).suffix());
		Item->setData(0, eProcessName, Record.ProcessName);
		Item->setData(0, eIsEmpty, Record.IsEmpty);
		Item->setData(0, eIsReused, Record.Reused);
		Item->setData(0, eIsPending, Record.Pending);

		if (!Record.Hash.isEmpty()) {
			QString BlobPath = QDir::cleanPath(
				HistoryPath + "\\Blobs\\" + Record.Hash + ".bin");
			QString HashDisplay = Record.Hash;
			if (Record.BlobAvailable)
				HashDisplay += Record.Reused
					? tr(" (reused blob)") : tr(" (blob)");
			Item->setText(7, HashDisplay);
			Item->setData(0, eHashValue, Record.Hash);
			Item->setData(0, eHash, HashDisplay);
			Item->setToolTip(7,
				tr("SHA-256: %1\nBlob: %2\nContent reused: %3")
					.arg(Record.Hash)
					.arg(Record.BlobAvailable
						? BlobPath : tr("(not available)"))
					.arg(Record.Reused ? tr("yes") : tr("no")));
		}
		Item->setData(0, eIsEvidence, true);
		Item->setToolTip(0, tr("Artifact: %1\nBinary: %2\nMetadata: %3")
			.arg(Record.Artifact,
				BinaryPath.isEmpty() ? tr("(missing)") : BinaryPath,
				MetadataPath.isEmpty() ? tr("(missing)") : MetadataPath));
		if (BinaryPath.isEmpty())
			Item->setText(4, State.isEmpty()
				? tr("Metadata only") : State + tr(" (metadata only)"));
		else if (!Record.MetadataValid)
			Item->setText(4, tr("Missing or invalid metadata"));
		Item->setData(0, eState, Item->text(4));
	}

	RebuildTree(false);
	foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
		if (Item->data(0, eIsEvidence).toBool())
			continue;
		QString Prefix = Item->data(0, eIsGroup).toBool()
			? QStringLiteral("group:") : QStringLiteral("path:");
		Item->setExpanded(!PreserveState || !HadParents ||
			!CollapsedItems.contains(
				Prefix + Item->data(0, eLogicalPath).toString().toLower()));
	}
	ApplyFilter();

	const ULONG* Base = FileVersioningFindPreset(
		m_pBox->GetText("FileVersioningPreset", QString(), true, true, true).toStdWString().c_str())->Values;
	auto Limit = [this](const QString& Key, ULONG Default) {
		return quint64(qMax<qint64>(0, m_pBox->GetNum64(Key, Default, true, true)));
	};
	const quint64 MaxVersions = Limit("FileVersioningMaxTotalVersions", Base[FV_TOTAL_VERSIONS]);
	const quint64 MaxVersionsPerFile = Limit("FileVersioningMaxVersionsPerFile", Base[FV_PER_FILE]);
	const quint64 MaxSizeKB = Limit("FileVersioningMaxTotalSizeKB", Base[FV_TOTAL_KB]);
	const quint64 MaxFileSizeKB = Limit("FileVersioningMaxFileSizeKB", Base[FV_FILE_KB]);
	m_pLimits->setText(tr("Usage / limits: %1 / %2 non-empty versions; "
		"%3 / %4 limit-accounted size; %5 stored after content reuse. "
		"Default: %6 non-empty versions per file; %7 per capture.")
		.arg(QString::number(Data.UsedVersions))
		.arg(FormatCountLimit(MaxVersions))
		.arg(FormatFileHistorySize(Data.AccountedSize))
		.arg(FormatLimitKB(MaxSizeKB))
		.arg(FormatFileHistorySize(Data.StoredSize))
		.arg(FormatCountLimit(MaxVersionsPerFile))
		.arg(FormatLimitKB(MaxFileSizeKB)));
	QStringList Reached;
	if (MaxVersions && Data.UsedVersions >= MaxVersions)
		Reached.append(tr("total version count"));
	if (MaxSizeKB && Data.AccountedSize / 1024 >= MaxSizeKB)
		Reached.append(tr("total size"));
	if (!Reached.isEmpty())
		m_pLimits->setText(m_pLimits->text() + tr(" Limit reached: %1. "
			"Review the limits before capturing more non-empty versions.").arg(Reached.join(", ")));
	m_pLimits->setToolTip(tr("FileVersioningLimit rules can override the per-file default. "
		"Renamed paths may share a count. Check the total limits, capture size and exclusions "
		"if versions are missing. Current usage cannot explain earlier capture decisions."));
	m_pRemoveHistory->setEnabled(QDir(HistoryPath).exists());
	m_Loaded = true;
}


void CFileHistoryWindow::Reload()
{
	m_LoadRequested = true;
	m_pAutoLoadTimer->stop();
	if (m_Loading) {
		m_AbortRequested = true;
		if (m_ReloadCancel)
			m_ReloadCancel->store(true);
		return;
	}

	if (!m_Loaded) {
		SRetainedVersionsData Cached;
		if (RetainedVersionsCache::Read(
				m_pBox->GetFileRoot(), Cached) &&
				!Cached.Fingerprint.isEmpty()) {
			ApplyLoadedData(Cached, false);
			m_pRefreshButton->setEnabled(true);
			m_CacheFingerprint = Cached.Fingerprint;
			m_CacheDirty = false;
			m_CacheChecking = true;
			SetCacheStatus(tr("Cache: checking..."), tr(
				"The cached retained-version list is being validated against "
				"the FileHistory archive."));
			m_pLoadIndicator->setText(tr("Checking cached history..."));
			SetProgressVisible(true);
			StartCacheValidation();
			return;
		}
	}
	StartFullReload();
}


void CFileHistoryWindow::StartCacheValidation()
{
	if (m_CacheValidationCancel)
		m_CacheValidationCancel->store(true);
	m_CacheValidationCancel =
		std::shared_ptr<std::atomic_bool>(new std::atomic_bool(false));
	QString HistoryPath = QDir::cleanPath(
		m_pBox->GetFileRoot() + "\\FileHistory");
	std::shared_ptr<std::atomic_bool> Cancel = m_CacheValidationCancel;
	m_pCacheValidationWatcher->setFuture(QtConcurrent::run(
		[HistoryPath, Cancel]() {
			return RetainedVersionsCache::CalculateFingerprint(
				HistoryPath, Cancel.get());
		}));
}


void CFileHistoryWindow::CacheValidationFinished()
{
	if (!m_CacheChecking)
		return;
	QString Fingerprint = m_pCacheValidationWatcher->result();
	bool AutoLoad = m_pAutoLoad->isChecked();
	m_CacheChecking = false;
	SetProgressVisible(false);
	if (!Fingerprint.isEmpty() &&
			Fingerprint == m_CacheFingerprint && !m_CacheDirty) {
		m_RefreshPromptShown = false;
		SetCacheAttention(false);
		SetCacheStatus(tr("Cache: valid"), tr(
			"Loaded retained versions from the box-local cache."));
		return;
	}

	m_CacheDirty = true;
	if (AutoLoad) {
		if (!isMinimized())
			StartFullReload();
		return;
	}
	SetCacheAttention(true);
	SetCacheStatus(tr("Cache: stale"), tr(
		"Retained file history changed; the cached list is stale."));
	PromptForRefresh();
}


void CFileHistoryWindow::StartFullReload()
{
	m_pAutoLoadTimer->stop();
	if (m_pRefreshPrompt)
		m_pRefreshPrompt->close();
	m_ReloadStartedWithDirty = m_CacheDirty;
	if (m_CacheValidationCancel)
		m_CacheValidationCancel->store(true);
	m_CacheChecking = false;
	m_CacheDirty = false;
	m_CacheFingerprint.clear();
	m_AbortRequested = false;
	SetCacheAttention(false);
	m_ReloadProgressCurrent =
		std::shared_ptr<std::atomic<int>>(new std::atomic<int>(0));
	m_ReloadProgressTotal =
		std::shared_ptr<std::atomic<int>>(new std::atomic<int>(-1));
	m_Loading = true;
	SetCacheStatus(tr("Cache: refreshing..."), tr(
		"The retained-version cache will be replaced after a stable "
		"FileHistory scan."));
	SetLoadingState(true);

	QString HistoryPath = QDir::cleanPath(
		m_pBox->GetFileRoot() + "\\FileHistory");
	bool CleanOrphans = m_pBox->GetActiveProcessCount() == 0;
	m_ReloadCancel =
		std::shared_ptr<std::atomic_bool>(new std::atomic_bool(false));
	std::shared_ptr<std::atomic_bool> Cancel = m_ReloadCancel;
	std::shared_ptr<std::atomic<quint64>> ChangeSequence =
		m_pHistoryWatcher ? m_pHistoryWatcher->ChangeSequenceState()
		: std::shared_ptr<std::atomic<quint64>>();
	std::shared_ptr<std::atomic_bool> NotificationsSuppressed =
		m_pHistoryWatcher ? m_pHistoryWatcher->NotificationSuppressionState()
		: std::shared_ptr<std::atomic_bool>();
	m_pScanWatcher->setFuture(QtConcurrent::run(
		ScanRetainedVersions, HistoryPath, CleanOrphans, Cancel,
		m_ReloadProgressCurrent, m_ReloadProgressTotal, ChangeSequence,
		NotificationsSuppressed));
}


void CFileHistoryWindow::HistoryChanged(quint64 Generation, quint64 Sequence)
{
	if (Generation != m_HistoryGeneration)
		return;
	if (Sequence <= m_HistoryChangeSequenceFloor)
		return;
	if (!m_Loaded && !m_Loading)
		return;
	m_CacheDirty = true;
	if (m_Loading || m_CacheChecking)
		return;
	if (m_pAutoLoad->isChecked()) {
		m_pAutoLoadTimer->start();
		return;
	}
	SetCacheAttention(true);
	SetCacheStatus(tr("Cache: stale"), tr(
		"Retained file history changed; the cached list is stale."));
	QTimer::singleShot(0, this, [this]() { PromptForRefresh(); });
}


void CFileHistoryWindow::PromptForRefresh()
{
	if (m_pAutoLoad->isChecked()) {
		if (m_CacheDirty && !m_Loading && !m_CacheChecking)
			m_pAutoLoadTimer->start();
		return;
	}
	if (m_RefreshPromptShown || !m_CacheDirty || m_Loading ||
			m_CacheChecking)
		return;
	m_RefreshPromptShown = true;
	QMessageBox* Prompt = new QMessageBox(QMessageBox::Question, "Sandboxie-Plus",
			tr("The retained file history changed since the cached list was "
				"saved. Refresh it now?"),
			QMessageBox::Yes | QMessageBox::No, this);
	m_pRefreshPrompt = Prompt;
	Prompt->setDefaultButton(QMessageBox::No);
	Prompt->setEscapeButton(QMessageBox::No);
	Prompt->setAttribute(Qt::WA_DeleteOnClose);
	Prompt->setWindowModality(Qt::NonModal);
	connect(Prompt, &QDialog::finished, this, [this](int Result) {
		m_pRefreshPrompt.clear();
		if (Result == QMessageBox::Yes && m_CacheDirty && !m_Loading && !m_CacheChecking)
			StartFullReload();
	});
	Prompt->show();
}


void CFileHistoryWindow::ScanFinished()
{
	SRetainedVersionsScanResult Result = m_pScanWatcher->result();
	bool Cancelled = m_AbortRequested ||
		(m_ReloadCancel && m_ReloadCancel->load());
	bool ChangedDuringReload = m_pHistoryWatcher &&
		m_pHistoryWatcher->ChangeSequence() != Result.ChangeSequence;
	m_Loading = false;
	m_AbortRequested = false;
	SetLoadingState(false);
	if (Cancelled) {
		if (m_ReloadStartedWithDirty || ChangedDuringReload) {
			m_CacheDirty = true;
			SetCacheAttention(true);
			SetCacheStatus(tr("Cache: refresh aborted"), tr(
				"Refresh aborted; the displayed retained-version list is stale."));
		}
		else
			SetCacheStatus(tr("Cache: refresh aborted"), tr("Refresh aborted."));
		return;
	}
	if (Result.TooLarge) {
		m_CacheDirty = true;
		SetCacheAttention(false);
		SetCacheStatus(tr("Cache: too many items"), tr(
			"More than %1 retained versions were found. The list was not loaded "
			"to keep SandMan responsive.").arg(
				RetainedVersionsCache::MaximumRecords));
		return;
	}
	if (ChangedDuringReload || !Result.Complete || !Result.Stable) {
		m_CacheDirty = true;
		SetCacheAttention(true);
		SetCacheStatus(tr("Cache: refresh required"), tr(
			"File history changed during refresh; refresh again to retry."));
		if (m_pAutoLoad->isChecked() && Result.Complete
				&& (ChangedDuringReload || !Result.Stable))
			m_pAutoLoadTimer->start();
		return;
	}

	ApplyLoadedData(Result.Data, true);
	m_CacheFingerprint = Result.Data.Fingerprint;
	m_CacheDirty = false;
	m_HistoryChangeSequenceFloor = Result.ChangeSequence;
	m_RefreshPromptShown = false;
	SetCacheAttention(false);
	if (!RetainedVersionsCache::Write(
			m_pBox->GetFileRoot(), Result.Data))
		SetCacheStatus(tr("Cache: not saved"), tr(
			"Retained versions loaded, but the cache could not be saved."));
	else
		SetCacheStatus(tr("Cache: valid"), tr(
			"Retained versions were refreshed and the box-local cache was saved."));
}


void CFileHistoryWindow::ReloadAfterHistoryCleanup()
{
	RestartHistoryWatcher();
	Reload();
}


void CFileHistoryWindow::RebuildTree(bool PreserveState)
{
	int SortColumn = m_pTree->header()->sortIndicatorSection();
	Qt::SortOrder SortOrder = m_pTree->header()->sortIndicatorOrder();
	if (SortColumn < 0 || SortColumn >= m_pTree->columnCount()) {
		SortColumn = 0;
		SortOrder = Qt::AscendingOrder;
	}
	QSet<QString> CollapsedGroups;
	QSet<QString> CollapsedPaths;
	QSet<QString> SelectedGroups;
	QSet<QString> SelectedPaths;
	QSet<QString> SelectedGroupPaths;
	QSet<QTreeWidgetItem*> SelectedEvidence;
	QTreeWidgetItem* CurrentEvidence = NULL;
	QString CurrentGroup;
	QString CurrentPath;
	QString CurrentGroupPath;
	if (PreserveState) {
		QTreeWidgetItem* CurrentItem = m_pTree->currentItem();
		if (CurrentItem) {
			if (CurrentItem->data(0, eIsEvidence).toBool())
				CurrentEvidence = CurrentItem;
			else if (CurrentItem->data(0, eIsGroup).toBool()) {
				CurrentGroup = CurrentItem->data(
					0, eLogicalPath).toString().toLower();
				if (CurrentItem->childCount() > 0)
					CurrentGroupPath = CurrentItem->child(0)->data(
						0, eLogicalPath).toString().toLower();
			}
			else
				CurrentPath = CurrentItem->data(
					0, eLogicalPath).toString().toLower();
		}
		foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
			if (Item->data(0, eIsEvidence).toBool()) {
				if (Item->isSelected())
					SelectedEvidence.insert(Item);
				continue;
			}
			if (Item->data(0, eIsGroup).toBool()) {
				QString Group = Item->data(
					0, eLogicalPath).toString().toLower();
				if (!Item->isExpanded())
					CollapsedGroups.insert(Group);
				if (Item->isSelected())
					SelectedGroups.insert(Group);
				if (Item->isSelected()) {
					for (int Index = 0; Index < Item->childCount(); ++Index) {
						QTreeWidgetItem* PathItem = Item->child(Index);
						for (int ChildIndex = 0;
								ChildIndex < PathItem->childCount(); ++ChildIndex) {
							SelectedGroupPaths.insert(PathItem->child(
								ChildIndex)->data(
									0, eLogicalPath).toString().toLower());
						}
					}
				}
				continue;
			}
			for (int Index = 0; Index < Item->childCount(); ++Index) {
				QString Path = Item->child(Index)->data(
					0, eLogicalPath).toString().toLower();
				if (!Item->isExpanded())
					CollapsedPaths.insert(Path);
				if (Item->isSelected())
					SelectedPaths.insert(Path);
			}
		}
	}

	bool SignalsBlocked = m_pTree->blockSignals(true);
	bool HeaderSignalsBlocked = m_pTree->header()->blockSignals(true);
	m_pTree->setSortingEnabled(false);
	foreach(QTreeWidgetItem* Item, m_EvidenceItems) {
		QTreeWidgetItem* Parent = Item->parent();
		if (Parent)
			Parent->takeChild(Parent->indexOfChild(Item));
		else {
			int Index = m_pTree->indexOfTopLevelItem(Item);
			if (Index >= 0)
				m_pTree->takeTopLevelItem(Index);
		}
	}
	m_pTree->clear();

	QMap<QString, QTreeWidgetItem*> PathItems;
	foreach(QTreeWidgetItem* Item, m_EvidenceItems) {
		QString LogicalPath = Item->data(0, eLogicalPath).toString();
		QString PathKey = LogicalPath.toLower();
		QString Lineage = Item->data(0, eLineage).toString();
		QString GroupKey = !m_pMergeRenamed->isChecked() || Lineage.isEmpty()
			? QStringLiteral("path:") + PathKey
			: QStringLiteral("lineage:") + Lineage;
		QTreeWidgetItem* PathItem = PathItems.value(GroupKey);
		if (!PathItem) {
			PathItem = new CHistoryTreeItem(m_pTree);
			PathItem->setText(0, LogicalPath);
			PathItem->setData(0, Qt::ToolTipRole, LogicalPath);
			PathItem->setIcon(0, CSandMan::GetIcon("File"));
			PathItem->setData(0, eFolderPath,
				Item->data(0, eFolderPath));
			PathItem->setData(0, eLogicalPath, LogicalPath);
			PathItem->setData(0, eExtension,
				QFileInfo(LogicalPath).suffix());
			PathItem->setData(0, eIsEvidence, false);
			PathItem->setData(0, eIsGroup, false);
			PathItem->setData(0, eLineage, Lineage);
			PathItems.insert(GroupKey, PathItem);
		}
		PathItem->addChild(Item);
	}

	auto AddSize = [](quint64& Total, quint64 Size) {
		const quint64 MaximumSize = ~quint64(0);
		Total = Size > MaximumSize - Total ? MaximumSize : Total + Size;
	};
	for (auto ItemIt = PathItems.constBegin();
			ItemIt != PathItems.constEnd(); ++ItemIt) {
		QTreeWidgetItem* Item = ItemIt.value();
		quint64 LatestDate = 0;
		quint64 AccountedPathSize = 0;
		quint64 StoredPathSize = 0;
		QString LatestPath = Item->data(0, eLogicalPath).toString();
		QSet<QString> LogicalPaths;
		bool HasSize = false;
		for (int ChildIndex = 0; ChildIndex < Item->childCount(); ++ChildIndex) {
			QTreeWidgetItem* Child = Item->child(ChildIndex);
			quint64 ChildDate = Child->data(2, eSortValue).toULongLong();
			QString ChildPath = Child->data(0, eLogicalPath).toString();
			if (!ChildPath.isEmpty())
				LogicalPaths.insert(ChildPath);
			if (ChildDate >= LatestDate && !ChildPath.isEmpty()) {
				LatestDate = ChildDate;
				LatestPath = ChildPath;
				Item->setData(0, eFolderPath,
					Child->data(0, eFolderPath));
			}
			if (Child->data(5, eSortValue).isValid()) {
				quint64 ChildSize =
					Child->data(5, eSortValue).toULongLong();
				if (!Child->data(0, eBinaryPath).toString().isEmpty()) {
					AddSize(AccountedPathSize, ChildSize);
					if (!Child->data(0, eIsReused).toBool())
						AddSize(StoredPathSize, ChildSize);
				}
				HasSize = true;
			}
		}
		Item->setText(1, QString::number(Item->childCount()));
		Item->setData(1, eSortValue, Item->childCount());
		if (!Item->data(0, eLineage).toString().isEmpty()
				&& LogicalPaths.size() > 1) {
			QStringList Paths = LogicalPaths.values();
			Paths.sort(Qt::CaseInsensitive);
			Item->setText(0, LatestPath);
			Item->setData(0, eLogicalPath, LatestPath);
			Item->setData(0, eExtension, QFileInfo(LatestPath).suffix());
			Item->setToolTip(0,
				tr("Rename-linked paths:\n%1")
					.arg(Paths.join(QLatin1Char('\n'))));
		}
		if (LatestDate) {
			Item->setData(2, eSortValue, LatestDate);
			Item->setText(2, QDateTime::fromMSecsSinceEpoch(
				(qint64)LatestDate).toString(
					QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")));
		}
		if (HasSize) {
			Item->setData(5, eSortValue, StoredPathSize);
			Item->setText(5, FormatFileHistorySize(StoredPathSize));
			if (StoredPathSize != AccountedPathSize)
				Item->setToolTip(5,
					tr("Stored size: %1\nLimit-accounted size: %2")
						.arg(FormatFileHistorySize(StoredPathSize))
						.arg(FormatFileHistorySize(AccountedPathSize)));
		}
	}

	if (m_pGroupByParent->isChecked()) {
		QMap<QString, QTreeWidgetItem*> FolderItems;
		for (auto ItemIt = PathItems.constBegin();
				ItemIt != PathItems.constEnd(); ++ItemIt) {
			QTreeWidgetItem* PathItem = ItemIt.value();
			QString FolderPath = QDir::toNativeSeparators(
				QFileInfo(PathItem->data(0, eLogicalPath).toString()).path());
			if (FolderPath == QStringLiteral("."))
				FolderPath = tr("(No parent folder)");
			QString FolderKey = FolderPath.toLower();
			QTreeWidgetItem* FolderItem = FolderItems.value(FolderKey);
			if (!FolderItem) {
				FolderItem = new CHistoryTreeItem(m_pTree);
				FolderItem->setText(0, FolderPath);
				FolderItem->setIcon(0, CSandMan::GetIcon("Folder"));
				FolderItem->setData(0, eLogicalPath, FolderPath);
				FolderItem->setData(0, eIsEvidence, false);
				FolderItem->setData(0, eIsGroup, true);
				FolderItems.insert(FolderKey, FolderItem);
			}
			int TopIndex = m_pTree->indexOfTopLevelItem(PathItem);
			if (TopIndex >= 0)
				FolderItem->addChild(m_pTree->takeTopLevelItem(TopIndex));
		}
        for (auto FolderIt = FolderItems.constBegin();
                FolderIt != FolderItems.constEnd(); ++FolderIt) {
            QTreeWidgetItem* FolderItem = FolderIt.value();
            int Versions = 0;
            quint64 LatestDate = 0;
            quint64 StoredFolderSize = 0;
            QString EvidenceFolder;
            for (int Index = 0; Index < FolderItem->childCount(); ++Index) {
                QTreeWidgetItem* PathItem = FolderItem->child(Index);
                Versions += PathItem->childCount();
                quint64 PathDate = PathItem->data(2,
                    eSortValue).toULongLong();
                if (PathDate >= LatestDate) {
                    LatestDate = PathDate;
                    EvidenceFolder = PathItem->data(
                        0, eFolderPath).toString();
                }
                AddSize(StoredFolderSize,
                    PathItem->data(5, eSortValue).toULongLong());
            }
            FolderItem->setData(0, eFolderPath, EvidenceFolder);
            FolderItem->setText(1, QString::number(Versions));
			FolderItem->setData(1, eSortValue, Versions);
			FolderItem->setText(5, FormatFileHistorySize(StoredFolderSize));
			FolderItem->setData(5, eSortValue, StoredFolderSize);
			if (LatestDate) {
				FolderItem->setText(2, QDateTime::fromMSecsSinceEpoch(
					(qint64)LatestDate).toString(
						QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")));
				FolderItem->setData(2, eSortValue, LatestDate);
			}
			FolderItem->setData(0, Qt::ToolTipRole,
				tr("%1\nContains %2 retained file path(s).")
					.arg(FolderItem->text(0))
					.arg(FolderItem->childCount()));
		}
	}

	for (auto ItemIt = PathItems.constBegin();
			ItemIt != PathItems.constEnd(); ++ItemIt) {
		QTreeWidgetItem* PathItem = ItemIt.value();
		PathItem->sortChildren(2, Qt::DescendingOrder);
		for (int ChildIndex = 0;
				ChildIndex < PathItem->childCount(); ++ChildIndex) {
			QTreeWidgetItem* Child = PathItem->child(ChildIndex);
			int Version = PathItem->childCount() - ChildIndex;
			Child->setText(1, QString::number(Version));
			Child->setData(1, eSortValue, Version);
		}
	}
	m_pTree->setSortingEnabled(true);
	m_pTree->sortItems(SortColumn, SortOrder);
	SortHistory(SortColumn, SortOrder);

	if (PreserveState) {
		QTreeWidgetItem* RestoredCurrent = NULL;
		foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
			if (Item->data(0, eIsEvidence).toBool()) {
				Item->setSelected(SelectedEvidence.contains(Item));
				if (Item == CurrentEvidence)
					RestoredCurrent = Item;
				continue;
			}
			if (Item->data(0, eIsGroup).toBool()) {
				QString Group = Item->data(
					0, eLogicalPath).toString().toLower();
				Item->setExpanded(!CollapsedGroups.contains(Group));
				Item->setSelected(SelectedGroups.contains(Group));
				if (!CurrentGroup.isEmpty() && Group == CurrentGroup)
					RestoredCurrent = Item;
				continue;
			}
			bool Collapsed = false;
			bool Selected = false;
			for (int Index = 0; Index < Item->childCount(); ++Index) {
				QString Path = Item->child(Index)->data(
					0, eLogicalPath).toString().toLower();
				Collapsed |= CollapsedPaths.contains(Path);
				Selected |= SelectedPaths.contains(Path);
				Selected |= !m_pGroupByParent->isChecked()
					&& SelectedGroupPaths.contains(Path);
				if (!CurrentPath.isEmpty() && Path == CurrentPath)
					RestoredCurrent = Item;
				if (!m_pGroupByParent->isChecked()
						&& !CurrentGroupPath.isEmpty()
						&& Path == CurrentGroupPath)
					RestoredCurrent = Item;
			}
			Item->setExpanded(!Collapsed);
			Item->setSelected(Selected);
		}
		if (RestoredCurrent)
			m_pTree->setCurrentItem(
				RestoredCurrent, 0, QItemSelectionModel::NoUpdate);
	}
	m_pTree->blockSignals(SignalsBlocked);
	m_pTree->header()->blockSignals(HeaderSignalsBlocked);
	if (PreserveState)
		ApplyFilter();
}


void CFileHistoryWindow::ResizeColumns()
{
	for (int Column = 0; Column < m_pTree->columnCount(); ++Column)
		m_pTree->resizeColumnToContents(Column);
}


void CFileHistoryWindow::SortHistory(int Column, Qt::SortOrder Order)
{
	if (!m_pTree->isSortingEnabled())
		return;

	m_pTree->invisibleRootItem()->sortChildren(Column, Order);
	for (int Index = 0; Index < m_pTree->topLevelItemCount(); ++Index)
		SortTreeChildren(m_pTree->topLevelItem(Index), Column, Order);
}


void CFileHistoryWindow::SetFilter(
	const QRegularExpression& RegExp, int Options, int Column)
{
	Q_UNUSED(Options);
	Q_UNUSED(Column);

	m_FilterExp = RegExp;
	m_FileHistoryKey.clear();
	ApplyFilter();
}


void CFileHistoryWindow::UpdateFilterScope()
{
	m_FileHistoryKey.clear();
	ApplyFilter();
}


void CFileHistoryWindow::ApplyFilter()
{
	bool SingleFile = !m_FileHistoryKey.isEmpty();
	m_pLeaveHistory->setVisible(SingleFile);
	int Scope = m_pFilterScope->currentData().toInt();
	bool FilterEmpty = m_FilterExp.pattern().isEmpty();
	bool HideEmpty = m_pHideEmpty->isChecked();
	bool HideReused = m_pHideReused->isChecked();
	bool SelectionExclude = !m_SelectionExcludePattern.isEmpty()
		&& m_FilterExp.pattern() == m_SelectionExcludePattern;
	int TotalFiles = 0;
	int TotalEvidence = 0;
	int ListedFiles = 0;
	int ListedEvidence = 0;
	int EmptyEvidence = 0;
	int ReusedEvidence = 0;

	QList<QTreeWidgetItem*> Groups;
	QList<QTreeWidgetItem*> Paths;
	foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
		if (Item->data(0, eIsEvidence).toBool())
			continue;
		if (Item->data(0, eIsGroup).toBool())
			Groups.append(Item);
		else
			Paths.append(Item);
	}
	TotalFiles = Paths.count();

	foreach(QTreeWidgetItem* PathItem, Paths) {
		TotalEvidence += PathItem->childCount();
		QTreeWidgetItem* GroupItem = PathItem->parent();
		bool GroupMatches = GroupItem && !FilterEmpty
			&& m_FilterExp.match(FilterValue(GroupItem, Scope)).hasMatch();
		bool PathMatches = FilterEmpty
			|| GroupMatches
			|| m_FilterExp.match(FilterValue(PathItem, Scope)).hasMatch();
		bool ChildMatches = false;

		for (int ChildIndex = 0; ChildIndex < PathItem->childCount(); ++ChildIndex) {
			QTreeWidgetItem* Child = PathItem->child(ChildIndex);
			QString Operation = Child->data(0, eOperation).toString();
			bool OperationMatches = true;
			if (Operation.compare("modify", Qt::CaseInsensitive) == 0
					|| Operation.compare("checkpoint", Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowModify->isChecked();
			else if (Operation.compare("close", Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowClose->isChecked();
			else if (Operation.compare("delete-on-close",
					Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowDeleteOnClose->isChecked();
			else if (Operation.compare("delete", Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowDelete->isChecked();
			else if (Operation.compare("replace", Qt::CaseInsensitive) == 0
					|| Operation.compare("save", Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowReplace->isChecked();
			else if (Operation.compare("migrate", Qt::CaseInsensitive) == 0)
				OperationMatches = m_pShowMigrate->isChecked();
			QString State = Child->data(0, eState).toString();
			bool StateMatches = true;
			if (Child->data(0, eIsPending).toBool())
				StateMatches = m_pShowPending->isChecked();
			else if (State.startsWith("finalized", Qt::CaseInsensitive))
				StateMatches = m_pShowFinalized->isChecked();
			else if (State.compare(tr("Available"),
					Qt::CaseInsensitive) == 0)
				StateMatches = m_pShowAvailable->isChecked();
			bool IsEmpty = Child->data(0, eIsEmpty).toBool();
			bool IsReused = Child->data(0, eIsReused).toBool();
			if (IsEmpty)
				++EmptyEvidence;
			if (IsReused)
				++ReusedEvidence;
			bool Match = !HideEmpty
				|| !IsEmpty;
			Match = Match && (!HideReused || !IsReused);
			Match = Match && OperationMatches && StateMatches;
			bool ChildFilterMatches = FilterEmpty
				|| m_FilterExp.match(FilterValue(Child, Scope)).hasMatch();
			Match = Match && (SelectionExclude
				? ChildFilterMatches
				: (PathMatches || ChildFilterMatches));
			// Temporarily bypass every filter without changing saved view preferences.
			if (SingleFile)
				Match = FileHistoryKey(Child) == m_FileHistoryKey;
			Child->setHidden(!Match);
			ChildMatches |= Match;
			if (Match)
				++ListedEvidence;
		}
		PathItem->setHidden(!ChildMatches);
		if (SingleFile && ChildMatches)
			PathItem->setExpanded(true);
		if (ChildMatches)
			++ListedFiles;
	}
	foreach(QTreeWidgetItem* GroupItem, Groups) {
		bool HasVisiblePath = false;
		for (int Index = 0; Index < GroupItem->childCount(); ++Index)
			HasVisiblePath |= !GroupItem->child(Index)->isHidden();
		GroupItem->setHidden(!HasVisiblePath);
		if (SingleFile && HasVisiblePath)
			GroupItem->setExpanded(true);
	}

	m_pHideEmpty->setToolTip(
		tr("Hide %1 retained 0-byte evidence item(s).")
			.arg(EmptyEvidence));
	m_pHideReused->setToolTip(
		tr("Hide %1 retained evidence item(s) whose content reused an "
			"existing blob.").arg(ReusedEvidence));
	m_pStatus->setText(
		tr("Listed: %1 of %2 file(s), %3 of %4 evidence item(s)")
			.arg(ListedFiles).arg(TotalFiles)
			.arg(ListedEvidence).arg(TotalEvidence));
	UpdateSelection();
}


void CFileHistoryWindow::UpdateHashHighlight(
	int& SelectedCount, int& HighlightedCount)
{
	SelectedCount = 0;
	HighlightedCount = 0;
	QSet<QString> SelectedHashes;
	if (m_pHighlightSame->isChecked()) {
		foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
			if (!Item->data(0, eIsEvidence).toBool())
				continue;
			QString Hash = Item->data(0, eHashValue).toString();
			if (IsSha256(Hash))
				SelectedHashes.insert(Hash.toLower());
		}
	}
	QBrush MatchBrush(theGUI->m_DarkTheme
		? QColor(125, 105, 0) : QColor(255, 248, 190));

	foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
		if (!Item->isHidden() && Item->isSelected())
			++SelectedCount;
		if (!Item->data(0, eIsEvidence).toBool())
			continue;
		QString Hash = Item->data(0, eHashValue).toString();
		bool Match = IsSha256(Hash)
			&& SelectedHashes.contains(Hash.toLower());
		for (int Column = 0; Column < m_pTree->columnCount(); ++Column)
			Item->setBackground(Column, Match ? MatchBrush : QBrush());
		if (!Item->isHidden() && Match)
			++HighlightedCount;
	}
}


void CFileHistoryWindow::UpdateSelection()
{
	int SelectedCount;
	int HighlightedCount;
	UpdateHashHighlight(SelectedCount, HighlightedCount);
	m_pSelectionStatus->setText(m_pHighlightSame->isChecked()
		? tr("Selected: %1; Highlighted: %2")
			.arg(SelectedCount).arg(HighlightedCount)
		: tr("Selected: %1").arg(SelectedCount));
	QTreeWidgetItem* Item = m_pTree->currentItem();
	m_pOpenFolder->setEnabled(
		Item && !Item->data(0, eFolderPath).toString().isEmpty());
}


void CFileHistoryWindow::OpenEvidenceFolder()
{
	QTreeWidgetItem* Item = m_pTree->currentItem();
	if (!Item)
		return;

	QString Path = Item->data(0, eFolderPath).toString();
	if (!Path.isEmpty())
		QDesktopServices::openUrl(QUrl::fromLocalFile(Path));
}


void CFileHistoryWindow::ShowContextMenu(const QPoint& Pos)
{
	QTreeWidgetItem* Item = m_pTree->itemAt(Pos);
	if (!Item)
		return;

	if (!Item->isSelected()) {
		m_pTree->clearSelection();
		Item->setSelected(true);
	}
	int Column = m_pTree->columnAt(Pos.x());
	if (Column < 0)
		Column = 0;
	m_pTree->setCurrentItem(
		Item, Column, QItemSelectionModel::NoUpdate);
	QMenu Menu(this);
	Menu.setToolTipsVisible(true);
	if (Item->data(0, eIsEvidence).toBool()) {
		int PendingCount = 0;
		QStringList EvidencePaths =
			GetSelectedEvidencePaths(&PendingCount);
		bool HasEvidence = !EvidencePaths.isEmpty() || PendingCount != 0;
		QMenu* OpenExternal = Menu.addMenu(
			CSandMan::GetIcon("EditIni"), tr("Open in External Editor"));
		QAction* OpenEditor = OpenExternal->addAction(tr("Unsandboxed"));
		OpenEditor->setEnabled(HasEvidence);
		connect(OpenEditor, SIGNAL(triggered(bool)),
			this, SLOT(OpenEvidenceInEditor()));

		QAction* OpenSandboxedEditor = OpenExternal->addAction(
			CSandMan::GetIcon("Run"), tr("Sandboxed"));
		OpenSandboxedEditor->setEnabled(HasEvidence);
		connect(OpenSandboxedEditor, SIGNAL(triggered(bool)),
			this, SLOT(OpenEvidenceInSandboxedEditor()));

		QString CompareCommand = theConf->GetString(
			"FileHistoryWindow/CompareCommand").trimmed();
		int CompareArguments = CompareArgumentCount(CompareCommand);
		int EvidenceCount = (int)EvidencePaths.count();
		int SelectedCount = (int)m_pTree->selectedItems().count();
		bool AllSelectedEvidence = PendingCount == 0
			&& EvidenceCount == SelectedCount;
		QAction* Save = Menu.addAction(tr("Save As..."));
		Save->setEnabled(AllSelectedEvidence && EvidenceCount == 1 && !m_EvidenceCancel);
		Save->setToolTip(tr("Save an independent copy to a new file outside the sandbox."));
		connect(Save, &QAction::triggered, this, [this]() { ProcessEvidence(false, true); });
		if (AllSelectedEvidence && EvidenceCount > 0 && CompareArguments >= 2) {
			QMenu* CompareMenu = Menu.addMenu(tr("Compare"));
			CompareMenu->setToolTipsVisible(true);
			if (EvidenceCount == 1) {
				SSelectedEvidence Current = SelectedEvidence(Item);
				SSelectedEvidence Previous, Next;
				QString Key = FileHistoryKey(Item);
				for (QTreeWidgetItem* Candidate : m_EvidenceItems) {
					if (Candidate->data(0, eIsPending).toBool() || FileHistoryKey(Candidate) != Key)
						continue;
					SSelectedEvidence Other = SelectedEvidence(Candidate);
					if (Other.Path.isEmpty() || Other.Path == Current.Path)
						continue;
					if (Other < Current && (Previous.Path.isEmpty() || Previous < Other))
						Previous = Other;
					if (Current < Other && (Next.Path.isEmpty() || Other < Next))
						Next = Other;
				}
				for (bool Earlier : { true, false }) {
					QMenu* Adjacent = CompareMenu->addMenu(Earlier
						? tr("With Previous Version") : tr("With Next Version"));
					QStringList Pair = Earlier ? QStringList{ Previous.Path, Current.Path }
						: QStringList{ Current.Path, Next.Path };
					Adjacent->setEnabled(!Pair.contains(QString()));
					Adjacent->menuAction()->setToolTip(tr("Compare captured versions in chronological order, including hidden versions."));
					QAction* Outside = Adjacent->addAction(tr("Unsandboxed"));
					QAction* Inside = Adjacent->addAction(CSandMan::GetIcon("Run"), tr("Sandboxed"));
					connect(Outside, &QAction::triggered, this,
						[this, Pair]() { CompareEvidence(false, 0, Pair); });
					connect(Inside, &QAction::triggered, this,
						[this, Pair]() { CompareEvidence(true, 0, Pair); });
				}
			}
			if (EvidenceCount > 1 && EvidenceCount <= CompareArguments) {
				QAction* CompareUnsandboxed = CompareMenu->addAction(tr("Unsandboxed"));
				QAction* CompareSandboxed = CompareMenu->addAction(
					CSandMan::GetIcon("Run"), tr("Sandboxed"));
				connect(CompareUnsandboxed, &QAction::triggered, this,
					[this]() { CompareEvidence(false); });
				connect(CompareSandboxed, &QAction::triggered, this,
					[this]() { CompareEvidence(true); });
				CompareMenu->addSeparator();
			}
			for (int Reference = 1; Reference <= 2; ++Reference) {
				bool Available = true;
				foreach(QTreeWidgetItem* Selected, m_pTree->selectedItems()) {
					QString Path = GetComparisonReference(Selected, Reference == 2);
					if (Path.isEmpty() || !QFileInfo(Path).isFile()) {
						Available = false;
						break;
					}
				}
				QMenu* ReferenceMenu = CompareMenu->addMenu(Reference == 1
					? tr("With Current Host File") : tr("With Current Sandbox Copy"));
				ReferenceMenu->setToolTipsVisible(true);
				ReferenceMenu->menuAction()->setToolTip(Available
					? tr("Compare each selected version separately, with the current file as argument 1.")
					: tr("A current comparison file is unavailable for one or more selected versions."));
				ReferenceMenu->setEnabled(Available);
				QAction* Outside = ReferenceMenu->addAction(tr("Unsandboxed"));
				QAction* Inside = ReferenceMenu->addAction(
					CSandMan::GetIcon("Run"), tr("Sandboxed"));
				if (Reference == 1)
					Inside->setToolTip(tr("Copies the current host file into the sandbox for comparison. "
						"The temporary copy remains until the sandbox contents are deleted."));
				connect(Outside, &QAction::triggered, this,
					[this, Reference]() { CompareEvidence(false, Reference); });
				connect(Inside, &QAction::triggered, this,
					[this, Reference]() { CompareEvidence(true, Reference); });
			}
		}
	}

	QAction* Batch = Menu.addAction(tr("Batch Save As..."));
	Batch->setEnabled(!m_EvidenceCancel && !Item->data(0, eIsGroup).toBool());
	connect(Batch, &QAction::triggered, this, [this]() { ProcessEvidence(false, true, true); });
	QMenu* Verify = Menu.addMenu(tr("Verify Integrity (SHA-256)"));
	Verify->setEnabled(!m_EvidenceCancel && !m_EvidenceItems.isEmpty());
	QAction* VerifySelected = Verify->addAction(tr("Selected Versions"));
	VerifySelected->setEnabled(Item->data(0, eIsEvidence).toBool());
	connect(VerifySelected, &QAction::triggered, this, [this]() { ProcessEvidence(false, false); });
	connect(Verify->addAction(tr("All Versions (Including Hidden)")), &QAction::triggered,
		this, [this]() { ProcessEvidence(true, false); });

	QStringList FullPathRules;
	QStringList FileNameRules;
	QStringList ExtensionRules;
	QStringList ProcessRules;
	bool HasFileNameSelection = false;
	bool HasFolderNameSelection = false;
	foreach(QTreeWidgetItem* Selected, m_pTree->selectedItems()) {
		if (Selected->isHidden())
			continue;
		QString LogicalPath = Selected->data(0, eLogicalPath).toString();
		bool HasLogicalPath = !LogicalPath.isEmpty()
			&& !LogicalPath.startsWith(QLatin1Char('('));
		if (Selected->data(0, eIsGroup).toBool())
			HasFolderNameSelection = true;
		else if (HasLogicalPath)
			HasFileNameSelection = true;
		if (HasLogicalPath) {
			AppendUniqueCaseInsensitive(FullPathRules, LogicalPath);
			QFileInfo FileInfo(LogicalPath);
			QString FileName = FileInfo.fileName();
			if (!FileName.isEmpty()) {
				AppendUniqueCaseInsensitive(FileNameRules,
					QStringLiteral("*\\") + FileName);
			}
			QString Extension = FileInfo.suffix();
			if (!Extension.isEmpty()) {
				AppendUniqueCaseInsensitive(ExtensionRules,
					QStringLiteral("*.") + Extension);
			}
		}

		QString ProcessName = Selected->data(0, eProcessName).toString();
		if (!ProcessName.isEmpty()) {
			QString ImageName = QFileInfo(ProcessName).fileName();
			if (ImageName.isEmpty())
				ImageName = ProcessName;
			AppendUniqueCaseInsensitive(ProcessRules,
				ImageName + QStringLiteral(",*"));
		}
	}
	QString NameOnlyLabel = HasFolderNameSelection && !HasFileNameSelection
		? tr("Folder Name Only")
		: HasFolderNameSelection
			? tr("File or Folder Name Only")
			: tr("File Name Only");
	QStringList LocalExclusions = m_pBox->GetTextList(
		"FileVersioningExclude", false, false, false);
	auto LocalMatches = [&LocalExclusions](const QStringList& Candidates) {
		QStringList Matches;
		foreach(const QString& Candidate, Candidates) {
			foreach(const QString& Existing, LocalExclusions) {
				if (Candidate.compare(Existing, Qt::CaseInsensitive) == 0) {
					AppendUniqueCaseInsensitive(Matches, Existing);
					break;
				}
			}
		}
		return Matches;
	};
	QStringList LocalFullPathRules = LocalMatches(FullPathRules);
	QStringList LocalFileNameRules = LocalMatches(FileNameRules);
	QStringList LocalExtensionRules = LocalMatches(ExtensionRules);
	QStringList LocalProcessRules = LocalMatches(ProcessRules);
	if (!LocalFullPathRules.isEmpty() || !LocalFileNameRules.isEmpty() ||
			!LocalExtensionRules.isEmpty() || !LocalProcessRules.isEmpty()) {
		QMenu* RemoveExcludeMenu = Menu.addMenu(
			CSandMan::GetIcon("Close"), tr("Remove Exclusion"));
		QAction* RemoveFullPath = RemoveExcludeMenu->addAction(tr("Full Path"));
		QAction* RemoveFileName = RemoveExcludeMenu->addAction(NameOnlyLabel);
		QAction* RemoveExtension = RemoveExcludeMenu->addAction(tr("Extension"));
		QAction* RemoveProcess = RemoveExcludeMenu->addAction(tr("Process"));
		RemoveFullPath->setEnabled(!LocalFullPathRules.isEmpty());
		RemoveFileName->setEnabled(!LocalFileNameRules.isEmpty());
		RemoveExtension->setEnabled(!LocalExtensionRules.isEmpty());
		RemoveProcess->setEnabled(!LocalProcessRules.isEmpty());
		connect(RemoveFullPath, &QAction::triggered, this,
			[this, LocalFullPathRules]() { RemoveExcludeRules(LocalFullPathRules); });
		connect(RemoveFileName, &QAction::triggered, this,
			[this, LocalFileNameRules]() { RemoveExcludeRules(LocalFileNameRules); });
		connect(RemoveExtension, &QAction::triggered, this,
			[this, LocalExtensionRules]() { RemoveExcludeRules(LocalExtensionRules); });
		connect(RemoveProcess, &QAction::triggered, this,
			[this, LocalProcessRules]() { RemoveExcludeRules(LocalProcessRules); });
	}

	QAction* OpenFolder = Menu.addAction(
		CSandMan::GetIcon("Folder"), tr("Open Evidence Folder"));
	connect(OpenFolder, SIGNAL(triggered(bool)),
		this, SLOT(OpenEvidenceFolder()));

	Menu.addSeparator();
	QAction* UseFilter = Menu.addAction(tr("Use as Filter"));
	QAction* ExcludeFilter = Menu.addAction(tr("Exclude from View"));
	QMenu* ExcludeMenu = Menu.addMenu(
		CSandMan::GetIcon("Close"), tr("Exclude from Capture"));
	const QString ExcludeCaptureTip = tr(
		"Exclude matching paths from future retained-version captures. "
		"Existing retained versions are not removed.");
	ExcludeMenu->menuAction()->setToolTip(ExcludeCaptureTip);
	QAction* ExcludeFullPath = ExcludeMenu->addAction(tr("Full Path"));
	QAction* ExcludeFileName = ExcludeMenu->addAction(NameOnlyLabel);
	QAction* ExcludeExtension = ExcludeMenu->addAction(tr("Extension"));
	QAction* ExcludeProcess = ExcludeMenu->addAction(tr("Process"));
	for (QAction* Action : { ExcludeFullPath, ExcludeFileName,
			ExcludeExtension, ExcludeProcess })
		Action->setToolTip(ExcludeCaptureTip);
	ExcludeFullPath->setEnabled(!FullPathRules.isEmpty());
	ExcludeFileName->setEnabled(!FileNameRules.isEmpty());
	ExcludeExtension->setEnabled(!ExtensionRules.isEmpty());
	ExcludeProcess->setEnabled(!ProcessRules.isEmpty());
	connect(ExcludeFullPath, &QAction::triggered, this,
		[this, FullPathRules]() { AddExcludeRules(FullPathRules); });
	connect(ExcludeFileName, &QAction::triggered, this,
		[this, FileNameRules]() { AddExcludeRules(FileNameRules); });
	connect(ExcludeExtension, &QAction::triggered, this,
		[this, ExtensionRules]() { AddExcludeRules(ExtensionRules); });
	connect(ExcludeProcess, &QAction::triggered, this,
		[this, ProcessRules]() { AddExcludeRules(ProcessRules); });
	QAction* History = Menu.addAction(tr("Show File History"));
	History->setEnabled(!Item->data(0, eIsGroup).toBool() && m_pTree->selectedItems().size() == 1);
	History->setToolTip(tr("Show all retained versions, including rename-linked paths, regardless of filters."));
	QString HistoryKey = FileHistoryKey(Item);
	connect(History, &QAction::triggered, this, [this, HistoryKey]() {
		m_FileHistoryKey = HistoryKey;
		ApplyFilter();
	});
	QAction* TrackFile = Menu.addAction(tr("Track Identical Content"));
	bool HasFilterValue = false;
	foreach(QTreeWidgetItem* Selected, m_pTree->selectedItems()) {
		if (!Selected->text(Column).isEmpty()) {
			HasFilterValue = true;
			break;
		}
	}
	UseFilter->setEnabled(HasFilterValue);
	ExcludeFilter->setEnabled(HasFilterValue);
	bool HasTrackHash = false;
	foreach(QTreeWidgetItem* Selected, m_pTree->selectedItems()) {
		if (IsSha256(Selected->data(0, eHashValue).toString())) {
			HasTrackHash = true;
			break;
		}
	}
	TrackFile->setEnabled(HasTrackHash);
	UseFilter->setToolTip(tr(
		"Hold Shift or Ctrl to combine this with the current view filter."));
	ExcludeFilter->setToolTip(tr(
		"Hold Shift or Ctrl to combine this with the current view filter."));
	TrackFile->setToolTip(tr(
		"Show every retained version matching the selected SHA-256 hashes."));
	connect(UseFilter, SIGNAL(triggered(bool)), this, SLOT(UseAsFilter()));
	connect(ExcludeFilter, SIGNAL(triggered(bool)), this, SLOT(ExcludeFromView()));
	connect(TrackFile, SIGNAL(triggered(bool)), this, SLOT(TrackFile()));
	Menu.addSeparator();
	m_pCopyCell->setEnabled(!Item->text(Column).isEmpty());
	m_pCopyRow->setEnabled(!m_pTree->selectedItems().isEmpty());
	m_pCopyPanel->setEnabled(m_pTree->topLevelItemCount() != 0);
	Menu.addAction(m_pCopyCell);
	Menu.addAction(m_pCopyRow);
	Menu.addAction(m_pCopyPanel);

	Menu.addSeparator();
	QAction* Delete = Menu.addAction(
		CSandMan::GetIcon("Erase"),
		m_pTree->selectedItems().count() > 1
			? tr("Delete Selected Retained Versions...")
			: Item->data(0, eIsEvidence).toBool()
				? tr("Delete This Retained Version...")
				: tr("Delete All Retained Versions for This File..."));
	connect(Delete, SIGNAL(triggered(bool)), this, SLOT(DeleteEvidence()));

	Menu.exec(m_pTree->viewport()->mapToGlobal(Pos));
}


void CFileHistoryWindow::AddExcludeRules(const QStringList& Rules)
{
	if (Rules.isEmpty())
		return;

	QStringList Existing = m_pBox->GetTextList(
		"FileVersioningExclude", true, false, true);
	QList<SB_STATUS> Results;
	QStringList Added;
	foreach(const QString& Rule, Rules) {
		if (Rule.isEmpty() || Existing.contains(Rule, Qt::CaseInsensitive))
			continue;
		SB_STATUS Status =
			m_pBox->AppendText("FileVersioningExclude", Rule);
		Results.append(Status);
		if (!Status.IsError()) {
			Existing.append(Rule);
			Added.append(Rule);
		}
	}
	if (Results.isEmpty()) {
		QMessageBox::information(this, "Sandboxie-Plus",
			tr("The selected retained-file exclusions already exist."));
		return;
	}
	theGUI->CheckResults(Results, this);
	if (!Added.isEmpty()) {
		m_pStatus->setText(
			tr("Added %1 exclusion rule(s) for the next sandbox run.")
				.arg(Added.count()));
	}
}


void CFileHistoryWindow::RemoveExcludeRules(const QStringList& Rules)
{
	if (Rules.isEmpty())
		return;

	QList<SB_STATUS> Results;
	QStringList Removed;
	foreach(const QString& Rule, Rules) {
		if (Rule.isEmpty())
			continue;
		SB_STATUS Status =
			m_pBox->DelValue("FileVersioningExclude", Rule);
		Results.append(Status);
		if (!Status.IsError())
			Removed.append(Rule);
	}
	if (Results.isEmpty())
		return;
	theGUI->CheckResults(Results, this);
	if (!Removed.isEmpty()) {
		m_pStatus->setText(
			tr("Removed %1 box-local exclusion rule(s).")
				.arg(Removed.count()));
	}
}


QStringList CFileHistoryWindow::GetSelectedEvidencePaths(
	int* PendingCount, bool SortByCaptureTime) const
{
	QList<SSelectedEvidence> SelectedPaths;
	if (PendingCount)
		*PendingCount = 0;
	QSet<QTreeWidgetItem*> Selected;
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems())
		Selected.insert(Item);
	auto AddItem = [&SelectedPaths, PendingCount, &Selected](
			QTreeWidgetItem* Item) {
		if (!Selected.contains(Item) || Item->isHidden()
				|| !Item->data(0, eIsEvidence).toBool())
			return;
		if (Item->data(0, eIsPending).toBool()) {
			if (PendingCount)
				++*PendingCount;
			return;
		}

		QString Path = Item->data(0, eBinaryPath).toString();
		if (!Path.isEmpty()) {
			bool Duplicate = false;
			foreach(const SSelectedEvidence& Existing, SelectedPaths) {
				if (Existing.Path.compare(Path, Qt::CaseInsensitive) == 0) {
					Duplicate = true;
					break;
				}
			}
			if (!Duplicate)
				SelectedPaths.append(SelectedEvidence(Item));
		}
	};
	foreach(QTreeWidgetItem* Item, TreeItems(m_pTree))
		AddItem(Item);
	if (SortByCaptureTime)
		std::sort(SelectedPaths.begin(), SelectedPaths.end());
	QStringList Paths;
	foreach(const SSelectedEvidence& Evidence, SelectedPaths)
		Paths.append(Evidence.Path);
	return Paths;
}


void CFileHistoryWindow::ProcessEvidence(bool All, bool SaveCopy, bool Batch)
{
	if (m_EvidenceCancel)
		return;
	if (m_Loading || m_CacheChecking || m_CacheDirty) {
		QMessageBox::information(this, tr("Retained File Versions"), tr("Refresh the history first."));
		return;
	}
	bool Preserve = false;
	bool Latest = false;
	const quint64 Revision = m_EvidenceRevision;
	const quint64 Generation = m_HistoryGeneration;
	const quint64 Sequence = m_pHistoryWatcher->ChangeSequence();
	if (Batch) {
		bool OnlyVersions = true;
		for (auto Item : m_pTree->selectedItems()) {
			if (Item->data(0, eIsGroup).toBool()) {
				QMessageBox::information(this, tr("Batch Save As"), tr("Select file or version rows, not folders."));
				return;
			}
			OnlyVersions &= Item->data(0, eIsEvidence).toBool();
		}
		QDialog Options(this);
		Options.setWindowTitle(tr("Batch Save As"));
		auto Layout = new QVBoxLayout(&Options);
		auto Mode = new QComboBox(&Options);
		if (OnlyVersions)
			Mode->addItem(tr("Selected versions"), false);
		Mode->addItem(tr("Latest available version per selected file (including hidden versions)"), true);
		Layout->addWidget(Mode);
		auto Structure = new QCheckBox(tr("Preserve original folders under the destination"), &Options);
		Layout->addWidget(Structure);
		Layout->addWidget(new QLabel(tr("Saves independent, versioned copies. Existing files will not be overwritten."), &Options));
		auto Buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &Options);
		Buttons->button(QDialogButtonBox::Ok)->setText(tr("Choose Folder..."));
		connect(Buttons, &QDialogButtonBox::accepted, &Options, &QDialog::accept);
		connect(Buttons, &QDialogButtonBox::rejected, &Options, &QDialog::reject);
		Layout->addWidget(Buttons);
		if (theGUI->SafeExec(&Options) != QDialog::Accepted)
			return;
		if (Revision != m_EvidenceRevision || Generation != m_HistoryGeneration ||
				Sequence != m_pHistoryWatcher->ChangeSequence() || m_Loading || m_CacheChecking || m_CacheDirty) {
			QMessageBox::warning(this, tr("Batch Save As"), tr("History changed. Select the versions again."));
			return;
		}
		Preserve = Structure->isChecked();
		Latest = Mode->currentData().toBool();
	}
	QList<SEvidenceTask> Tasks;
	auto Items = All ? m_EvidenceItems : m_pTree->selectedItems();
	if (Latest) {
		// Follow the displayed grouping, including the user's rename-merge choice.
		QMap<QTreeWidgetItem*, QTreeWidgetItem*> MostRecent;
		for (auto Item : Items)
			MostRecent.insert(Item->data(0, eIsEvidence).toBool() ? Item->parent() : Item, nullptr);
		for (auto Item : m_EvidenceItems) {
			auto Selected = MostRecent.find(Item->parent());
			if (Selected == MostRecent.end() || Item->data(0, eIsPending).toBool()
					|| Item->data(0, eBinaryPath).toString().isEmpty())
				continue;
			if (!Selected.value() || SelectedEvidence(Selected.value()) < SelectedEvidence(Item))
				Selected.value() = Item;
		}
		Items = MostRecent.values();
	}
	for (QTreeWidgetItem* Item : Items) {
		if (!Item) {
			Tasks.append(SEvidenceTask{ QString(), tr("No captured version available"), QString(), false, QString() });
			continue;
		}
		if (!Item->data(0, eIsEvidence).toBool())
			continue;
		Tasks.append(SEvidenceTask{ Item->data(0, eBinaryPath).toString(),
			Item->data(0, eLogicalPath).toString() + "  " + Item->text(2),
			Item->data(0, eHashValue).toString(), Item->data(0, eIsPending).toBool(),
			Batch ? ExportName(Item, Preserve) : QString() });
	}
	if (Tasks.isEmpty())
		return;
	const QString Root = QDir::cleanPath(m_pBox->GetFileRoot());
	if (!QDir::isAbsolutePath(Root)) {
		QMessageBox::warning(this, tr("Retained File Versions"), tr("The sandbox folder is unavailable."));
		return;
	}
	QString Destination;
	QStringList BoxFolders;
	if (SaveCopy) {
		QPointer<CFileHistoryWindow> Guard(this);
		QString Original;
		if (Batch)
			Destination = QFileDialog::getExistingDirectory(this, tr("Save Versions in Folder"), QDir::homePath(),
				QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
		else {
			if (Items.size() != 1 || Tasks.first().Pending || Tasks.first().Path.isEmpty())
				return;
			Original = GetComparisonReference(Items.first(), false);
			QString Name = QFileInfo(Original).fileName();
			if (!SafeExportName(Name))
				Name = QStringLiteral("Evidence.bin");
			Destination = QFileDialog::getSaveFileName(this, tr("Save Retained Version As a New File"),
				QDir::home().filePath(Name), QString(), nullptr, QFileDialog::DontConfirmOverwrite);
		}
		if (!Guard || Destination.isEmpty())
			return;
		Destination = QDir::fromNativeSeparators(Destination);
		// Recovery moves its source and may overwrite. Never substitute a raw copy when checks are required.
		auto Box = m_pBox.objectCast<CSandBoxPlus>();
		if (!Box || theAPI->GetBoxByName(m_pBox->GetName()) != m_pBox ||
				theGUI->IsDisableRecovery() || Box->IsRecoverySuspended() ||
				!CSandMan::GetFileCheckers(m_pBox).isEmpty()) {
			QMessageBox::warning(this, tr("Retained File Versions"),
				tr("Save As is unavailable when recovery is disabled or recovery checks are configured."));
			return;
		}
		if (m_Loading || m_CacheChecking || m_CacheDirty || Generation != m_HistoryGeneration || Revision != m_EvidenceRevision ||
				Sequence != m_pHistoryWatcher->ChangeSequence() || Root != QDir::cleanPath(m_pBox->GetFileRoot())) {
			QMessageBox::warning(this, tr("Retained File Versions"), tr("History changed. Select the version again."));
			return;
		}
		for (const auto& Configured : theAPI->GetAllBoxes()) {
			if (Configured && !Configured->GetFileRoot().isEmpty())
				BoxFolders.append(QDir::toNativeSeparators(QDir::cleanPath(Configured->GetFileRoot())));
		}
		static const QRegularExpression LocalFile(QStringLiteral("\\A[A-Za-z]:/[^:\\x00]*\\z"));
		bool Safe = LocalFile.match(Destination).hasMatch();
		if (Destination.size() > 3)
			for (const auto& Part : Destination.mid(3).split('/'))
				Safe &= SafeExportName(Part);
		if (!Safe || InBox(QDir::toNativeSeparators(Destination), BoxFolders)
				|| GetDriveTypeW((LPCWSTR)QDir::toNativeSeparators(Destination.left(3)).utf16()) != DRIVE_FIXED
				|| (!Batch && (Destination.compare(Original, Qt::CaseInsensitive) == 0 || QFileInfo::exists(Destination)))) {
			QMessageBox::warning(this, tr("Retained File Versions"),
				tr("Choose a new file on a local fixed drive outside the sandbox, not the original path."));
			return;
		}
	}

	auto Cancel = std::make_shared<std::atomic_bool>(false);
	m_EvidenceCancel = Cancel;
	auto Progress = new QProgressDialog(Batch ? tr("Saving versions...") :
		SaveCopy ? tr("Saving a copy...") : tr("Verifying SHA-256 hashes..."),
		tr("Cancel"), 0, Batch ? int(Tasks.size()) : 0, this);
	auto Completed = std::make_shared<std::atomic_int>(0);
	if (Batch) {
		auto Timer = new QTimer(Progress);
		connect(Timer, &QTimer::timeout, Progress, [Progress, Completed, Cancel]() {
			if (!Cancel->load())
				Progress->setValue(Completed->load());
		});
		Timer->start(100);
	}
	Progress->setWindowModality(Qt::WindowModal);
	connect(Progress, &QProgressDialog::canceled, this, [Cancel]() { Cancel->store(true); });
	Progress->show();
	auto Watcher = new QFutureWatcher<SEvidenceResults>(this);
	connect(Watcher, &QFutureWatcher<SEvidenceResults>::finished, this,
		[this, Watcher, Progress, Generation, Sequence, Revision, Tasks, Destination, Root, Cancel, Batch]() {
			Progress->hide();
			Progress->deleteLater();
			Watcher->deleteLater();
			m_EvidenceCancel.reset();
			const auto ReportData = Watcher->result();
			const auto& Results = ReportData.Status;
			if (Batch) {
				int Saved = 0;
				QStringList Details;
				for (int i = 0; i < Results.size(); ++i) {
					if (Results.at(i) == eSaved) {
						++Saved;
						const QString Output = QDir::toNativeSeparators(ReportData.Destinations.at(i));
						theGUI->OnFileRecovered(m_pBox->GetName(), Output, Tasks.at(i).Path);
						Details.append(tr("Saved: %1").arg(Output));
					}
					else
						Details.append(tr("Not saved: %1").arg(Tasks.at(i).Description));
				}
				QMessageBox Summary(Saved == Tasks.size() ? QMessageBox::Information : QMessageBox::Warning,
					tr("Batch Save As"), tr("Saved: %1\nFailed or unavailable: %2\nCancelled: %3")
						.arg(Saved).arg(Results.size() - Saved).arg(Tasks.size() - Results.size()),
					QMessageBox::Ok, this);
				if (!Details.isEmpty())
					Summary.setDetailedText(Details.join("\n"));
				Summary.exec();
				return;
			}
			if (!Destination.isEmpty() && Results.value(0, eSaveFailed) == eSaved) {
				theGUI->OnFileRecovered(m_pBox->GetName(), QDir::toNativeSeparators(Destination), Tasks.first().Path);
				return;
			}
			if (Cancel->load())
				return;
			if (!Destination.isEmpty()) {
				QMessageBox::warning(this, tr("Retained File Versions"),
					tr("Could not save the copy. Check the evidence and choose a writable, unused file name."));
				return;
			}
			if (Generation != m_HistoryGeneration || Revision != m_EvidenceRevision || Sequence != m_pHistoryWatcher->ChangeSequence()
					|| m_Loading || m_CacheChecking || m_CacheDirty || Root != QDir::cleanPath(m_pBox->GetFileRoot())) {
				QMessageBox::information(this, tr("Retained File Versions"),
					tr("History changed during verification. Refresh and verify again."));
				return;
			}
			QStringList Labels{ tr("Match"), tr("Mismatch"), tr("Missing"), tr("Unavailable or pending"), tr("No SHA-256") };
			QStringList Details, Summary;
			for (int i = 0; i < Results.size(); ++i) {
				if (Results.at(i) != eVerified)
					Details.append(Labels.at(Results.at(i)) + ": " + Tasks.at(i).Description);
			}
			for (int i = 0; i < Labels.size(); ++i)
				Summary.append(Labels.at(i) + ": " + QString::number(Results.count(EEvidenceResult(i))));
			QMessageBox Report(Details.isEmpty() ? QMessageBox::Information : QMessageBox::Warning,
				tr("Verify Integrity (SHA-256)"), tr("Compared with recorded hashes:\n%1").arg(Summary.join("\n")),
				QMessageBox::Ok, this);
			if (!Details.isEmpty())
				Report.setDetailedText(Details.join("\n"));
			Report.exec();
		});
	Watcher->setFuture(QtConcurrent::run([Tasks, Root, Destination, Cancel, Batch, Completed, BoxFolders]() {
		SEvidenceResults Results;
		auto Directory = OpenDirectory(Root);
		QString RootNT = Directory ? HandlePath(Directory.get()) : QString();
		QStringList BoxRoots = BoxFolders;
		BoxRoots.append(RootNT);
		for (const auto& Path : BoxFolders) {
			if (Cancel->load() || Path.size() < 3 || Path.mid(1, 2) != ":\\" ||
					GetDriveTypeW((LPCWSTR)Path.left(3).utf16()) != DRIVE_FIXED)
				continue;
			auto Folder = OpenDirectory(Path);
			if (Folder)
				BoxRoots.append(HandlePath(Folder.get()));
		}
		for (const auto& Task : Tasks) {
			if (Cancel->load())
				break;
			QString Output = Destination;
			EEvidenceResult Result = Batch && Task.ExportPath.isEmpty() ? eSaveFailed :
				ReadEvidence(Task, Root, RootNT, Output, BoxRoots, Cancel);
			if (Batch && Cancel->load() && Result != eSaved)
				break;
			Results.Status.append(Result);
			Results.Destinations.append(Output);
			++*Completed;
		}
		return Results;
	}));
}


void CFileHistoryWindow::OpenEvidenceInEditor()
{
	int PendingCount = 0;
	QStringList Paths = GetSelectedEvidencePaths(&PendingCount);
	if (PendingCount) {
		QMessageBox::information(this, "Sandboxie-Plus",
			tr("%1 pending evidence item(s) cannot be opened until they are "
				"finalized. Pending evidence is still linked to the sandbox "
				"file and opening it in an editor could change both.")
				.arg(PendingCount));
	}
	if (Paths.isEmpty())
		return;
	if (Paths.count() > 1 &&
			QMessageBox::question(this, "Sandboxie-Plus",
				tr("Open %1 selected retained evidence files outside the "
					"sandbox in the configured external editor?")
					.arg(Paths.count()),
				QMessageBox::Yes,
				QMessageBox::No | QMessageBox::Default |
					QMessageBox::Escape,
					QMessageBox::NoButton) != QMessageBox::Yes)
		return;
	bool Detach = false;
	if (!ConfirmSharedEvidenceAccess(Paths, &Detach))
		return;

	QStringList FailedPaths;
	QString Editor = GetFileHistoryEditor();
	foreach(const QString& Path, Paths) {
		if ((Detach && !DetachSharedEvidence(Path)) ||
				!theGUI->OpenFileInEditor(Path, Editor))
			FailedPaths.append(Path);
	}
	if (!FailedPaths.isEmpty()) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("%1 retained evidence file(s) could not be opened in the "
				"configured external editor.\n\n%2")
				.arg(FailedPaths.count())
				.arg(FailedPaths.mid(0, 10).join("\n")));
	}
}


void CFileHistoryWindow::OpenEvidenceInSandboxedEditor()
{
	int PendingCount = 0;
	QStringList Paths = GetSelectedEvidencePaths(&PendingCount);
	if (PendingCount) {
		QMessageBox::information(this, "Sandboxie-Plus",
			tr("%1 pending evidence item(s) cannot be opened until they are "
				"finalized. Pending evidence is still linked to the sandbox "
				"file and opening it in an editor could change both.")
				.arg(PendingCount));
	}
	if (Paths.isEmpty())
		return;
	if (Paths.count() > 1 &&
			QMessageBox::question(this, "Sandboxie-Plus",
				tr("Open %1 selected retained evidence files inside sandbox "
					"%2 in the configured external editor?")
					.arg(Paths.count()).arg(CSandMan::GetBoxDisplayName(m_pBox)),
				QMessageBox::Yes,
				QMessageBox::No | QMessageBox::Default |
					QMessageBox::Escape,
					QMessageBox::NoButton) != QMessageBox::Yes)
		return;
	bool Detach = false;
	if (!ConfirmSharedEvidenceAccess(Paths, &Detach))
		return;

	QString Editor = GetFileHistoryEditor();
	QList<SB_STATUS> Results;
	QStringList FailedPaths;
	foreach(const QString& Path, Paths) {
		if (Detach && !DetachSharedEvidence(Path)) {
			FailedPaths.append(Path);
			continue;
		}
		QString Command = QStringLiteral("\"%1\" \"%2\"").arg(Editor, Path);
		SB_STATUS Status = m_pBox->RunStart(Command);
		if (Status.IsError())
			Results.append(Status);
	}
	if (!Results.isEmpty())
		theGUI->CheckResults(Results, this);
	if (!FailedPaths.isEmpty()) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("%1 retained evidence file(s) could not be prepared for "
				"editing without changing other retained versions.\n\n%2")
				.arg(FailedPaths.count())
				.arg(FailedPaths.mid(0, 10).join("\n")));
	}
}


QString CFileHistoryWindow::GetComparisonReference(QTreeWidgetItem* Item, bool SandboxedCopy) const
{
	if (Item->isHidden() || !Item->data(0, eIsEvidence).toBool()
			|| Item->data(0, eIsPending).toBool())
		return QString();
	QString Path = Item->data(0, eLogicalPath).toString();
	if (Path.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
		Path = theAPI->Nt2DosPath(Path);
	if (!QDir::isAbsolutePath(Path))
		return QString();
	Path = QDir::cleanPath(Path);
	return SandboxedCopy
		? theAPI->GetBoxedPath(m_pBox.data(), QDir::toNativeSeparators(Path)) : Path;
}


void CFileHistoryWindow::CompareEvidence(bool Sandboxed, int Reference, const QStringList& Pair)
{
	int PendingCount = 0;
	QStringList Paths = Pair.isEmpty() ? GetSelectedEvidencePaths(&PendingCount, true) : Pair;
	QString Command = theConf->GetString(
		"FileHistoryWindow/CompareCommand").trimmed();
	int ArgumentCount = CompareArgumentCount(Command);
	int PathCount = (int)Paths.count();
	int SelectedCount = (int)m_pTree->selectedItems().count();
	int ReferenceCount = Reference == 0 ? 0 : 1;
	if (!Pair.isEmpty() && (SelectedCount != 1 || m_Loading || m_CacheChecking || m_CacheDirty ||
			!Pair.contains(m_pTree->selectedItems().first()->data(0, eBinaryPath).toString())))
		return;
	if (PendingCount != 0 || PathCount < (ReferenceCount ? 1 : 2)
			|| (ReferenceCount ? ArgumentCount < 2 : PathCount > ArgumentCount)
			|| (Pair.isEmpty() && PathCount != SelectedCount))
		return;
	QHash<QString, QString> References;
	if (ReferenceCount) {
		foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
			QString Path = GetComparisonReference(Item, Reference == 2);
			if (Path.isEmpty() || !QFileInfo(Path).isFile()) {
				QMessageBox::warning(this, "Sandboxie-Plus",
					tr("The current comparison file is no longer available."));
				return;
			}
			References.insert(Item->data(0, eBinaryPath).toString(), Path);
		}
		if (PathCount > 1 && QMessageBox::question(this, "Sandboxie-Plus",
				tr("Start %1 separate comparisons with the current files?").arg(PathCount),
				QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
			return;
	}
	bool Detach = false;
	if (!ConfirmSharedEvidenceAccess(Paths, &Detach))
		return;

	QStringList FailedPaths;
	if (Detach) foreach(const QString& Path, Paths) {
		if (!DetachSharedEvidence(Path))
			FailedPaths.append(Path);
	}
	if (!FailedPaths.isEmpty()) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("%1 retained evidence file(s) could not be prepared for "
				"comparison without changing other retained versions.\n\n%2")
				.arg(FailedPaths.count())
				.arg(FailedPaths.mid(0, 10).join("\n")));
		return;
	}

	QList<QStringList> Comparisons;
	if (ReferenceCount) {
		foreach(const QString& Path, Paths) {
			if (Reference == 2)
				Comparisons.append(QStringList() << Path << References.value(Path));
			else
				Comparisons.append(QStringList() << References.value(Path) << Path);
		}
	}
	else
		Comparisons.append(Paths);
	QList<SB_STATUS> Results;
	foreach(QStringList Comparison, Comparisons) {
		std::unique_ptr<QTemporaryDir> HostSnapshot;
		if (Reference == 1 && Sandboxed) {
			QString ReferencePath = Comparison.first();
			QString TempRoot = theAPI->GetBoxedPath(m_pBox.data(),
				QDir::toNativeSeparators(QDir::tempPath()));
			if (TempRoot.isEmpty() || !QDir().mkpath(TempRoot)) {
				QMessageBox::warning(this, "Sandboxie-Plus",
					tr("The sandbox temporary directory could not be prepared for comparison."));
				break;
			}
			HostSnapshot.reset(new QTemporaryDir(
				QDir(TempRoot).filePath("RetainedCompare-XXXXXX")));
			QString SnapshotPath = HostSnapshot->filePath(QFileInfo(ReferencePath).fileName());
			if (!HostSnapshot->isValid() || !QFile::copy(ReferencePath, SnapshotPath)) {
				QMessageBox::warning(this, "Sandboxie-Plus",
					tr("The current host file could not be copied for sandboxed comparison."));
				break;
			}
			Comparison[0] = SnapshotPath;
		}
		for (QString& Path : Comparison)
			Path = QDir::toNativeSeparators(Path);
		QString CompareCommand = BuildCompareCommand(Command, Comparison);
		if (CompareCommand.isEmpty())
			break;

		if (Sandboxed) {
			SB_STATUS Status = m_pBox->RunStart(CompareCommand);
			if (!Status.IsError() && HostSnapshot)
				HostSnapshot->setAutoRemove(false);
			Results.append(Status);
			continue;
		}

		if (!StartExternalCommand(CompareCommand)) {
			QMessageBox::warning(this, "Sandboxie-Plus",
				tr("The external comparison tool could not be started.\n\n%1")
					.arg(CompareCommand));
			break;
		}
	}
	if (!Results.isEmpty())
		theGUI->CheckResults(Results, this);
}


bool CFileHistoryWindow::ConfirmSharedEvidenceAccess(const QStringList& Paths,
	bool* Detach)
{
	int SharedCount = 0;
	QStringList QueryFailures;
	foreach(const QString& Path, Paths) {
		int LinkCount = EvidenceLinkCount(Path);
		if (LinkCount < 0)
			QueryFailures.append(Path);
		else if (LinkCount > 1)
			++SharedCount;
	}
	if (!QueryFailures.isEmpty()) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("The hard-link state of %1 retained evidence file(s) could not be "
				"checked, so they will not be opened.\n\n%2")
				.arg(QueryFailures.count())
				.arg(QueryFailures.mid(0, 10).join("\n")));
		return false;
	}
	if (SharedCount == 0) {
		*Detach = false;
		return true;
	}

	QMessageBox Message(QMessageBox::Warning, "Sandboxie-Plus",
		tr("%1 selected evidence file(s) share their data with another retained "
			"version through NTFS hard links.\n\n"
			"If the external program writes to one of these files, every linked "
			"version may be changed. Detach creates an independent copy first. If "
			"your external program is read-only, you may continue without detaching.")
			.arg(SharedCount), QMessageBox::NoButton, this);
	QPushButton* DetachButton = Message.addButton(tr("Detach and Continue"),
		QMessageBox::AcceptRole);
	QPushButton* ContinueButton = Message.addButton(tr("Continue Anyway"),
		QMessageBox::DestructiveRole);
	QPushButton* CancelButton = Message.addButton(QMessageBox::Cancel);
	Message.setDefaultButton(DetachButton);
	Message.setEscapeButton(CancelButton);
	Message.exec();

	if (Message.clickedButton() == CancelButton)
		return false;
	*Detach = Message.clickedButton() == DetachButton;
	return Message.clickedButton() == DetachButton ||
		Message.clickedButton() == ContinueButton;
}


void CFileHistoryWindow::CopyCell()
{
	QTreeWidgetItem* Current = m_pTree->currentItem();
	if (!Current)
		return;

	int Column = m_pTree->currentColumn();
	QList<QStringList> Rows;
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
		if (!Item->isHidden())
			Rows.append(QStringList() << Item->text(Column));
	}
	CPanelView::CopyToClipboard(QStringList(), Rows);
}


void CFileHistoryWindow::CopyRow()
{
	QList<QStringList> Rows;
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
		if (!Item->isHidden())
			Rows.append(HistoryWindowUtils::VisibleRow(m_pTree, Item));
	}
	CPanelView::CopyToClipboard(
		HistoryWindowUtils::VisibleHeaders(m_pTree), Rows);
}


void CFileHistoryWindow::CopyPanel()
{
	QList<QStringList> Rows;
	for (int Index = 0; Index < m_pTree->topLevelItemCount(); ++Index)
		HistoryWindowUtils::AppendVisibleRows(
			m_pTree, m_pTree->topLevelItem(Index), Rows);
	CPanelView::CopyToClipboard(
		HistoryWindowUtils::VisibleHeaders(m_pTree), Rows);
}


void CFileHistoryWindow::UseAsFilter()
{
	Qt::KeyboardModifiers Modifiers = QApplication::keyboardModifiers();
	ApplySelectionFilter(false, Modifiers.testFlag(Qt::ShiftModifier)
		|| Modifiers.testFlag(Qt::ControlModifier));
}


void CFileHistoryWindow::ExcludeFromView()
{
	Qt::KeyboardModifiers Modifiers = QApplication::keyboardModifiers();
	ApplySelectionFilter(true, Modifiers.testFlag(Qt::ShiftModifier)
		|| Modifiers.testFlag(Qt::ControlModifier));
}


void CFileHistoryWindow::TrackFile()
{
	QStringList Hashes;
	bool IncludesEmpty = false;
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
		QString Hash = Item->data(0, eHashValue).toString();
		if (IsSha256(Hash)) {
			IncludesEmpty |= Item->data(0, eIsEmpty).toBool();
			if (!Hashes.contains(Hash, Qt::CaseInsensitive))
				Hashes.append(Hash);
		}
	}
	QString Expression;
	HistoryWindowUtils::EFilterBuildResult Result =
		HistoryWindowUtils::BuildSelectionFilter(Hashes, false, Expression);
	if (Result == HistoryWindowUtils::eFilterTooLarge) {
		QMessageBox::warning(this, tr("Retained File Versions"), tr(
			"The selected hashes are too large to create a safe "
			"regular-expression filter."));
		return;
	}
	if (Result != HistoryWindowUtils::eFilterReady)
		return;
	if (IncludesEmpty) {
		QMessageBox::information(this, tr("Retained File Versions"), tr(
			"At least one selected file is 0 bytes. Every 0-byte file has "
			"the same SHA-256 hash, so Track Identical Content will show all retained "
			"0-byte files, not only the selected path."));
	}

	PrepareTrackFileView();
	int ScopeIndex = m_pFilterScope->findData(eHashField);
	if (ScopeIndex >= 0)
		m_pFilterScope->setCurrentIndex(ScopeIndex);
	m_SelectionExcludePattern.clear();
	m_pFinder->SetSearchText(Expression, true);
}


void CFileHistoryWindow::PrepareTrackFileView()
{
	m_pViewOptionsButton->setChecked(true);
	if (!m_TrackFileHideEmptyOverride) {
		m_TrackFileHideEmptyValue = m_pHideEmpty->isChecked();
		m_TrackFileHideEmptyOverride = true;
	}
	if (!m_TrackFileHideReusedOverride) {
		m_TrackFileHideReusedValue = m_pHideReused->isChecked();
		m_TrackFileHideReusedOverride = true;
	}
	m_TrackFileViewAdjusting = true;
	m_pHideEmpty->setChecked(false);
	m_pHideReused->setChecked(false);
	m_TrackFileViewAdjusting = false;
}


void CFileHistoryWindow::ApplySelectionFilter(bool Exclude, bool Combine)
{

	int Column = m_pTree->currentColumn();
	int Scope = eAllFields;
	switch (Column) {
	case 0: Scope = ePathField; break;
	case 1: Scope = eVersionField; break;
	case 2: Scope = eDateField; break;
	case 3: Scope = eOperationField; break;
	case 4: Scope = eStateField; break;
	case 5: Scope = eSizeField; break;
	case 6: Scope = eProcessField; break;
	case 7: Scope = eHashField; break;
	}

	QStringList Values;
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
		QString Value = Item->text(Column);
		if (Column == 0) {
			Value = QFileInfo(
				Item->data(0, eLogicalPath).toString()).fileName();
		}
		else if (Column == 7)
			Value = Item->data(0, eHashValue).toString();
		if (!Value.isEmpty())
			Values.append(Value);
	}

	QString Expression;
	HistoryWindowUtils::EFilterBuildResult Result =
		HistoryWindowUtils::BuildSelectionFilter(
			Values, Exclude, Expression);
	bool PreservesExclusion = !m_SelectionExcludePattern.isEmpty()
		&& m_FilterExp.pattern() == m_SelectionExcludePattern;
	if (Result == HistoryWindowUtils::eFilterReady && Combine
			&& !m_FilterExp.pattern().isEmpty()) {
		QString Combined;
		Result = HistoryWindowUtils::CombineSelectionFilter(
			m_FilterExp.pattern(), Expression, Combined);
		Expression = Combined;
		if (m_pFilterScope->currentData().toInt() != Scope)
			Scope = eAllFields;
	}
	if (Result == HistoryWindowUtils::eFilterTooLarge) {
		QMessageBox::warning(this, tr("Retained File Versions"), tr(
			"The selected values are too large to create a safe "
			"regular-expression filter."));
		return;
	}
	if (Result != HistoryWindowUtils::eFilterReady)
		return;

	int ScopeIndex = m_pFilterScope->findData(Scope);
	if (ScopeIndex >= 0)
		m_pFilterScope->setCurrentIndex(ScopeIndex);
	m_SelectionExcludePattern = Exclude || (Combine && PreservesExclusion)
		? Expression : QString();
	m_pFinder->SetSearchText(Expression, true);
}


bool CFileHistoryWindow::CanDeleteHistory()
{
	if (m_Loading || m_CacheChecking || m_CacheDirty) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("Refresh the retained file history before deleting evidence."));
		return false;
	}
	if (m_pBox->GetBool("NeverDelete", false)) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("Delete protection is enabled for this sandbox."));
		return false;
	}
	if (m_pBox->GetActiveProcessCount() > 0) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("Retained file versions cannot be deleted while the sandbox is running."));
		return false;
	}
	return true;
}


void CFileHistoryWindow::ConfigureLimits()
{
	QDialog Dialog(this);
	Dialog.setWindowTitle(
		tr("Configure Retained File Version Limits and Options"));

	QVBoxLayout* Outer = new QVBoxLayout(&Dialog);
	QScrollArea* Scroll = new QScrollArea(&Dialog);
	Scroll->setWidgetResizable(true);
	Scroll->setFrameShape(QFrame::NoFrame);
	QWidget* Body = new QWidget();
	QVBoxLayout* MainLayout = new QVBoxLayout(Body);
	MainLayout->setContentsMargins(0, 0, 0, 0);
	Scroll->setWidget(Body);
	Outer->addWidget(Scroll);
	QLabel* Info = new QLabel(
		tr("Enter 0 for unlimited size or version limits. Leave a field empty to inherit its "
			"global or template value, then the preset, then Balanced defaults. Changes "
			"apply to newly started sandboxed processes. Migrated-file "
			"capture retains the host-derived baseline. The rule tabs edit "
			"only this sandbox's rules. Inherited rules remain active but are not shown."),
		&Dialog);
	Info->setWordWrap(true);
	MainLayout->addWidget(Info);

	QGridLayout* FormLayout = new QGridLayout();
	const bool InitialEnabled = m_pBox->GetBool(
		"FileVersioning", true, true, true);
	QCheckBox* Enabled = new QCheckBox(
		tr("Enable retained file version capture for matching tracked-file rules"),
		&Dialog);
	Enabled->setChecked(InitialEnabled);
	QComboBox* Preset = new QComboBox(&Dialog);
	const QString PresetKey = QStringLiteral("FileVersioningPreset");
	auto InheritedText = [this](const QString& Key) {
		int LocalCount = m_pBox->GetTextList(Key, false).size();
		return m_pBox->GetTextList(Key, true, false, true).value(LocalCount);
	};
	const QString LocalPreset = m_pBox->GetText(PresetKey);
	const auto* InheritedPreset = FileVersioningFindPreset(InheritedText(PresetKey).toStdWString().c_str());
	Preset->addItem(tr("Custom (inherit %1)").arg(QString::fromWCharArray(InheritedPreset->Name)), QString());
	Preset->addItem(tr("Minimal"), QStringLiteral("Minimal"));
	Preset->addItem(tr("Frequent"), QStringLiteral("Frequent"));
	Preset->addItem(tr("Preservation"), QStringLiteral("Preservation"));
	Preset->addItem(tr("Default (Balanced)"), QStringLiteral("Balanced"));
	if (!LocalPreset.isEmpty())
		Preset->setCurrentIndex(Preset->findData(QString::fromWCharArray(
			FileVersioningFindPreset(LocalPreset.toStdWString().c_str())->Name)));

	Preset->setToolTip(tr("FileVersioningPreset sets the base limits and timing. Explicit values take "
		"priority. Clear an override to use the value shown for an empty field. "
		"Custom removes the local preset. Rules and external commands are unchanged."));
	QLineEdit* MaxVersions = new QLineEdit(
		m_pBox->GetText("FileVersioningMaxTotalVersions"), &Dialog);
	QLineEdit* MaxVersionsPerFile = new QLineEdit(
		m_pBox->GetText("FileVersioningMaxVersionsPerFile"), &Dialog);
	QLineEdit* MaxSizeKB = new QLineEdit(
		m_pBox->GetText("FileVersioningMaxTotalSizeKB"), &Dialog);
	QLineEdit* MaxFileSizeKB = new QLineEdit(
		m_pBox->GetText("FileVersioningMaxFileSizeKB"), &Dialog);
	QLineEdit* CoalesceMs = new QLineEdit(
		m_pBox->GetText("FileVersioningCoalesceMs"), &Dialog);
	CoalesceMs->setToolTip(tr("FileVersioningCoalesceMs: quiet interval from 0 to 5000 ms "
		"(default 1000). Use 0 for synchronous post-close capture. Delayed captures "
		"can be lost on process exit; a quiet interval does not guarantee complete "
		"contents. Restart sandboxed programs to apply."));
	QLineEdit* MaxDelayMs = new QLineEdit(
		m_pBox->GetText("FileVersioningMaxDelayMs"), &Dialog);
	MaxDelayMs->setToolTip(tr("FileVersioningMaxDelayMs: maximum time repeated saves can postpone "
		"a capture attempt, from 0 to 60000 ms (default 10000). Use 0 to wait for "
		"the quiet interval without a time limit. Ignored when coalescing is disabled."));
	QLineEdit* ShutdownWaitMs = new QLineEdit(
		m_pBox->GetText("FileVersioningShutdownWaitMs"), &Dialog);
	ShutdownWaitMs->setToolTip(tr("FileVersioningShutdownWaitMs: maximum time to wait for pending "
		"captures on normal process exit, from 0 to 5000 ms (default 250). Use 0 to "
		"exit without waiting. Applies when coalescing or periodic capture is enabled."));
	QLineEdit* Checkpoint = new QLineEdit(
		m_pBox->GetText("FileVersioningCheckpointInterval"), &Dialog);
	Checkpoint->setToolTip(tr("FileVersioningCheckpointInterval: attempt a checkpoint of modified files "
		"that stay open, every 1 to 86400 seconds. Use 0 to disable (default). "
		"An application may still be writing when a checkpoint is captured."));
	QComboBox* CaptureMigrated = new QComboBox(&Dialog);
	QComboBox* LogWarnings = new QComboBox(&Dialog);
	QLineEdit* Editor = new QLineEdit(
		theConf->GetString("FileHistoryWindow/Editor"), &Dialog);
	QLineEdit* CompareCommand = new QLineEdit(
		theConf->GetString("FileHistoryWindow/CompareCommand"), &Dialog);
	QPlainTextEdit* IncludeRules = new QPlainTextEdit(&Dialog);
	QPlainTextEdit* ExcludeRules = new QPlainTextEdit(&Dialog);
	QPlainTextEdit* VersionLimits = new QPlainTextEdit(&Dialog);
	qint32 LimitStatus = 0;
	const QString InitialLimits = m_pBox->GetTextList(
		"FileVersioningLimit", false, false, false, &LimitStatus).join("\n");
	VersionLimits->setPlainText(InitialLimits);
	VersionLimits->setMinimumHeight(90);
	VersionLimits->setPlaceholderText(tr("One pattern,count rule per line. Examples:\n"
		"*.docx,100\n*\\Reports, Final\\Q1, Sales.csv,50"));
	VersionLimits->setToolTip(tr("FileVersioningLimit: Set the maximum number of versions per tracked file.\n"
		"Enter pattern,count without a process name. Only the last comma separates the count.\n"
		"The first matching rule wins. Use 0 to remove the per-file limit. Other limits still apply."));
	if (LimitStatus != 0) {
		VersionLimits->setReadOnly(true);
		VersionLimits->setPlaceholderText(tr("Unable to load version limits. Reopen the dialog to retry."));
	}

	IncludeRules->setPlainText(
		m_pBox->GetTextList("FileVersioningInclude", false).join("\n"));
	ExcludeRules->setPlainText(
		m_pBox->GetTextList("FileVersioningExclude", false).join("\n"));
	const QString InitialIncludes = IncludeRules->toPlainText();
	const QString InitialExcludes = ExcludeRules->toPlainText();
	const QString InitialEditor = Editor->text();
	const QString InitialCompare = CompareCommand->text();
	IncludeRules->setPlaceholderText(tr("One [process,]pattern rule per line. Examples:\n"
		"*.docx\nnotepad.exe,*.txt"));
	IncludeRules->setToolTip(tr("FileVersioningInclude: Retain versions of matching files.\n"
		"Enter a pattern alone or prefix it with a process name and a comma.\n"
		"Files that also match an exclusion rule are not tracked."));
	ExcludeRules->setPlaceholderText(tr("One [process,]pattern rule per line. Examples:\n"
		"*.tmp\nnotepad.exe,*.bak"));
	ExcludeRules->setToolTip(tr("FileVersioningExclude: Skip matching files when retaining versions.\n"
		"Enter a pattern alone or prefix it with a process name and a comma.\n"
		"Exclusion rules take precedence over tracking rules."));
	IncludeRules->setMinimumHeight(90);
	ExcludeRules->setMinimumHeight(90);
	Editor->setPlaceholderText(tr("Empty = External Ini Editor"));
	Editor->setToolTip(
		tr("Leave empty to use the External Ini Editor configured in Settings."));
	Editor->setMinimumWidth(240);
	CompareCommand->setPlaceholderText(
		tr("BCompare.exe /readonly /solo \"%1\" \"%2\""));
	CompareCommand->setToolTip(
		tr("Enter a complete command containing two to five contiguous path "
			"placeholders starting with %1. The highest placeholder sets the "
			"maximum selection count.\nCompare one version with an adjacent or current file, "
			"or select multiple versions. Unused placeholder arguments are omitted. Paths are "
			"quoted automatically when needed."));
	CompareCommand->setMinimumWidth(240);

	const QList<QLineEdit*> LimitEdits{ MaxVersions, MaxVersionsPerFile, MaxSizeKB, MaxFileSizeKB,
		CoalesceMs, MaxDelayMs, ShutdownWaitMs, Checkpoint };
	const QStringList Keys{ "FileVersioningMaxTotalVersions", "FileVersioningMaxVersionsPerFile",
		"FileVersioningMaxTotalSizeKB", "FileVersioningMaxFileSizeKB", "FileVersioningCoalesceMs",
		"FileVersioningMaxDelayMs", "FileVersioningShutdownWaitMs", "FileVersioningCheckpointInterval" };
	QStringList InheritedValues, InitialValues;
	for (int i = 0; i < Keys.size(); ++i) {
		InheritedValues.append(InheritedText(Keys.at(i)));
		InitialValues.append(LimitEdits.at(i)->text());
	}
	if (LocalPreset.isEmpty() && InheritedPreset == &FileVersioningPresets[0] &&
			InitialValues.join(QString()).isEmpty())
		Preset->setCurrentIndex(Preset->findData(QStringLiteral("Balanced")));
	const int InitialPreset = Preset->currentIndex();
	auto BaseValue = [Preset, InheritedPreset, InheritedValues](int Index) -> quint64 {
		static const quint64 Maxima[FV_FIELD_COUNT] = { 0xFFFFFFFFULL, 0xFFFFFFFFULL,
			0x7FFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL, 5000, 60000, 5000, 86400 };
		bool Valid;
		quint64 Value = InheritedValues.at(Index).toULongLong(&Valid);
		if (Valid)
			return qMin(Value, Maxima[Index]);
		const auto* Selected = Preset->currentIndex() == 0 ? InheritedPreset
			: FileVersioningFindPreset(Preset->currentData().toString().toStdWString().c_str());
		return Selected->Values[Index];
	};
	auto RefreshBase = [LimitEdits, BaseValue]() {
		for (int i = 0; i < LimitEdits.size(); ++i)
			LimitEdits.at(i)->setPlaceholderText(CFileHistoryWindow::tr("Base: %1").arg(BaseValue(i)));
	};
	RefreshBase();
	MaxVersionsPerFile->setToolTip(tr("Rules on the Version Limits tab can override "
		"this default. The per-file estimate does not include overrides."));
	bool EffectiveCaptureMigrated = m_pBox->GetBool(
		"FileVersioningCaptureMigrated", false, true, true);
	CaptureMigrated->addItem(
		tr("Inherited (currently %1)")
			.arg(EffectiveCaptureMigrated ? tr("enabled") : tr("disabled")),
		-1);
	CaptureMigrated->addItem(tr("Enabled"), 1);
	CaptureMigrated->addItem(tr("Disabled"), 0);
	QString CaptureMigratedValue =
		m_pBox->GetText("FileVersioningCaptureMigrated").trimmed();
	if (CaptureMigratedValue.compare("y", Qt::CaseInsensitive) == 0)
		CaptureMigrated->setCurrentIndex(1);
	else if (CaptureMigratedValue.compare("n", Qt::CaseInsensitive) == 0)
		CaptureMigrated->setCurrentIndex(2);
	bool EffectiveLogWarnings = m_pBox->GetBool(
		"FileVersioningLogWarnings", true, true, true);
	LogWarnings->addItem(
		tr("Inherited (currently %1)")
			.arg(EffectiveLogWarnings ? tr("enabled") : tr("disabled")),
		-1);
	LogWarnings->addItem(tr("Enabled"), 1);
	LogWarnings->addItem(tr("Disabled"), 0);
	QString LogWarningsValue =
		m_pBox->GetText("FileVersioningLogWarnings").trimmed();
	if (LogWarningsValue.compare("y", Qt::CaseInsensitive) == 0)
		LogWarnings->setCurrentIndex(1);
	else if (LogWarningsValue.compare("n", Qt::CaseInsensitive) == 0)
		LogWarnings->setCurrentIndex(2);
	const int InitialMigrated = CaptureMigrated->currentIndex();
	const int InitialWarnings = LogWarnings->currentIndex();
	QLabel* TotalUsage = new QLabel(&Dialog);
	QLabel* PerFileUsage = new QLabel(&Dialog);
	QLabel* TotalSize = new QLabel(&Dialog);
	QLabel* CaptureSize = new QLabel(&Dialog);
	foreach(QLabel* Label,
			QList<QLabel*>() << TotalUsage << PerFileUsage
				<< TotalSize << CaptureSize) {
		Label->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
		Label->setSizePolicy(
			QSizePolicy::MinimumExpanding, QSizePolicy::Preferred);
	}
	int FormRow = 0;
	int LabelWidth = 0;
	auto AddLabel = [&Dialog, &FormLayout, &LabelWidth](const QString& LabelText,
			int Row) {
		QLabel* Label = new QLabel(LabelText, &Dialog);
		Label->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
		LabelWidth = qMax(LabelWidth,
			Label->fontMetrics().horizontalAdvance(LabelText));
		FormLayout->addWidget(Label, Row, 0, 1, 2);
	};
	auto AddLimitRow = [&AddLabel, &FormLayout, &FormRow](
			const QString& LabelText, QLineEdit* Edit, QLabel* ValueLabel) {
		AddLabel(LabelText, FormRow);
		FormLayout->addWidget(Edit, FormRow, 2, 1, 2);
		FormLayout->addWidget(ValueLabel, FormRow, 4);
		++FormRow;
	};
	auto AddOptionRow = [&AddLabel, &FormLayout, &FormRow](
			const QString& LabelText, QWidget* Widget) {
		AddLabel(LabelText, FormRow);
		FormLayout->addWidget(Widget, FormRow, 2, 1, 2);
		++FormRow;
	};
	auto AddSpanningRow = [&AddLabel, &FormLayout, &FormRow](
			const QString& LabelText, QWidget* Widget) {
		AddLabel(LabelText, FormRow);
		FormLayout->addWidget(Widget, FormRow, 2, 1, 3);
		++FormRow;
	};
	FormLayout->addWidget(Enabled, FormRow, 0, 1, 5);
	++FormRow;
	AddOptionRow(tr("Base preset:"), Preset);
	auto ClearOverrides = new QPushButton(tr("Clear overrides"), &Dialog);
	ClearOverrides->setToolTip(tr("Clear only the eight local limits and timing values. Click OK to save."));
	FormLayout->addWidget(ClearOverrides, FormRow - 1, 4);
	connect(ClearOverrides, &QPushButton::clicked, &Dialog, [LimitEdits]() {
		for (QLineEdit* Edit : LimitEdits)
			Edit->clear();
	});
	AddLimitRow(tr("Maximum total non-empty versions:"),
		MaxVersions, TotalUsage);
	AddLimitRow(tr("Default maximum non-empty versions per file:"),
		MaxVersionsPerFile, PerFileUsage);
	AddLimitRow(tr("Maximum total size (KiB):"),
		MaxSizeKB, TotalSize);
	AddLimitRow(tr("Maximum capture size (KiB):"),
		MaxFileSizeKB, CaptureSize);
	AddOptionRow(tr("Capture coalescing interval (ms):"), CoalesceMs);
	AddOptionRow(tr("Maximum capture delay (ms):"), MaxDelayMs);
	AddOptionRow(tr("Shutdown wait time (ms):"), ShutdownWaitMs);
	AddOptionRow(tr("Open-file checkpoint interval (seconds):"), Checkpoint);
	AddOptionRow(
		tr("Capture migrated-file baseline:"), CaptureMigrated);
	AddOptionRow(
		tr("Log file history warnings (SBIE2228/2229):"), LogWarnings);
	AddSpanningRow(tr("File History editor:"), Editor);
	AddSpanningRow(tr("External compare command:"), CompareCommand);
	FormLayout->setColumnStretch(4, 1);

	MainLayout->addLayout(FormLayout);

	auto ReadLimit = [](QLineEdit* Edit, quint64 Fallback, bool* Valid) {
		QString Text = Edit->text().trimmed();
		if (Text.isEmpty()) {
			*Valid = true;
			return Fallback;
		}
		bool Ok = false;
		quint64 Value = Text.toULongLong(&Ok);
		*Valid = Ok;
		return Ok ? Value : 0;
	};
	auto UpdateUsage = [MaxVersions, MaxVersionsPerFile, MaxSizeKB,
		MaxFileSizeKB, TotalUsage, PerFileUsage, TotalSize, CaptureSize, ReadLimit, BaseValue]() {
		bool Valid = true;
		bool FieldValid;
		quint64 TotalVersions = ReadLimit(
			MaxVersions, BaseValue(FV_TOTAL_VERSIONS), &FieldValid);
		Valid = Valid && FieldValid;
		quint64 PerFileVersions = ReadLimit(
			MaxVersionsPerFile, BaseValue(FV_PER_FILE), &FieldValid);
		Valid = Valid && FieldValid;
		quint64 MaxSize = ReadLimit(
			MaxSizeKB, BaseValue(FV_TOTAL_KB), &FieldValid);
		Valid = Valid && FieldValid;
		quint64 MaxCaptureSize = ReadLimit(
			MaxFileSizeKB, BaseValue(FV_FILE_KB), &FieldValid);
		Valid = Valid && FieldValid;
		if (!Valid) {
			TotalUsage->setText(CFileHistoryWindow::tr("invalid"));
			PerFileUsage->setText(CFileHistoryWindow::tr("invalid"));
			TotalSize->setText(CFileHistoryWindow::tr("invalid"));
			CaptureSize->setText(CFileHistoryWindow::tr("invalid"));
			return;
		}

		TotalSize->setText(FormatLimitKB(MaxSize));
		CaptureSize->setText(FormatLimitKB(MaxCaptureSize));
		auto LimitProduct = [](quint64 Count, quint64 Size,
			bool* Finite) {
			const quint64 Maximum = ~quint64(0);
			if (!Count || !Size) {
				*Finite = false;
				return quint64(0);
			}
			*Finite = true;
			return Count > Maximum / Size ? Maximum : Count * Size;
		};
		auto FormatUsage = [](quint64 Size, bool Finite) {
			return Finite
				? FormatLimitKB(Size)
				: CFileHistoryWindow::tr("unlimited");
		};

		bool TotalFinite;
		quint64 TotalUsageValue = LimitProduct(
			TotalVersions, MaxCaptureSize, &TotalFinite);
		if (MaxSize &&
				(!TotalFinite || MaxSize < TotalUsageValue)) {
			TotalUsageValue = MaxSize;
			TotalFinite = true;
		}
		TotalUsage->setText(FormatUsage(TotalUsageValue, TotalFinite));

		quint64 PerFileVersionLimit = 0;
		if (TotalVersions && PerFileVersions)
			PerFileVersionLimit = qMin(TotalVersions, PerFileVersions);
		else if (TotalVersions)
			PerFileVersionLimit = TotalVersions;
		else
			PerFileVersionLimit = PerFileVersions;
		bool PerFileFinite;
		quint64 PerFileUsageValue = LimitProduct(
			PerFileVersionLimit, MaxCaptureSize, &PerFileFinite);
		if (MaxSize &&
				(!PerFileFinite || MaxSize < PerFileUsageValue)) {
			PerFileUsageValue = MaxSize;
			PerFileFinite = true;
		}
		PerFileUsage->setText(
			FormatUsage(PerFileUsageValue, PerFileFinite));
	};
	UpdateUsage();
	connect(Preset, QOverload<int>::of(&QComboBox::currentIndexChanged), &Dialog,
		[RefreshBase, UpdateUsage]() { RefreshBase(); UpdateUsage(); });
	connect(MaxVersions, &QLineEdit::textChanged, &Dialog,
		[UpdateUsage](const QString&) { UpdateUsage(); });
	connect(MaxVersionsPerFile, &QLineEdit::textChanged, &Dialog,
		[UpdateUsage](const QString&) { UpdateUsage(); });
	connect(MaxSizeKB, &QLineEdit::textChanged, &Dialog,
		[UpdateUsage](const QString&) { UpdateUsage(); });
	connect(MaxFileSizeKB, &QLineEdit::textChanged, &Dialog,
		[UpdateUsage](const QString&) { UpdateUsage(); });

	QTabWidget* RuleTabs = new QTabWidget(&Dialog);
	RuleTabs->addTab(IncludeRules, tr("Tracked Files"));
	RuleTabs->addTab(ExcludeRules, tr("Excluded Files"));
	RuleTabs->addTab(VersionLimits, tr("Version Limits"));
	RuleTabs->setTabToolTip(RuleTabs->indexOf(IncludeRules), IncludeRules->toolTip());
	RuleTabs->setTabToolTip(RuleTabs->indexOf(ExcludeRules), ExcludeRules->toolTip());
	RuleTabs->setTabToolTip(RuleTabs->indexOf(VersionLimits), VersionLimits->toolTip());
	MainLayout->addWidget(RuleTabs);

	const qreal DpiScale = Dialog.logicalDpiX() / 96.0;
	const int TextPadding = qRound(24 * DpiScale);
	const int ColumnSpacing = FormLayout->horizontalSpacing();
	int FieldWidth = 0;
	foreach(QLineEdit* Edit, LimitEdits) {
		QString ShownText = Edit->text().isEmpty()
			? Edit->placeholderText() : Edit->text();
		FieldWidth = qMax(FieldWidth,
			Edit->minimumSizeHint().width());
		FieldWidth = qMax(FieldWidth,
			Edit->fontMetrics().horizontalAdvance(ShownText) + TextPadding);
	}
	foreach(QComboBox* Combo, QList<QComboBox*>()
			<< CaptureMigrated << LogWarnings) {
		int ComboWidth = Combo->minimumSizeHint().width();
		QFontMetrics Metrics(Combo->font());
		for (int Index = 0; Index < Combo->count(); ++Index)
			ComboWidth = qMax(ComboWidth,
				Metrics.horizontalAdvance(Combo->itemText(Index)) + TextPadding);
		FieldWidth = qMax(FieldWidth, ComboWidth);
	}
	foreach(QLineEdit* Edit, LimitEdits)
		Edit->setMinimumWidth(FieldWidth);
	foreach(QComboBox* Combo, QList<QComboBox*>()
			<< CaptureMigrated << LogWarnings)
		Combo->setMinimumWidth(FieldWidth);
	int LabelColumnWidth = (LabelWidth + ColumnSpacing + 1) / 2;
	FormLayout->setColumnMinimumWidth(0, LabelColumnWidth);
	FormLayout->setColumnMinimumWidth(1, LabelColumnWidth);
	int FieldColumnWidth = (FieldWidth + ColumnSpacing + 1) / 2;
	FormLayout->setColumnMinimumWidth(2, FieldColumnWidth);
	FormLayout->setColumnMinimumWidth(3, FieldColumnWidth);
	int UsageWidth = 0;
	foreach(QLabel* Label,
			QList<QLabel*>() << TotalUsage << PerFileUsage
				<< TotalSize << CaptureSize)
		UsageWidth = qMax(UsageWidth,
			Label->fontMetrics().horizontalAdvance(Label->text()));
	FormLayout->setColumnMinimumWidth(4, UsageWidth + TextPadding);

	QDialogButtonBox* Buttons = new QDialogButtonBox(
		QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &Dialog);
	connect(Buttons, SIGNAL(rejected()), &Dialog, SLOT(reject()));
	Outer->addWidget(Buttons);

	connect(Buttons, &QDialogButtonBox::accepted, &Dialog,
		[this, &Dialog, MaxVersions, MaxVersionsPerFile,
			MaxSizeKB, MaxFileSizeKB, CoalesceMs, MaxDelayMs, ShutdownWaitMs,
			Checkpoint, Editor, CompareCommand, RuleTabs, VersionLimits, InitialLimits]() {
		QStringList Invalid;
		auto Validate = [&Invalid](QLineEdit* Edit, quint64 Maximum,
			const QString& Name) {
			QString Text = Edit->text().trimmed();
			if (Text.isEmpty())
				return;
			bool Ok = false;
			quint64 Value = Text.toULongLong(&Ok);
			if (!Ok || Value > Maximum)
				Invalid.append(Name);
		};
		Validate(MaxVersions, 0x7FFFFFFFULL,
			tr("Maximum total non-empty versions"));
		Validate(MaxVersionsPerFile, 0x7FFFFFFFULL,
			tr("Maximum non-empty versions per file"));
		Validate(MaxSizeKB, 0x7FFFFFFFFFFFFFFFULL, tr("Maximum total size"));
		Validate(MaxFileSizeKB, 0x7FFFFFFFFFFFFFFFULL,
			tr("Maximum capture size"));
		Validate(CoalesceMs, 5000, tr("Capture coalescing interval (0-5000 ms)"));
		Validate(MaxDelayMs, 60000, tr("Maximum capture delay (0-60000 ms)"));
		Validate(ShutdownWaitMs, 5000, tr("Shutdown wait time (0-5000 ms)"));
		Validate(Checkpoint, 86400, tr("Open-file checkpoint interval (0-86400 seconds)"));
		if (CompareArgumentCount(CompareCommand->text()) < 0) {
			QMessageBox::warning(&Dialog, "Sandboxie-Plus",
				tr("The external compare command must contain two to five "
					"contiguous path placeholders starting with %1. For "
					"example:\n\nBCompare.exe /readonly /solo \"%1\" \"%2\""));
			return;
		}

		if (!Invalid.isEmpty()) {
			QMessageBox::warning(&Dialog, "Sandboxie-Plus",
				tr("Enter a non-negative whole number for:\n\n%1")
					.arg(Invalid.join("\n")));
			return;
		}
		if (VersionLimits->toPlainText() != InitialLimits) {
			static const QRegularExpression NonDigit(QStringLiteral("[^0-9]"));
			const QStringList Lines = VersionLimits->toPlainText().split(QLatin1Char('\n'));
			for (int i = 0; i < Lines.size(); ++i) {
				const QString Rule = Lines.at(i).trimmed();
				if (Rule.isEmpty())
					continue;
				const int Comma = Rule.lastIndexOf(QLatin1Char(','));
				const QString Count = Rule.mid(Comma + 1);
				bool Ok = false;
				Count.toUInt(&Ok);
				if (Comma > 0 && Ok && !Count.contains(NonDigit))
					continue;
				RuleTabs->setCurrentWidget(VersionLimits);
				QMessageBox::warning(&Dialog, "Sandboxie-Plus",
					tr("Invalid version limit on line %1. Enter pattern,count with a whole "
						"number from 0 to 4294967295 after the last comma.").arg(i + 1));
				VersionLimits->setFocus();
				return;
			}
		}
		Dialog.accept();
	});

	QSize Wanted = Body->sizeHint() + QSize(TextPadding * 2, Buttons->sizeHint().height() + TextPadding * 2);
	if (QScreen* Screen = screen())
		Wanted = Wanted.boundedTo(Screen->availableGeometry().size() * 0.9);
	Dialog.resize(Wanted);
	if (theGUI->SafeExec(&Dialog) != QDialog::Accepted)
		return;

	QList<SB_STATUS> Results;
	if (Enabled->isChecked() != InitialEnabled) {
		Results.append(m_pBox->SetText("FileVersioning",
			Enabled->isChecked() ? QStringLiteral("y") : QStringLiteral("n")));
	}
	const bool PresetChanged = InitialPreset != Preset->currentIndex();
	if (PresetChanged) {
		QString Name = Preset->currentData().toString();
		if (Name == "Balanced" && InheritedPreset == &FileVersioningPresets[0])
			Name.clear();
		if (Name != LocalPreset) {
			SB_STATUS Status = Name.isEmpty() ? m_pBox->DelValue(PresetKey) : m_pBox->SetText(PresetKey, Name);
			if (!Status) {
				Results.append(Status);
				theGUI->CheckResults(Results, this);
				return;
			}
		}
	}
	for (int i = 0; i < LimitEdits.size(); ++i) {
		QString Value = LimitEdits.at(i)->text().trimmed();
		const QString& Old = InitialValues.at(i);
		if (!PresetChanged && Value == Old)
			continue;
		// Compare against the effective fallback, including explicit template/global overrides.
		if (!Value.isEmpty() && Value.toULongLong() == BaseValue(i))
			Value.clear();
		if (Value != Old)
			Results.append(Value.isEmpty() ? m_pBox->DelValue(Keys.at(i)) : m_pBox->SetText(Keys.at(i), Value));
	}
	if (InitialEditor != Editor->text())
		theConf->SetValue("FileHistoryWindow/Editor", Editor->text().trimmed());
	if (InitialCompare != CompareCommand->text())
		theConf->SetValue("FileHistoryWindow/CompareCommand", CompareCommand->text().trimmed());
	auto ReadRules = [](QPlainTextEdit* Edit) {
		QStringList Rules;
		foreach(const QString& Line,
				Edit->toPlainText().split(QLatin1Char('\n'))) {
			QString Rule = Line.trimmed();
			if (Rule.isEmpty())
				continue;
			bool Duplicate = false;
			foreach(const QString& Existing, Rules) {
				if (Existing.compare(Rule, Qt::CaseInsensitive) == 0) {
					Duplicate = true;
					break;
				}
			}
			if (!Duplicate)
				Rules.append(Rule);
		}
		return Rules;
	};
	auto SaveRules = [this, &Results](
			const QString& Setting, const QStringList& NewRules) {
		QStringList OldRules = m_pBox->GetTextList(Setting, false);
		QStringList AddedRules = NewRules;
		foreach(const QString& OldRule, OldRules) {
			int Index = AddedRules.indexOf(OldRule);
			if (Index >= 0)
				AddedRules.removeAt(Index);
			else
				Results.append(m_pBox->DelValue(Setting, OldRule));
		}
		foreach(const QString& AddedRule, AddedRules)
			Results.append(m_pBox->AppendText(Setting, AddedRule));
	};
	if (InitialIncludes != IncludeRules->toPlainText())
		SaveRules("FileVersioningInclude", ReadRules(IncludeRules));
	if (InitialExcludes != ExcludeRules->toPlainText())
		SaveRules("FileVersioningExclude", ReadRules(ExcludeRules));
	// First match wins, so reordering alone must update the box-local list.
	if (!VersionLimits->isReadOnly() && VersionLimits->toPlainText() != InitialLimits)
		Results.append(m_pBox->UpdateTextList("FileVersioningLimit", ReadRules(VersionLimits), false));
	int CaptureMigratedState = CaptureMigrated->currentData().toInt();
	QString NewCaptureMigratedValue = CaptureMigratedState < 0
		? QString()
		: (CaptureMigratedState
			? QStringLiteral("y") : QStringLiteral("n"));
	QString OldCaptureMigratedValue =
		m_pBox->GetText("FileVersioningCaptureMigrated").trimmed();
	if (CaptureMigrated->currentIndex() != InitialMigrated && NewCaptureMigratedValue.compare(
			OldCaptureMigratedValue, Qt::CaseInsensitive) != 0) {
		Results.append(NewCaptureMigratedValue.isEmpty()
			? m_pBox->DelValue("FileVersioningCaptureMigrated")
			: m_pBox->SetText(
				"FileVersioningCaptureMigrated", NewCaptureMigratedValue));
	}
	int LogWarningsState = LogWarnings->currentData().toInt();
	QString NewLogWarningsValue = LogWarningsState < 0
		? QString()
		: (LogWarningsState
			? QStringLiteral("y") : QStringLiteral("n"));
	QString OldLogWarningsValue =
		m_pBox->GetText("FileVersioningLogWarnings").trimmed();
	if (LogWarnings->currentIndex() != InitialWarnings && NewLogWarningsValue.compare(
			OldLogWarningsValue, Qt::CaseInsensitive) != 0) {
		Results.append(NewLogWarningsValue.isEmpty()
			? m_pBox->DelValue("FileVersioningLogWarnings")
			: m_pBox->SetText(
				"FileVersioningLogWarnings", NewLogWarningsValue));
	}
	theGUI->CheckResults(Results, this);
}


void CFileHistoryWindow::DeleteEvidence()
{
	QSet<QTreeWidgetItem*> EvidenceItems;
	QSet<QString> LogicalPaths;
	QSet<QString> ContentHashes;
	auto AddEvidenceItem = [&EvidenceItems, &LogicalPaths, &ContentHashes](
			QTreeWidgetItem* Item) {
		EvidenceItems.insert(Item);
		QString LogicalPath = Item->data(0, eLogicalPath).toString();
		if (!LogicalPath.isEmpty())
			LogicalPaths.insert(LogicalPath);
		QString Hash = Item->data(0, eHashValue).toString();
		if (IsSha256(Hash))
			ContentHashes.insert(Hash.toLower());
	};
	foreach(QTreeWidgetItem* Item, m_pTree->selectedItems()) {
		if (Item->isHidden())
			continue;

		if (Item->data(0, eIsEvidence).toBool())
			AddEvidenceItem(Item);
		else {
			QList<QTreeWidgetItem*> Descendants;
			AppendTreeItems(Item, Descendants);
			foreach(QTreeWidgetItem* Descendant, Descendants) {
				if (Descendant->data(0, eIsEvidence).toBool())
					AddEvidenceItem(Descendant);
			}
		}
	}

	if (EvidenceItems.isEmpty() || !CanDeleteHistory())
		return;

	QSet<QTreeWidgetItem*> MatchingItems;
	if (!ContentHashes.isEmpty()) {
		foreach(QTreeWidgetItem* Item, TreeItems(m_pTree)) {
			if (!Item->data(0, eIsEvidence).toBool())
				continue;
			QString Hash = Item->data(0, eHashValue).toString();
			if (!EvidenceItems.contains(Item) && IsSha256(Hash)
					&& ContentHashes.contains(Hash.toLower()))
				MatchingItems.insert(Item);
		}
	}
	if (!MatchingItems.isEmpty() && QMessageBox::question(
			this, "Sandboxie-Plus",
			tr("Also delete %1 other retained version(s) that have the same "
				"SHA-256 content hash as the selected evidence?")
				.arg(MatchingItems.count()),
			QMessageBox::Yes,
			QMessageBox::No | QMessageBox::Default | QMessageBox::Escape,
			QMessageBox::NoButton) == QMessageBox::Yes) {
		foreach(QTreeWidgetItem* Item, MatchingItems)
			AddEvidenceItem(Item);
	}

	QStringList Paths = LogicalPaths.values();
	Paths.sort(Qt::CaseInsensitive);
	QString PathList = Paths.mid(0, 5).join("\n");
	if (Paths.count() > 5)
		PathList += tr("\n... and %1 more").arg(Paths.count() - 5);

	if (QMessageBox::question(this, "Sandboxie-Plus",
			tr("Delete %1 retained version evidence item(s) for %2 file(s)?\n\n"
				"This removes only copies stored in the sandbox's FileHistory "
				"archive. It does not delete the current files inside the "
				"sandbox.\n\nAffected sandbox path(s):\n%3")
				.arg(EvidenceItems.count()).arg(Paths.count()).arg(PathList),
			QMessageBox::Yes,
			QMessageBox::No | QMessageBox::Default | QMessageBox::Escape,
			QMessageBox::NoButton) != QMessageBox::Yes)
		return;
	if (!CanDeleteHistory())
		return;

	RetainedVersionsCache::Remove(m_pBox->GetFileRoot());
	QString HistoryPath = QDir::cleanPath(
		m_pBox->GetFileRoot() + "\\FileHistory");
	QStringList FailedPaths;
	QStringList FailedFolders;
	QSet<QString> ArtifactFolders;
	QMap<QString, int> DeletedVersions;
	int UnjournaledVersions = 0;
	foreach(QTreeWidgetItem* Item, EvidenceItems) {
		QString ArtifactFolder = Item->data(0, eFolderPath).toString();
		if (!ArtifactFolder.isEmpty())
			ArtifactFolders.insert(ArtifactFolder);
		QString BinaryPath = Item->data(0, eBinaryPath).toString();
		QString MetadataPath = Item->data(0, eMetadataPath).toString();
		bool RemovedNonEmptyBinary = false;
		if (!BinaryPath.isEmpty() && QFile::exists(BinaryPath)) {
			bool NonEmptyBinary = QFileInfo(BinaryPath).size() > 0;
			if (!QFile::remove(BinaryPath)) {
				FailedPaths.append(BinaryPath);
				continue;
			}
			RemovedNonEmptyBinary = NonEmptyBinary;
		}
		if (RemovedNonEmptyBinary) {
			QString TruePath = Item->data(0, eTruePath).toString();
			if (TruePath.isEmpty())
				++UnjournaledVersions;
			else {
				QString Key = TruePath;
				for (int Index = 0; Index < Key.size(); ++Index) {
					ushort Value = Key.at(Index).unicode();
					if (Value >= 'A' && Value <= 'Z')
						Key[Index] = QChar(Value | 0x20);
				}
				++DeletedVersions[Key];
			}
		}
		if (!MetadataPath.isEmpty() && QFile::exists(MetadataPath)
				&& !QFile::remove(MetadataPath))
			FailedPaths.append(MetadataPath);
	}
	foreach(const QString& ArtifactFolder, ArtifactFolders) {
		QDir Folder(ArtifactFolder);
		if (Folder.exists() && Folder.entryList(
				QDir::AllEntries | QDir::Hidden | QDir::System |
				QDir::NoDotAndDotDot).isEmpty()
				&& !QDir().rmdir(ArtifactFolder))
			FailedFolders.append(ArtifactFolder);
	}
	int JournalFailureCount = 0;
	if (!DeletedVersions.isEmpty()
			&& !WriteFileHistoryDeletionJournal(HistoryPath, DeletedVersions)) {
		foreach(int Count, DeletedVersions)
			JournalFailureCount += Count;
	}

	Reload();
	if (!FailedPaths.isEmpty()) {
		QString FailedList = FailedPaths.mid(0, 10).join("\n");
		if (FailedPaths.count() > 10)
			FailedList += tr("\n... and %1 more").arg(FailedPaths.count() - 10);
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("%1 retained version evidence file(s) could not be deleted.\n\n%2")
				.arg(FailedPaths.count()).arg(FailedList));
	}
	if (!FailedFolders.isEmpty()) {
		QString FailedList = FailedFolders.mid(0, 10).join("\n");
		if (FailedFolders.count() > 10)
			FailedList += tr("\n... and %1 more")
				.arg(FailedFolders.count() - 10);
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("%1 empty retained-version artifact folder(s) could not be "
				"removed.\n\n%2")
				.arg(FailedFolders.count()).arg(FailedList));
	}
	if (UnjournaledVersions || JournalFailureCount) {
		QMessageBox::warning(this, "Sandboxie-Plus",
			tr("The File History deletion journal could not be updated for %1 "
				"deleted evidence item(s). The affected counters may remain "
				"conservative until the FileHistory archive is cleared.")
				.arg(UnjournaledVersions + JournalFailureCount));
	}
}


void CFileHistoryWindow::RemoveHistory()
{
	if (!CanDeleteHistory())
		return;

	if (QMessageBox::question(this, "Sandboxie-Plus",
			tr("Do you really want to remove all retained file versions for sandbox %1?\n\n"
				"This permanently deletes all retained evidence from the "
				"FileHistory archive. Current files inside the sandbox are "
				"not deleted.")
				.arg(CSandMan::GetBoxDisplayName(m_pBox)),
			QMessageBox::Yes,
			QMessageBox::No | QMessageBox::Default | QMessageBox::Escape,
			QMessageBox::NoButton) != QMessageBox::Yes)
		return;

	m_pRemoveHistory->setEnabled(false);
	if (m_pHistoryWatcher)
		m_pHistoryWatcher->Terminate();
	RetainedVersionsCache::Remove(m_pBox->GetFileRoot());
	SB_PROGRESS Status = m_pBox->CleanFileHistory();
	if (Status.GetStatus() == OP_ASYNC) {
		connect(Status.GetValue().data(), SIGNAL(Finished()),
			this, SLOT(ReloadAfterHistoryCleanup()));
		theGUI->AddAsyncOp(Status.GetValue(), false,
			tr("Removing retained file versions..."), this);
	}
	else if (Status.IsError()) {
		theGUI->CheckResults(QList<SB_STATUS>() << Status, this);
		ReloadAfterHistoryCleanup();
	}
	else
		ReloadAfterHistoryCleanup();
}
