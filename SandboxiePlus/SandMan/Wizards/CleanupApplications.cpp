#include "stdafx.h"
#include "BoxAssistant.h"
#include "../SandMan.h"
#include "../Helpers/WinAdmin.h"
#include <QCryptographicHash>
#include <QDataStream>
#include <QDialogButtonBox>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QPushButton>
#include <QLabel>
#include <QComboBox>
#include <QDir>
#include <QDialog>
#include <windows.h>

namespace {
const int ClosePosted = 0x434C;

struct SResource
{
    QString box, key, root, relative;
    QByteArray fileId;
    bool file = false; // A file with an empty relative path is the sandbox root itself.

    bool Registry() const { return !file; }
    QString Path() const { return Registry() ? key : (relative.isEmpty() ? root : root + "\\" + relative); }

    bool Read(CSbieAPI* api, QVariantMap& owners)
    {
        if (!api || !api->IsConnected())
            return false;
        const auto current = api->GetBoxByName(box);
        if (!current || !current->IsEnabled() || current->GetName() != box ||
            current->GetRegRoot() != key || current->GetFileRoot() != root)
            return false;
        if (Registry()) {
            const auto state = api->QueryBoxHiveState(box, key, root, &owners);
            return state == CSbieAPI::eHiveRecoveryStopped || state == CSbieAPI::eHiveTracked ||
                state == CSbieAPI::eHiveActive || state == CSbieAPI::eHiveUntracked;
        }
        QByteArray id;
        if (!api->QueryCleanupFileOwners(current, relative, id, owners) || id.isEmpty() ||
            (!fileId.isEmpty() && id != fileId))
            return false;
        fileId = id;
        return true;
    }
};

struct SCandidate
{
    SResource resource;
    DWORD pid = 0;
    quint64 created = 0;
    QString image, title, reason;
    QByteArray userSid;
    HWND window = nullptr;
    DWORD thread = 0;
    DWORD integrity = 0;

    QByteArray Fingerprint() const
    {
        QByteArray data;
        QDataStream out(&data, QIODevice::WriteOnly);
        out << resource.box << resource.key << resource.root << resource.file << resource.relative << resource.fileId
            << quint32(pid) << created << userSid << image << quint64(quintptr(window)) << quint32(thread)
            << title << quint32(integrity);
        return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
    }
};

class CProcessRef
{
public:
    explicit CProcessRef(DWORD pid)
        : handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid)) {}
    ~CProcessRef() { if (handle) CloseHandle(handle); }
    HANDLE handle;
private:
    Q_DISABLE_COPY(CProcessRef)
};

bool ReadUser(HANDLE process, QByteArray& sid, DWORD& integrity)
{
    HANDLE token;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return false;
    __declspec(align(8)) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    __declspec(align(8)) BYTE label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    DWORD size;
    const bool ok = GetTokenInformation(token, TokenUser, user, sizeof(user), &size)
        && GetTokenInformation(token, TokenIntegrityLevel, label, sizeof(label), &size);
    CloseHandle(token);
    if (!ok)
        return false;
    PSID owner = reinterpret_cast<TOKEN_USER*>(user)->User.Sid;
    PSID level = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(label)->Label.Sid;
    if (!IsValidSid(owner) || !IsValidSid(level) || *GetSidSubAuthorityCount(level) != 1)
        return false;
    sid = QByteArray((const char*)owner, GetLengthSid(owner));
    integrity = *GetSidSubAuthority(level, 0);
    return true;
}

bool Identify(HANDLE process, SCandidate& app, const FILETIME& snapshot)
{
    FILETIME start, exit, kernel, user;
    DWORD session, currentSession, ourLevel;
    QByteArray owner, current;
    WCHAR path[2048];
    DWORD length = _countof(path);
    if (!process || app.pid <= 4 || app.pid == GetCurrentProcessId() || GetProcessId(process) != app.pid ||
        WaitForSingleObject(process, 0) != WAIT_TIMEOUT ||
        !GetProcessTimes(process, &start, &exit, &kernel, &user) || CompareFileTime(&start, &snapshot) > 0 ||
        !ProcessIdToSessionId(app.pid, &session) || !session ||
        !ProcessIdToSessionId(GetCurrentProcessId(), &currentSession) || session != currentSession ||
        !ReadUser(process, owner, app.integrity) || !ReadUser(GetCurrentProcess(), current, ourLevel) ||
        current != owner || app.integrity >= SECURITY_MANDATORY_SYSTEM_RID ||
        !QueryFullProcessImageNameW(process, 0, path, &length))
        return false;

    app.userSid = owner;
    app.created = (quint64(start.dwHighDateTime) << 32) | start.dwLowDateTime;
    app.image = QString::fromWCharArray(path, int(length));
    const QString exe = app.image.section('\\', -1).toLower();
    if (exe == "sandman.exe" || exe == "sbiesvc.exe" || exe == "sbiectrl.exe" || exe == "explorer.exe")
        return false;
    return true;
}

// Require full query access (not granted for protected processes) and exclude
// critical processes. Check in the final caller, including after elevation.
bool CanRequestClose(DWORD pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return false;
    using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto query = reinterpret_cast<QueryProcess>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    ULONG critical = 1;
    const bool ok = query && query(process, 29 /* ProcessBreakOnTermination */, &critical, sizeof(critical), nullptr) == 0 && !critical;
    CloseHandle(process);
    return ok;
}

bool EligibleWindow(HWND window, DWORD pid, DWORD thread)
{
    DWORD owner = 0;
    const LONG style = GetWindowLongW(window, GWL_STYLE);
    return thread && GetWindowThreadProcessId(window, &owner) == thread && owner == pid &&
        window != GetShellWindow() && window != GetDesktopWindow() && IsWindowVisible(window) &&
        IsWindowEnabled(window) && !GetParent(window) && !GetWindow(window, GW_OWNER) &&
        (style & (WS_CAPTION | WS_SYSMENU)) == (WS_CAPTION | WS_SYSMENU) &&
        !(GetWindowLongW(window, GWL_EXSTYLE) & WS_EX_TOOLWINDOW);
}

QString WindowTitle(HWND window)
{
    WCHAR title[512] = {};
    return QString::fromWCharArray(title, GetWindowTextW(window, title, _countof(title)));
}

BOOL CALLBACK CollectWindows(HWND window, LPARAM data)
{
    DWORD pid = 0;
    const DWORD thread = GetWindowThreadProcessId(window, &pid);
    auto& windows = *reinterpret_cast<QMap<DWORD, QList<HWND>>*>(data);
    if (windows.contains(pid) && EligibleWindow(window, pid, thread))
        windows[pid].append(window);
    return TRUE;
}

QList<SCandidate> Applications(CSbieAPI* api, SResource resource, QString& error)
{
    FILETIME snapshot;
    GetSystemTimeAsFileTime(&snapshot);
    QVariantMap owners;
    if (!resource.Read(api, owners)) {
        error = CBoxAssistant::tr("The original resource or its sandbox could not be verified.");
        return {};
    }
    if (owners.isEmpty()) {
        error = CBoxAssistant::tr("No current application could be identified. This does not prove all handles are closed.");
        return {};
    }
    QMap<DWORD, QList<HWND>> windows;
    for (auto it = owners.cbegin(); it != owners.cend(); ++it)
        windows.insert(it.key().toUInt(), QList<HWND>());
    EnumWindows(CollectWindows, reinterpret_cast<LPARAM>(&windows));
    QList<SCandidate> result;
    for (auto it = windows.cbegin(); it != windows.cend(); ++it) {
        SCandidate app;
        app.resource = resource;
        app.pid = it.key();
        app.image = owners.value(QString::number(app.pid)).toString();
        CProcessRef process(app.pid);
        if (!Identify(process.handle, app, snapshot))
            app.reason = CBoxAssistant::tr("Protected application, another user or session, or identity unavailable.");
        else if (it.value().isEmpty())
            app.reason = CBoxAssistant::tr("No eligible application window.");
        else if ((app.integrity < SECURITY_MANDATORY_HIGH_RID || IsElevated()) && !CanRequestClose(app.pid))
            app.reason = CBoxAssistant::tr("Critical or protected application, or access denied.");
        if (!app.reason.isEmpty()) {
            result.append(app);
            continue;
        }
        for (HWND window : it.value()) {
            app.window = window;
            app.thread = GetWindowThreadProcessId(window, nullptr);
            app.title = WindowTitle(window);
            if (EligibleWindow(window, app.pid, app.thread))
                result.append(app);
        }
    }
    return result;
}

bool StillOwns(CSbieAPI* api, const SCandidate& selected, HANDLE process)
{
    SCandidate fresh = selected;
    FILETIME snapshot;
    GetSystemTimeAsFileTime(&snapshot);
    QVariantMap owners;
    if (!fresh.resource.Read(api, owners) || !owners.contains(QString::number(selected.pid)) ||
        !Identify(process, fresh, snapshot) || !CanRequestClose(fresh.pid))
        return false;
    fresh.title = WindowTitle(fresh.window);
    return fresh.Fingerprint() == selected.Fingerprint() && WaitForSingleObject(process, 0) == WAIT_TIMEOUT &&
        EligibleWindow(fresh.window, fresh.pid, fresh.thread);
}

int ConfirmClose(CSbieAPI* api, HWND parent, const SCandidate& selected)
{
    CProcessRef process(selected.pid);
    if (!selected.reason.isEmpty() || !StillOwns(api, selected, process.handle))
        return ERROR_INVALID_DATA;
    // A window caption comes from the application, not the wizard.
    QString caption = selected.title.left(120);
    for (int i = 0; i < caption.size(); ++i) {
        if (!caption.at(i).isPrint() || caption.at(i).isSpace())
            caption[i] = ' ';
    }
    const QString question = CBoxAssistant::tr("Request normal closure of this window?\n\nApplication: %1\nPID: %2\nWindow: %3\nSandbox: %4\nResource: %5\n\nSave your work first. The application may close without prompting, ask you to save, or ignore the request.")
        .arg(selected.image, QString::number(selected.pid), caption, selected.resource.box, selected.resource.Path());
    if (MessageBoxW(parent, question.toStdWString().c_str(), L"Sandboxie-Plus",
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION | MB_SETFOREGROUND) != IDYES)
        return ERROR_CANCELLED;
    if ((parent && !IsWindow(parent)) || !StillOwns(api, selected, process.handle))
        return ERROR_INVALID_DATA;
    return PostMessageW(selected.window, WM_CLOSE, 0, 0) ? ClosePosted : ERROR_ACCESS_DENIED;
}
}

// The helper receives no PID or window handle. Resolve the resource under the
// current driver's box roots and reproduce the selection before asking again.
int CBoxAssistant::RunCloseApplicationHelper(const QByteArray& name, const QByteArray& resource, const QByteArray& fingerprint)
{
    if (name.isEmpty() || name.size() > 512 || resource.isEmpty() || resource.size() > 12289 ||
        fingerprint.size() != 64 || !IsElevated() || GetModuleHandleW(L"SbieDll.dll"))
        return ERROR_INVALID_PARAMETER;
    const QString boxName = QString::fromUtf8(QByteArray::fromHex(name));
    if (boxName.contains(QChar(0)) || boxName.toUtf8().toHex() != name)
        return ERROR_INVALID_PARAMETER;
    SResource source;
    if (resource != "r") {
        source.file = true;
        source.relative = resource == "f" ? QString() : QString::fromUtf8(QByteArray::fromHex(resource.mid(1)));
        if (resource != "f" + source.relative.toUtf8().toHex())
            return ERROR_INVALID_PARAMETER;
    }
    CHiveQueryAPI api;
    if (!api.Connect(false, false) || !api.ReloadBoxes(true))
        return ERROR_NOT_READY;
    const auto box = api.GetBoxByName(boxName);
    if (!box || !box->IsEnabled() || box->GetName() != boxName)
        return ERROR_INVALID_DATA;
    source.box = boxName;
    source.key = box->GetRegRoot();
    source.root = box->GetFileRoot();
    QString error;
    const auto apps = Applications(&api, source, error);
    for (const auto& app : apps) {
        if (app.reason.isEmpty() && app.integrity >= SECURITY_MANDATORY_HIGH_RID &&
            app.Fingerprint() == fingerprint)
            return ConfirmClose(&api, nullptr, app);
    }
    return ERROR_INVALID_DATA;
}

namespace {
class CBlockingApplications : public QDialog
{
public:
    CBlockingApplications(QWidget* parent, const QVariantList& args, const QString& selected)
        : QDialog(parent)
    {
        setWindowTitle(CBoxAssistant::tr("Blocking applications"));
        setAttribute(Qt::WA_DeleteOnClose);
        resize(720, 380);
        auto layout = new QVBoxLayout(this);
        auto help = new QLabel(CBoxAssistant::tr("These applications may be using the resource. Select one window to request normal closure. Save your work first."));
        help->setWordWrap(true);
        layout->addWidget(help);
        list = new QTreeWidget();
        list->setHeaderLabels({CBoxAssistant::tr("Application"), CBoxAssistant::tr("PID"),
            CBoxAssistant::tr("Resource"), CBoxAssistant::tr("Window")});
        list->setRootIsDecorated(false);
        list->setColumnWidth(0, 170);
        list->setColumnWidth(1, 80);
        layout->addWidget(list);
        details = new QLabel();
        details->setTextFormat(Qt::PlainText);
        details->setTextInteractionFlags(Qt::TextSelectableByMouse);
        details->setWordWrap(true);
        layout->addWidget(details);
        status = new QLabel();
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        auto refresh = buttons->addButton(CBoxAssistant::tr("Refresh"), QDialogButtonBox::ActionRole);
        closeWindow = buttons->addButton(CBoxAssistant::tr("Request Close..."), QDialogButtonBox::ActionRole);
        closeWindow->setAutoDefault(false);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(refresh, &QPushButton::clicked, this, [this]() { Refresh(); });
        connect(closeWindow, &QPushButton::clicked, this, [this]() { Request(); });
        connect(list, &QTreeWidget::itemSelectionChanged, this, [this]() { UpdateSelection(); });

        const bool fixed = args.size() >= 5;
        if (fixed)
            resources.append(SResource{args.at(2).toString(), args.at(3).toString(), args.at(4).toString(), {}, {}});
        else if (args.isEmpty()) {
            const auto box = theAPI ? theAPI->GetBoxByName(selected) : CSandBoxPtr();
            if (box)
                resources.append(SResource{box->GetName(), box->GetRegRoot(), box->GetFileRoot(), {}, {}});
        }
        if (!args.isEmpty()) {
            const auto context = args.value(fixed ? 5 : 2).toMap();
            const QString root = context.value("root").toString();
            const QString base = QDir::toNativeSeparators(root);
            const QString prefix = base + "\\";
            const QString path = args.at(0).toString();
            const auto id = context.value("id").toByteArray();
            const bool atRoot = path.compare(base, Qt::CaseInsensitive) == 0;
            if (!id.isEmpty() && !root.isEmpty() && (atRoot ||
                    (path.startsWith(prefix, Qt::CaseInsensitive) && path.size() > prefix.size())))
                resources.append(SResource{context.value("box").toString(), context.value("key").toString(),
                    root, atRoot ? QString() : path.mid(prefix.size()), id, true});
            else if (!args.value(1).toMap().isEmpty())
                fileUnavailable = true;
        }
        Refresh();
    }

private:
    void Refresh()
    {
        list->clear();
        applications.clear();
        QStringList notes;
        if (resources.isEmpty() || fileUnavailable)
            notes << CBoxAssistant::tr("File identity is unavailable. The original report is for information only.");
        for (const auto& resource : resources) {
            QString error;
            const auto apps = Applications(theAPI, resource, error);
            const auto type = resource.Registry() ? CBoxAssistant::tr("Registry") : CBoxAssistant::tr("File or folder");
            if (!error.isEmpty())
                notes << type + ": " + error;
            for (const auto& app : apps) {
                applications.append(app);
                new QTreeWidgetItem(list, QStringList() << app.image.section('\\', -1) << QString::number(app.pid)
                    << type << app.title);
            }
        }
        status->setText(notes.join("\n"));
        UpdateSelection();
    }

    int Selection() const
    {
        const auto selected = list->selectedItems();
        return selected.size() == 1 ? list->indexOfTopLevelItem(selected.first()) : -1;
    }

    void UpdateSelection()
    {
        const int index = Selection();
        QString why;
        QString text;
        bool elevate = false;
        if (index < 0 || index >= applications.size())
            why = applications.isEmpty() ? CBoxAssistant::tr("No verified application is available.")
                                         : CBoxAssistant::tr("Select an application window.");
        else {
            const auto& app = applications.at(index);
            text = app.image + "\n" + app.resource.Path();
            why = app.reason;
            if (!why.isEmpty() && app.image.section('\\', -1).compare("explorer.exe", Qt::CaseInsensitive) == 0) {
                DWORD shellPid = 0;
                const HWND shell = GetShellWindow();
                if (shell && GetWindowThreadProcessId(shell, &shellPid) && shellPid == app.pid)
                    why = CBoxAssistant::tr("This Explorer process runs the Windows desktop and taskbar. Ending it can make both disappear. Close the affected folder window instead, then refresh.");
            }
            elevate = why.isEmpty() && app.integrity >= SECURITY_MANDATORY_HIGH_RID && !IsElevated();
        }
        if (GetModuleHandleW(L"SbieDll.dll"))
            why = CBoxAssistant::tr("This action requires an unsandboxed Sandboxie Manager.");
        closeWindow->setEnabled(why.isEmpty());
        closeWindow->setIcon(elevate ? CSandMan::GetIcon("Shield9") : QIcon());
        if (elevate && why.isEmpty())
            text += "\n" + CBoxAssistant::tr("Only this request needs administrator privileges.");
        if (!why.isEmpty())
            text += (text.isEmpty() ? QString() : "\n") + why;
        details->setText(text);
    }

    void Completed(DWORD code)
    {
        if (code == ERROR_CANCELLED)
            return;
        Refresh();
        const QString result = code == ClosePosted
            ? CBoxAssistant::tr("Close requested, not confirmed. Respond to any save prompt, then refresh the wizard before retrying cleanup.")
            : CBoxAssistant::tr("No close request was confirmed. Access was denied or the application, window or resource changed.");
        status->setText(result + "\n" + status->text());
    }

    void Request()
    {
        const int index = Selection();
        if (index < 0 || index >= applications.size() || !closeWindow->isEnabled() || GetModuleHandleW(L"SbieDll.dll"))
            return;
        const auto app = applications.at(index);
        if (app.integrity >= SECURITY_MANDATORY_HIGH_RID && !IsElevated()) {
            const QByteArray resource = app.resource.Registry() ? QByteArray("r") : "f" + app.resource.relative.toUtf8().toHex();
            const QString params = QStringLiteral("-close-cleanup-window %1 %2 %3")
                .arg(QString::fromLatin1(app.resource.box.toUtf8().toHex()), QString::fromLatin1(resource),
                    QString::fromLatin1(app.Fingerprint()));
            CBoxAssistant::StartCleanupHelper(this, params, [this](DWORD code) { Completed(code); });
        } else {
            QPointer<CBlockingApplications> guard(this);
            const int result = ConfirmClose(theAPI, (HWND)winId(), app);
            if (guard)
                Completed(result);
        }
    }

    QTreeWidget* list;
    QLabel* details;
    QLabel* status;
    QPushButton* closeWindow;
    QList<SResource> resources;
    QList<SCandidate> applications;
    bool fileUnavailable = false;
};
}

QPushButton* CBoxAssistant::CreateBlockingApplicationsButton(QWizardPage* page,
    const QVariantList& args, QComboBox* boxes)
{
    auto button = new QPushButton(tr("Blocking applications..."), page);
    button->setAutoDefault(false);
    auto update = [=]() {
        const bool available = !args.isEmpty() || (boxes && !boxes->currentData().toString().isEmpty());
        button->setEnabled(available);
        button->setToolTip(available ? QString() : tr("Select the affected sandbox first."));
    };
    if (boxes)
        connect(boxes, QOverload<int>::of(&QComboBox::currentIndexChanged), button, update);
    update();
    connect(button, &QPushButton::clicked, page, [=]() {
        auto dialog = new CBlockingApplications(page, args, boxes ? boxes->currentData().toString() : QString());
        dialog->open();
    });
    return button;
}
