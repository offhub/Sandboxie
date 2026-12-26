#include "stdafx.h"
#include "../Brand.h"

#include "BoxAssistant.h"
#include "../MiscHelpers/Common/Common.h"
#include "../MiscHelpers/Common/OtherFunctions.h"
#include "../Windows/SettingsWindow.h"
#include "../Windows/SelectBoxWindow.h"
#include "../SandMan.h"
#include "Helpers/WinAdmin.h"
#include <QButtonGroup>
#include <QToolButton>
#include <QRegularExpression>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QClipboard>
#include <QTextDocument>
#include <QtMath>
#include "../Engine/WizardObject.h"
#include <QComboBox>
#include <QCryptographicHash>
#include <QDataStream>
#ifdef _WIN32
#include <QWinEventNotifier>
#endif
#include <QElapsedTimer>
#include <QTimer>
#include <QTreeWidget>
#include <QCheckBox>
#include <QHeaderView>
#include <QtConcurrent>
#include <functional>
#include "../QSbieAPI/SbieUtils.h"
#include "../Engine/BoxEngine.h"
#include "../Engine/SysObject.h"
#include "../Engine/ScriptManager.h"
#include "../MiscHelpers/Archive/Archive.h"
#include <QJsonDocument>
#include <QJsonObject>
#include "../MiscHelpers/Common/CheckableMessageBox.h"
#include <QHttpMultiPart>
#include "../Views/TraceView.h"
#include "../AddonManager.h"
#include "../Boxes/BoxReport.h"

#include "../MiscHelpers/Common/NetworkAccessManager.h"
#include "../CustomStyles.h"
#include "../OnlineUpdater.h"
#ifdef _WIN32
#include <windows.h>
#endif

CBoxAssistant::CBoxAssistant(QWidget *parent, bool diagnosticsOnly)
    : QWizard(parent)
{
    BrandFitSideLogo(this); // the picture at the side: as high as the wizard, whatever the fonts make of it
    setWindowTitle(tr("Troubleshooting Wizard"));

    m_pEngine = NULL;
    m_bUseDebugger = false;
    m_pDebugger = NULL;
    m_NextCounter = 0;
    setWizardStyle(ModernStyle);
    setPixmap(QWizard::LogoPixmap, QPixmap(BrandAppIcon()).scaled(64, 64, Qt::KeepAspectRatio, Qt::SmoothTransformation));

    // Native diagnostics do not need scripts, updates or a debugger.
    if (diagnosticsOnly)
        return;

	QAction* pDbgAction = new QAction(tr("Toggle Debugger"));
	pDbgAction->setShortcut(QKeySequence("Ctrl+Shift+D"));
	connect(pDbgAction, SIGNAL(triggered()), this, SLOT(OnToggleDebugger()));
    addAction(pDbgAction);

    setPage(Page_Begin, new CBeginPage);
    setPage(Page_Group, new CGroupPage);
    setPage(Page_List, new CListPage);
    setPage(Page_Run, new CRunPage);
    setPage(Page_Submit, new CSubmitPage);
    setPage(Page_Complete, new CCompletePage);

    theGUI->GetScripts()->LoadIssues();
    connect(theGUI->GetScripts(), SIGNAL(IssuesUpdated), this, SLOT(IssuesUpdated()));
}

CBoxAssistant::~CBoxAssistant()
{
}

#ifdef _WIN32
// Use the standard wizard worker and query/reply loop without installing
// the normal system, settings, debugger or shadow sandbox bindings.
class CCleanupEngine final : public CWizardEngine
{
public:
    explicit CCleanupEngine(QObject* parent) : CWizardEngine(parent) {}
    ~CCleanupEngine() override { Stop(); }

protected:
    void init() override
    {
        m_pEngine->globalObject().setProperty("wizard", m_pEngine->newQObject(new JCleanupWizard(this)));
    }
};

extern "C" long VerifyFileSignature(const wchar_t* FilePath, const wchar_t* SigFile);

// This is a UI routing hint only. The service still authorizes every request.
static bool HiveRetryNeedsElevation()
{
    if (IsElevated())
        return false;
    const QString path = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    // The verifier prefixes the path with \??\ and appends .sig.
    return path.isEmpty() || path.size() + 8 >= MAX_PATH ||
        VerifyFileSignature(path.toStdWString().c_str(), nullptr) < 0;
}

static QByteArray HiveRetryFingerprint(const CSbieAPI::SHiveAction& retry)
{
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream << retry.boxName << retry.regRoot << retry.fileRoot << retry.nativeRoot << retry.cookie;
    if (!retry.mountedPath.isEmpty())
        stream << QByteArray("tracked-collision") << retry.mountedPath;
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
}

// A normal process exit is not proof that a retry was accepted.
static const int RetryAccepted = 0x5248;
static const int HiveUnloaded = 0x5548;

static QString HiveActionPrompt(const CSbieAPI::SHiveAction& target)
{
    if (!target.mountedPath.isEmpty())
        return CBoxAssistant::tr("Request another unload attempt for the previously tracked hive of sandbox %1?\n\nRegistry root: %2\nMounted hive: %3\nCurrently expected hive: %4\\RegHive\n\nThis will not close applications or delete files.")
            .arg(target.boxName, target.regRoot, target.mountedPath, target.nativeRoot);
    if (target.IsUntracked())
        return CBoxAssistant::tr("Unload the untracked registry hive for sandbox %1?\n\nRegistry root: %2\nBacking file: %3\\RegHive\n\nThe current driver has no record of mounting it. Proceed only if you recognize this sandbox and file.")
            .arg(target.boxName, target.regRoot, target.fileRoot);
    return CBoxAssistant::tr("Request one more unload attempt for sandbox %1?\n\nThis will not close applications or delete files.").arg(target.boxName);
}

int CBoxAssistant::RunHiveRetryHelper(const QByteArray& name, const QByteArray& fingerprint)
{
    if (name.isEmpty() || name.size() > 512 || fingerprint.size() != 64)
        return ERROR_INVALID_PARAMETER;
    const QString boxName = QString::fromUtf8(QByteArray::fromHex(name));
    if (boxName.contains(QChar(0)) || boxName.toUtf8().toHex() != name)
        return ERROR_INVALID_PARAMETER;

    CHiveQueryAPI api;
    if (!api.Connect(false, false) || !api.ReloadBoxes(true))
        return ERROR_NOT_READY;
    const CSandBoxPtr box = api.GetBoxByName(boxName);
    CSbieAPI::SHiveAction current;
    if (!box || !box->IsEnabled())
        return ERROR_INVALID_DATA;
    QVariantMap owners;
    CSbieAPI::SHivePaths paths;
    api.QueryBoxHiveAction(box->GetName(), box->GetRegRoot(), box->GetFileRoot(), &owners, current, nullptr, paths);
    if (current.boxName.isEmpty() || HiveRetryFingerprint(current) != fingerprint)
        return ERROR_INVALID_DATA;

    // Confirm inside the elevated process even if it was launched independently.
    const QString text = HiveActionPrompt(current);
    if (MessageBoxW(nullptr, text.toStdWString().c_str(), L"Sandboxie-Plus",
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND) != IDYES)
        return ERROR_CANCELLED;
    if (current.IsUntracked())
        return api.UnloadUntrackedHive(current) ? HiveUnloaded : ERROR_ACCESS_DENIED;
    return api.RetryHiveAction(current) ? RetryAccepted : ERROR_ACCESS_DENIED;
}

// The script never receives a cookie or a callable unload operation.
static int ConfirmHiveRetry(QWidget* parent, CSbieAPI::SHiveAction retry)
{
    QMessageBox confirm(QMessageBox::Question, CBoxAssistant::tr("Registry hive unload"),
        HiveActionPrompt(retry),
        QMessageBox::Yes | QMessageBox::No, parent);
    confirm.setTextFormat(Qt::PlainText);
    confirm.setDefaultButton(QMessageBox::No);
    if (confirm.exec() != QMessageBox::Yes)
        return 0;
    CSandBoxPtr box = theAPI ? theAPI->GetBoxByName(retry.boxName) : CSandBoxPtr();
    if (!box || box->GetRegRoot() != retry.regRoot || box->GetFileRoot() != retry.fileRoot)
        return retry.IsUntracked() ? -5 : -3;
    if (retry.IsUntracked())
        return theAPI->UnloadUntrackedHive(retry) ? -4 : -5;
    return theAPI->RetryHiveAction(retry) ? -2 : -3;
}

static void UpdateHiveButton(QPushButton* button, const CSbieAPI::SHiveAction& target)
{
    const bool elevate = target.IsUntracked() ? !IsElevated() : HiveRetryNeedsElevation();
    button->setText(target.IsUntracked() ? CBoxAssistant::tr("Unload untracked hive") : CBoxAssistant::tr("Retry unloading"));
    button->setIcon(elevate ? CSandMan::GetIcon("Shield9") : QIcon());
    button->setToolTip(elevate ? CBoxAssistant::tr("Administrator privileges are required for this action only. Sandboxie Manager will not restart.") : QString());
}

// Keep unavailable actions separate from the live target and its click handler.
// Only native snapshots decide which action is shown, never script replies.
class CHiveActionNotice : public QWidget
{
public:
    explicit CHiveActionNotice(QVBoxLayout* layout, bool reserveRow = true)
    {
        auto row = new QHBoxLayout(this);
        row->setContentsMargins(0, 0, 0, 0);
        blocked = new QPushButton();
        blocked->setEnabled(false);
        blocked->setAutoDefault(false);
        row->addWidget(blocked);
        open = new QPushButton(CBoxAssistant::tr("Open Registry Editor"));
        copy = new QPushButton(CBoxAssistant::tr("Copy registry path"));
        for (auto button : { open, copy }) {
            button->setAutoDefault(false);
            row->addWidget(button, 1);
        }
        connect(copy, &QPushButton::clicked, this, [this]() {
            if (!keyPath.isEmpty())
                QApplication::clipboard()->setText(keyPath);
        });
        connect(open, &QPushButton::clicked, this, [this]() {
            const QString path = keyPath;
            if (path.isEmpty())
                return;
            const QString selection = FindWindowW(L"RegEdit_RegEdit", nullptr)
                ? CBoxAssistant::tr("Registry Editor is <b>ALREADY OPEN</b> and <i>may keep the previously selected key.</i> <font color='red'><b>Before unloading, verify that this exact hive root is selected:</b></font>")
                : CBoxAssistant::tr("Sandboxie will try to select this hive root. Verify the selection before unloading:");
            QMessageBox confirm(QMessageBox::Warning, CBoxAssistant::tr("Open Registry Editor"),
                CBoxAssistant::tr("This opens the host registry outside the sandbox. Changes or deletions affect Windows and installed applications directly.<br><br>"
                                  "%1<br>%2<br><br>"
                                  "If the key is not selected, use Copy registry path and paste it into Registry Editor's address bar.").arg(selection, path.toHtmlEscaped()),
                QMessageBox::Open | QMessageBox::Cancel, this);
            confirm.setTextFormat(Qt::RichText);
            confirm.setDefaultButton(QMessageBox::Cancel);
            if (confirm.exec() == QMessageBox::Open && path == keyPath && isVisible())
                ShellOpenRegKey(path);
        });
        auto policy = sizePolicy();
        policy.setVerticalPolicy(QSizePolicy::Fixed);
        policy.setRetainSizeWhenHidden(reserveRow);
        setSizePolicy(policy);
        reason = new QLabel();
        reason->setWordWrap(true);
        layout->addWidget(reason);
        Reset();
    }

    void Reset()
    {
        keyPath.clear();
        open->hide();
        copy->hide();
        blocked->show();
        reason->hide();
        hide();
    }

    void ShowBlocked(const QVariantMap& snapshot, const CSbieAPI::SHiveAction& target, const QString& regRoot)
    {
        Reset();
        if (!target.boxName.isEmpty())
            return;
        QString action = CBoxAssistant::tr("Unload hive");
        QString why;
        if (snapshot.value("untracked").toBool()) {
            action = CBoxAssistant::tr("Unload untracked hive");
            if (snapshot.value("hasRegistryOwners").toBool())
                why = CBoxAssistant::tr("Close the applications listed under Open registry handles, then refresh.");
            else if (snapshot.value("restricted").toBool())
                why = CBoxAssistant::tr("The driver does not allow manual unloading for this registry root.");
            else if (snapshot.value("probeBusy").toBool())
                why = CBoxAssistant::tr("The driver is busy. Wait for registry operations to finish, then refresh.");
            else
                why = CBoxAssistant::tr("The driver could not verify unload eligibility. Refresh and check driver compatibility.");
        } else if (snapshot.value("stopped").toBool()) {
            action = CBoxAssistant::tr("Retry unloading");
            why = CBoxAssistant::tr("Automatic retries have stopped. The driver did not provide a manual retry for this mount.");
        } else if (snapshot.value("active").toBool())
            why = CBoxAssistant::tr("The hive is in use. Close sandboxed applications, then refresh.");
        else if (snapshot.value("busy").toBool())
            why = CBoxAssistant::tr("A registry operation is in progress. Wait for it to finish, then refresh.");
        else if (snapshot.value("differentPath").toBool()) {
            // Use the checked native root, never a path from the script or the error report.
            const QString user = QStringLiteral("\\REGISTRY\\USER\\");
            const QString machine = QStringLiteral("\\REGISTRY\\MACHINE\\");
            if (regRoot.startsWith(user, Qt::CaseInsensitive) && regRoot.size() > user.size())
                keyPath = QStringLiteral("Computer\\HKEY_USERS\\") + regRoot.mid(user.size());
            else if (regRoot.startsWith(machine, Qt::CaseInsensitive) && regRoot.size() > machine.size())
                keyPath = QStringLiteral("Computer\\HKEY_LOCAL_MACHINE\\") + regRoot.mid(machine.size());
            if (!keyPath.isEmpty()) {
                blocked->hide();
                open->show();
                copy->show();
                reason->setTextFormat(Qt::RichText);
                reason->setText(CBoxAssistant::tr("Sandboxie cannot verify the backing file. Only proceed if you have confirmed that the hive belongs to this sandbox and is not in use.<br>"
                                                 "In Registry Editor, select the hive's root key shown above, choose <b>File &gt; Unload Hive...</b>, and confirm. Then refresh the diagnostic results."));
                reason->show();
                show();
                return;
            }
            why = CBoxAssistant::tr("The backing paths differ. Sandboxie cannot confirm that they refer to the same file.");
        } else if (snapshot.value("tracked").toBool())
            why = CBoxAssistant::tr("The driver is tracking this hive. No manual retry is available.");
        else
            return;
        blocked->setText(action);
        blocked->setToolTip(why);
        reason->show();
        reason->setTextFormat(Qt::PlainText);
        reason->setText(CBoxAssistant::tr("Unavailable: %1").arg(why));
        show();
    }

private:
    QString keyPath;
    QPushButton* blocked;
    QPushButton* open;
    QPushButton* copy;
    QLabel* reason;
};

void CBoxAssistant::StartCleanupHelper(QWidget* parent, const QString& params, const std::function<void(quint32)>& done,
    bool reportCancellation)
{
    const QString path = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    QPointer<QWidget> guard(parent);
    parent->setEnabled(false);
    HANDLE process = nullptr;
    const int launch = StartElevated(path.toStdWString(), params.toStdWString(), process);
    if (!guard) {
        if (process)
            CloseHandle(process);
        return;
    }
    if (launch || !process) {
        if (process)
            CloseHandle(process);
        parent->setEnabled(true);
        if (launch != -102 || reportCancellation)
            done(launch == -102 ? ERROR_CANCELLED : ERROR_ACCESS_DENIED);
        return;
    }

    auto watcher = new QWinEventNotifier(process, parent);
    QObject::connect(watcher, &QObject::destroyed, [process]() { CloseHandle(process); });
    QObject::connect(watcher, &QWinEventNotifier::activated, parent, [=]() {
        watcher->setEnabled(false);
        watcher->deleteLater();
        parent->setEnabled(true);
        DWORD code = 0;
        if (!GetExitCodeProcess(process, &code))
            code = ERROR_ACCESS_DENIED;
        if (code != ERROR_CANCELLED || reportCancellation)
            done(code);
    });
}

static void DispatchHiveAction(QWidget* parent, const CSbieAPI::SHiveAction& target,
    const std::function<void(int)>& done)
{
    const bool stale = target.IsUntracked();
    if (!(stale ? !IsElevated() : HiveRetryNeedsElevation())) {
        QPointer<QWidget> guard(parent);
        const int result = ConfirmHiveRetry(parent, target);
        if (guard)
            done(result);
        return;
    }

    const QString params = QStringLiteral("-retry-hive %1 %2")
        .arg(QString::fromLatin1(target.boxName.toUtf8().toHex()), QString::fromLatin1(HiveRetryFingerprint(target)));
    CBoxAssistant::StartCleanupHelper(parent, params, [=](quint32 code) {
        if (code == ERROR_CANCELLED)
            done(0);
        else
            done(stale ? (code == HiveUnloaded ? -4 : -5) : (code == RetryAccepted ? -2 : -3));
    }, true);
}

static void BindHiveRetry(QPushButton* button, QWizardPage* page,
    const QSharedPointer<CSbieAPI::SHiveAction>& retry, const std::function<void(int)>& done)
{
    if (!retry->boxName.isEmpty())
        UpdateHiveButton(button, *retry);
    QObject::connect(button, &QPushButton::clicked, page, [=]() {
        if (!retry->boxName.isEmpty())
            DispatchHiveAction(page, *retry, [done](int result) {
                if (result)
                    done(result);
            });
    });
}

static bool HasUniqueHiveRoot(const CSandBoxPtr& box)
{
    if (!theAPI || !theAPI->IsConnected() || !box || !box->IsEnabled() ||
            box->GetRegRoot().isEmpty() || box->GetFileRoot().isEmpty() ||
            theAPI->GetBoxByName(box->GetName()) != box)
        return false;
    const auto boxes = theAPI->GetAllBoxes();
    for (const auto& other : boxes)
        if (other != box && !other->GetRegRoot().compare(box->GetRegRoot(), Qt::CaseInsensitive))
            return false;
    return true;
}

void CBoxAssistant::ShowBoxHive(QWidget* parent, const CSandBoxPtr& box)
{
    if (!HasUniqueHiveRoot(box)) {
        QMessageBox::warning(parent, tr("Registry hive diagnostics"),
            tr("The sandbox is unavailable or shares its registry root with another sandbox."));
        return;
    }
    auto wizard = new CBoxAssistant(parent, true);
    wizard->setAttribute(Qt::WA_DeleteOnClose);
    wizard->ShowCleanup(tr("Sandbox: %1").arg(box->GetName()),
        QVariantList{QString(), QVariantMap(), box->GetName(), box->GetRegRoot(), box->GetFileRoot()});
    wizard->open();
}

// Keep the scan independent of the manager's mutable box objects. Only native
// eligibility queries can populate an action, never the displayed status.
class CStaleHiveDialog final : public QDialog
{
    struct Entry {
        QString name, root, file, status, guidance;
        bool disabled = false;
        bool canReview = false;
        CSbieAPI::SHiveAction action;
    };
    struct Scan {
        bool connected = false;
        QList<Entry> entries;
    };

    static Scan ScanBoxes()
    {
        Scan scan;
        CHiveQueryAPI api;
        if (!api.Connect(false, false) || !api.ReloadBoxes(true))
            return scan;
        scan.connected = true;
        const auto boxes = api.GetAllBoxes();
        QHash<QString, int> roots;
        for (const auto& box : boxes)
            ++roots[box->GetRegRoot().toCaseFolded()];
        for (const auto& box : boxes) {
            Entry entry;
            entry.name = box->GetName();
            entry.root = box->GetRegRoot();
            entry.file = box->GetFileRoot();
            entry.disabled = !box->IsEnabled();
            if (entry.disabled)
                entry.status = CBoxAssistant::tr("Disabled");
            else if (entry.root.isEmpty() || entry.file.isEmpty())
                entry.status = CBoxAssistant::tr("Unavailable");
            else if (roots.value(entry.root.toCaseFolded()) != 1)
                entry.status = CBoxAssistant::tr("Shared registry root");
            else {
                entry.canReview = true;
                int delay = -1;
                if (api.QueryBoxHiveProgress(entry.name, entry.root, entry.file, delay) == CSbieAPI::eHiveNotMounted)
                    continue;
                QVariantMap owners;
                CSbieAPI::SHivePaths paths;
                const auto state = api.QueryBoxHiveAction(entry.name, entry.root, entry.file,
                    &owners, entry.action, nullptr, paths);
                if (!owners.isEmpty()) {
                    entry.status = CBoxAssistant::tr("Open registry handles");
                    entry.action = CSbieAPI::SHiveAction();
                } else if (entry.action.cookie)
                    entry.status = state == CSbieAPI::eHiveRecoveryStopped ? CBoxAssistant::tr("Automatic retries stopped")
                        : CBoxAssistant::tr("Tracked hive at previous path");
                else if (entry.action.IsUntracked())
                    entry.status = CBoxAssistant::tr("Untracked, matching path");
                else {
                    switch (state) {
                    case CSbieAPI::eHiveActive:
                        entry.status = CBoxAssistant::tr("In use");
                        entry.guidance = CBoxAssistant::tr("Close sandboxed applications");
                        break;
                    case CSbieAPI::eHiveBusy:
                        entry.status = CBoxAssistant::tr("Busy");
                        entry.guidance = CBoxAssistant::tr("Wait and refresh");
                        break;
                    case CSbieAPI::eHiveTracked: entry.status = CBoxAssistant::tr("Tracked by driver"); break;
                    case CSbieAPI::eHiveDifferentPath: entry.status = CBoxAssistant::tr("Different backing path"); break;
                    case CSbieAPI::eHiveUntracked: entry.status = CBoxAssistant::tr("Untracked, not eligible"); break;
                    case CSbieAPI::eHiveRecoveryStopped: entry.status = CBoxAssistant::tr("Retry unavailable"); break;
                    default: entry.status = CBoxAssistant::tr("Could not verify"); break;
                    }
                }
            }
            scan.entries.append(entry);
        }
        return scan;
    }

public:
    explicit CStaleHiveDialog(QWidget* parent) : QDialog(parent)
    {
        setWindowTitle(CBoxAssistant::tr("Review Stale Registry Hives"));
        setAttribute(Qt::WA_DeleteOnClose);
        auto layout = new QVBoxLayout(this);
        auto intro = new QLabel(CBoxAssistant::tr("All configured sandboxes are checked. Each selected hive requires confirmation. Cancel a confirmation to stop the remaining requests."));
        intro->setWordWrap(true);
        layout->addWidget(intro);
        tree = new QTreeWidget();
        tree->setRootIsDecorated(false);
        tree->setHeaderLabels({CBoxAssistant::tr("Sandbox"), CBoxAssistant::tr("Status"),
            CBoxAssistant::tr("Action"), CBoxAssistant::tr("Result")});
        tree->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        layout->addWidget(tree);
        auto footer = new QHBoxLayout();
        summary = new QLabel();
        footer->addWidget(summary, 1);
        showDisabled = new QCheckBox(CBoxAssistant::tr("Show disabled sandboxes"));
        footer->addWidget(showDisabled);
        layout->addLayout(footer);
        connect(showDisabled, &QCheckBox::toggled, this, [this]() { ApplyFilter(); });
        auto buttons = new QHBoxLayout();
        layout->addLayout(buttons);
        refresh = new QPushButton(CBoxAssistant::tr("Refresh"));
        review = new QPushButton(CBoxAssistant::tr("Review sandbox..."));
        run = new QPushButton(CBoxAssistant::tr("Unload selected hives"));
        auto close = new QPushButton(CBoxAssistant::tr("Close"));
        for (auto button : {refresh, review, run, close}) {
            button->setAutoDefault(false);
            buttons->addWidget(button);
        }
        connect(close, &QPushButton::clicked, this, &QDialog::reject);
        connect(refresh, &QPushButton::clicked, this, &CStaleHiveDialog::Refresh);
        connect(tree, &QTreeWidget::itemChanged, this, [this]() { UpdateButtons(); });
        connect(tree, &QTreeWidget::itemSelectionChanged, this, [this]() { UpdateButtons(); });
        connect(review, &QPushButton::clicked, this, [this]() {
            const int index = tree->indexOfTopLevelItem(tree->currentItem());
            if (busy || index < 0)
                return;
            const auto entry = entries.at(index);
            if (!HasUniqueRoot(entry)) {
                summary->setText(CBoxAssistant::tr("The sandbox is unavailable or its paths changed. Refresh to check again."));
                return;
            }
            auto wizard = new CBoxAssistant(this, true);
            wizard->setAttribute(Qt::WA_DeleteOnClose);
            wizard->ShowCleanup(CBoxAssistant::tr("Sandbox: %1\n%2").arg(entry.name, entry.status),
                QVariantList{QString(), QVariantMap(), entry.name, entry.root, entry.file});
            wizard->open();
        });
        connect(run, &QPushButton::clicked, this, [this]() {
            if (busy)
                return;
            for (int i = 0; i < entries.size(); ++i)
                if (!tree->topLevelItem(i)->isHidden() && tree->topLevelItem(i)->checkState(0) == Qt::Checked && !entries.at(i).action.boxName.isEmpty())
                    pending.append(i);
            busy = true;
            UpdateButtons();
            Next();
        });
        resize(780, 420);
        Refresh();
    }

private:
    void ApplyFilter()
    {
        for (int i = 0; i < entries.size(); ++i)
            tree->topLevelItem(i)->setHidden(entries.at(i).disabled && !showDisabled->isChecked());
        UpdateButtons();
    }

    void UpdateButtons()
    {
        showDisabled->setEnabled(!busy);
        refresh->setEnabled(!busy);
        tree->setEnabled(!busy);
        const int index = tree->indexOfTopLevelItem(tree->currentItem());
        review->setEnabled(!busy && index >= 0 && entries.at(index).canReview);
        run->setEnabled(false);
        if (busy || entries.isEmpty())
            return;
        int checked = 0, visible = 0;
        for (int i = 0; i < entries.size(); ++i) {
            const auto row = tree->topLevelItem(i);
            if (row->isHidden())
                continue;
            ++visible;
            if (row->checkState(0) == Qt::Checked)
                ++checked;
        }
        run->setEnabled(checked > 0);
        summary->setText(visible ? CBoxAssistant::tr("Selected: %1 of %2. Refresh to check the current state.").arg(checked).arg(visible)
            : CBoxAssistant::tr("No entries to display. Enable Show disabled sandboxes to see disabled entries."));
    }

    void Refresh()
    {
        busy = true;
        UpdateButtons();
        entries.clear();
        tree->clear();
        summary->setText(CBoxAssistant::tr("Checking registry hives..."));
        auto watcher = new QFutureWatcher<Scan>(this);
        connect(watcher, &QFutureWatcher<Scan>::finished, this, [this, watcher]() {
            const Scan scan = watcher->result();
            watcher->deleteLater();
            entries = scan.entries;
            for (const auto& entry : entries) {
                auto row = new QTreeWidgetItem(tree, {entry.name, entry.status});
                row->setToolTip(0, entry.root);
                if (!entry.action.boxName.isEmpty()) {
                    row->setCheckState(0, Qt::Checked);
                    row->setText(2, entry.action.IsUntracked() ? CBoxAssistant::tr("Unload") : CBoxAssistant::tr("Retry unloading"));
                } else if (!entry.guidance.isEmpty())
                    row->setText(2, entry.guidance);
                else
                    row->setText(2, entry.canReview ? CBoxAssistant::tr("Use Review sandbox...") : CBoxAssistant::tr("Unavailable"));
            }
            if (entries.isEmpty())
                summary->setText(scan.connected ? CBoxAssistant::tr("No mounted sandbox hives found.")
                    : CBoxAssistant::tr("Could not query the sandbox configuration."));
            busy = false;
            ApplyFilter();
        });
        watcher->setFuture(QtConcurrent::run(&CStaleHiveDialog::ScanBoxes));
    }

    bool HasUniqueRoot(const Entry& entry) const
    {
        if (!entry.canReview || !theAPI || !theAPI->IsConnected())
            return false;
        const auto box = theAPI->GetBoxByName(entry.name);
        return HasUniqueHiveRoot(box) && box->GetRegRoot() == entry.root && box->GetFileRoot() == entry.file;
    }

    bool StillEligible(const Entry& entry) const
    {
        if (!HasUniqueRoot(entry))
            return false;
        const auto box = theAPI->GetBoxByName(entry.name);
        if (!box || box->GetActiveProcessCount())
            return false;
        CSbieAPI::SHiveAction current;
        CSbieAPI::SHivePaths paths;
        QVariantMap owners;
        theAPI->QueryBoxHiveAction(entry.name, entry.root, entry.file, &owners, current, nullptr, paths);
        return owners.isEmpty() && !current.boxName.isEmpty() &&
            HiveRetryFingerprint(current) == HiveRetryFingerprint(entry.action);
    }

    void Next()
    {
        if (!isVisible())
            return;
        if (pending.isEmpty()) {
            busy = false;
            UpdateButtons();
            return;
        }
        const int index = pending.takeFirst();
        const auto entry = entries.at(index);
        auto row = tree->topLevelItem(index);
        summary->setText(CBoxAssistant::tr("Checking %1...").arg(entry.name));
        if (!StillEligible(entry)) {
            row->setText(3, CBoxAssistant::tr("Skipped: eligibility changed"));
            Complete(index);
            return;
        }
        DispatchHiveAction(this, entry.action, [this, index, row](int result) {
            if (!result) {
                pending.clear();
                row->setText(3, CBoxAssistant::tr("Cancelled"));
                busy = false;
                UpdateButtons();
                return;
            }
            row->setText(3, result == -4 ? CBoxAssistant::tr("Unloaded") :
                result == -2 ? CBoxAssistant::tr("Retry requested") : CBoxAssistant::tr("Not confirmed"));
            Complete(index);
        });
    }

    void Complete(int index)
    {
        entries[index].action = CSbieAPI::SHiveAction();
        auto row = tree->topLevelItem(index);
        row->setCheckState(0, Qt::Unchecked);
        row->setFlags(row->flags() & ~Qt::ItemIsUserCheckable);
        row->setText(2, CBoxAssistant::tr("Refresh to check status"));
        QTimer::singleShot(0, this, &CStaleHiveDialog::Next);
    }

    QTreeWidget* tree;
    QCheckBox* showDisabled;
    QLabel* summary;
    QPushButton *refresh, *review, *run;
    QList<Entry> entries;
    QList<int> pending;
    bool busy = false;
};

void CBoxAssistant::ShowStaleHives(QWidget* parent)
{
    static QPointer<CStaleHiveDialog> dialog;
    if (!dialog) {
        dialog = new CStaleHiveDialog(parent);
        // Do not reopen a closed dialog while WA_DeleteOnClose is pending.
        QObject::connect(dialog.data(), &QDialog::finished, dialog.data(), []() { dialog.clear(); });
        CSandMan::SafeShow(dialog.data());
        return;
    }
    if (dialog->isMinimized())
        dialog->setWindowState(dialog->windowState() & ~Qt::WindowMinimized);
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

// This label owns the timer. Only a transition to stopped requests a fresh
// manual retry target; periodic reads never enumerate registry handles.
class CHiveProgress : public QLabel
{
public:
    CHiveProgress()
    {
        setWordWrap(true);
        setTextFormat(Qt::PlainText);
        hide();
        timer.setTimerType(Qt::PreciseTimer);
        timer.setInterval(1000);
        connect(&timer, &QTimer::timeout, this, [this]() {
            if (!isVisible() || !isEnabled()) {
                timer.stop();
                return;
            }
            if (elapsed.elapsed() >= 120000) {
                Finish(CBoxAssistant::tr("Live updates paused. Refresh to check the current hive state."));
                return;
            }
            if (elapsed.elapsed() - lastCheck >= 1900)
                Check();
            else if (due > 0)
                Countdown();
        });
    }

    void Reset()
    {
        timer.stop();
        hide();
        action.clear();
        target.clear();
        name.clear();
    }

    void Prepare(const QString& boxName, const QString& regRoot, const QString& fileRoot)
    {
        Reset();
        name = boxName;
        key = regRoot;
        file = fileRoot;
    }

    bool Prepared() const { return !name.isEmpty(); }

    void Watch(QPushButton* button, const QSharedPointer<CSbieAPI::SHiveAction>& retry)
    {
        action = button;
        // The fallback page reuses this button when the selected sandbox changes.
        action->setEnabled(false);
        action->setText(CBoxAssistant::tr("Retry unloading"));
        action->setIcon(QIcon());
        action->setToolTip(QString());
        target = retry;
        uncertain = 0;
        elapsed.start();
        show();
        timer.start();
        Check();
    }

private:
    void Finish(const QString& text)
    {
        timer.stop();
        setText(text);
        if (action) {
            action->setEnabled(false);
            action->hide();
        }
    }

    void Countdown()
    {
        const qint64 seconds = (qMax<qint64>(0, due - elapsed.elapsed()) + 999) / 1000;
        setText(seconds ? CBoxAssistant::tr("Automatic unload pending. Next retry eligible in about %1 s.").arg(seconds)
                        : CBoxAssistant::tr("Automatic unload pending. Waiting for the service."));
    }

    void Check()
    {
        lastCheck = elapsed.elapsed();
        due = 0;
        auto box = theAPI && theAPI->IsConnected() ? theAPI->GetBoxByName(name) : CSandBoxPtr();
        if (!box || box->GetRegRoot() != key || box->GetFileRoot() != file || !action) {
            Finish(CBoxAssistant::tr("The sandbox or its paths changed. Refresh to check again."));
            return;
        }
        int delay = -1;
        const auto state = theAPI->QueryBoxHiveProgress(name, key, file, delay);
        if (state == CSbieAPI::eHiveRecoveryStopped) {
            Finish(CBoxAssistant::tr("Automatic unload retries have stopped. No further automatic retry is scheduled."));
            CSbieAPI::SHiveAction candidate;
            if (theAPI->QueryBoxHiveState(name, key, file, nullptr, &candidate) == CSbieAPI::eHiveRecoveryStopped && candidate.cookie) {
                *target = candidate;
                UpdateHiveButton(action, candidate);
                action->setEnabled(true);
                action->show();
            } else {
                setText(CBoxAssistant::tr("Automatic unload retries stopped. Manual retry eligibility could not be confirmed. Refresh to check again."));
                action->setToolTip(text());
                action->show();
            }
            return;
        }
        if (state == CSbieAPI::eHiveNotMounted) {
            Finish(CBoxAssistant::tr("The registry hive is no longer mounted. You can retry cleanup."));
            return;
        }
        // A transition can straddle the driver's two snapshots or hivelist removal.
        if (state == CSbieAPI::eHiveUnknown && ++uncertain <= 2) {
            action->hide();
            setText(CBoxAssistant::tr("Checking the current registry hive state..."));
            return;
        }
        if (state != CSbieAPI::eHiveUnknown)
            uncertain = 0;
        if (state != CSbieAPI::eHiveBusy && (state != CSbieAPI::eHiveTracked || delay < 0)) {
            Finish(state == CSbieAPI::eHiveTracked
                ? CBoxAssistant::tr("The hive is tracked. No automatic retry schedule could be confirmed.")
                : CBoxAssistant::tr("The hive state changed or could not be verified. Refresh for current diagnostics."));
            if (state == CSbieAPI::eHiveTracked) {
                action->setToolTip(text());
                action->show();
            }
            return;
        }
        action->setToolTip(CBoxAssistant::tr("Wait for the current registry operation or pending unload to finish."));
        action->show();
        if (state == CSbieAPI::eHiveBusy)
            setText(CBoxAssistant::tr("Registry operation in progress. Checking the hive state every two seconds."));
        else {
            due = elapsed.elapsed() + delay;
            Countdown();
        }
    }

    int uncertain = 0;
    QTimer timer;
    QElapsedTimer elapsed;
    qint64 lastCheck = 0, due = 0;
    QString name, key, file;
    QPointer<QPushButton> action;
    QSharedPointer<CSbieAPI::SHiveAction> target;
};

class CCleanupPage : public QWizardPage
{
    bool m_fitPending = false;

protected:
    bool event(QEvent* event) override
    {
        const bool handled = QWizardPage::event(event);
        if (layout() && (event->type() == QEvent::Show || event->type() == QEvent::Resize || event->type() == QEvent::LayoutRequest)) {
            // Wrapped labels need their full height at the current width, not just one line.
            const int width = layout()->contentsRect().width();
            if (width > 0) {
                for (int i = 0; i < layout()->count(); ++i) {
                    auto label = qobject_cast<QLabel*>(layout()->itemAt(i)->widget());
                    if (label && label->wordWrap() && !label->isHidden())
                        label->setMinimumHeight(label->heightForWidth(width));
                }

                // The page can already be taller than its frame during the first layout.
                if (!m_fitPending && isVisible()) {
                    m_fitPending = true;
                    QTimer::singleShot(0, this, [this]() {
                        auto host = wizard();
                        if (isVisible() && host && host->currentPage() == this) {
                            int available = height();
                            for (auto frame = parentWidget(); frame && frame != host; frame = frame->parentWidget()) {
                                const int top = mapTo(frame, QPoint()).y();
                                available = qMin(available, frame->contentsRect().bottom() + 1 - top);
                            }
                            const int required = host->height() - available + layout()->minimumSize().height();
                            if (available > 0 && required > host->minimumHeight())
                                host->setMinimumHeight(required);
                        }
                        m_fitPending = false;
                    });
                }
            }
        }
        return handled;
    }
};

static QPlainTextEdit* AddCleanupReport(QVBoxLayout* layout, const QString& text = QString())
{
    auto edit = new QPlainTextEdit(text);
    edit->setReadOnly(true);
    const QFontMetrics metrics = edit->fontMetrics();
    const int lineHeight = qMax(metrics.height(), metrics.lineSpacing());
    edit->setMinimumHeight(5 * lineHeight + 2 * (edit->frameWidth() + qCeil(edit->document()->documentMargin())));
    layout->addWidget(edit, 1);
    return edit;
}

static QPushButton* CreateCopyDiagnosticsButton(QPlainTextEdit* original, QPlainTextEdit* current)
{
    auto button = new QPushButton(CBoxAssistant::tr("Copy diagnostics"));
    button->setAutoDefault(false);
    button->setToolTip(CBoxAssistant::tr("Copies the original report and current diagnostic results to the clipboard. Review the copied information for personal data before sharing it publicly."));
    QObject::connect(button, &QPushButton::clicked, button, [original, current]() {
        QString text = original->toPlainText();
        if (current->isVisible() && !current->document()->isEmpty()) {
            if (!text.isEmpty())
                text += "\n\n";
            text += current->toPlainText();
        }
        QApplication::clipboard()->setText(text);
    });
    return button;
}

void CBoxAssistant::ShowCleanup(const QString& report, const QVariantList& args, const QString& boxHint, quint32 messageId)
{
    // Keep help on the wizard when the script page is replaced by native diagnostics.
    if (messageId == 2208 || messageId == 1241) {
        setOption(QWizard::HaveHelpButton);
        setButtonText(QWizard::HelpButton, tr("SBIE%1 Documentation (F1)").arg(messageId));
        auto* help = new QAction(this);
        help->setShortcut(QKeySequence(Qt::Key_F1));
        help->setAutoRepeat(false);
        addAction(help);
        connect(help, &QAction::triggered, this, &QWizard::helpRequested);
        connect(this, &QWizard::helpRequested, this, [messageId]() {
            const QString link = theGUI->MakeSbieMsgLink(messageId, QStringList(), QString());
            theGUI->OpenWizardMessageDocumentation(messageId, link);
        });
    }

    QString script = theGUI->GetScripts()->GetScript("CleanupDiagnostics");
    if (script.isEmpty())
        script = ReadFileAsString(":/CleanupDiagnostics.js");
    if (script.isEmpty()) {
        ShowNativeCleanup(report, args, boxHint);
        return;
    }

    const bool fixed = args.size() >= 5;
    const bool registry = args.isEmpty() || fixed;
    QWizardPage* page = new CCleanupPage();
    page->setTitle(registry ? tr("Troubleshoot the sandbox registry hive") : tr("Troubleshoot sandbox cleanup"));
    page->setSubTitle(tr("Closing a window or unloading a hive requires confirmation. This wizard does not delete files."));
    auto layout = new QVBoxLayout(page);
    layout->setSizeConstraint(QLayout::SetMinimumSize);
    layout->addWidget(new QLabel(tr("Original report:")));
    auto original = AddCleanupReport(layout, report);
    auto current = AddCleanupReport(layout);
    const int paneHeight = current->minimumHeight();
    auto showResult = [=](bool visible) {
        original->setMinimumHeight(registry && !visible ? 2 * paneHeight + layout->spacing() : paneHeight);
        current->setVisible(visible);
    };
    showResult(false);
    auto prompt = new QLabel(tr("Starting troubleshooting..."));
    prompt->setTextFormat(Qt::PlainText);
    prompt->setWordWrap(true);
    layout->addWidget(prompt);

    auto boxes = new QComboBox();
    boxes->hide();
    layout->addWidget(boxes);
    if (fixed)
        boxes->addItem(args.at(2).toString(), args.at(2));
    else if (registry) {
        boxes->addItem(tr("Select a sandbox"), QString());
        if (theAPI) {
            const auto available = theAPI->GetAllBoxes();
            for (const CSandBoxPtr& box : available) {
                boxes->addItem(CSandMan::GetBoxDisplayName(box), box->GetName());
                if (box->GetName().compare(boxHint, Qt::CaseInsensitive) == 0)
                    boxes->setCurrentIndex(boxes->count() - 1);
            }
        }
    }
    auto blocking = CreateBlockingApplicationsButton(page, args, boxes);
    auto notice = new CHiveActionNotice(layout, registry);
    auto progress = new CHiveProgress();
    layout->addWidget(progress);
    auto actions = new QGridLayout();
    const int buttonHeight = blocking->sizeHint().height();
    actions->setColumnStretch(0, 1);
    actions->setColumnStretch(1, 1);
    // Keep the gap even when a question leaves the first row empty.
    const int rowHeight = buttonHeight + layout->spacing();
    actions->setVerticalSpacing(0);
    actions->setRowMinimumHeight(0, rowHeight);
    actions->setRowMinimumHeight(1, rowHeight);
    actions->addWidget(blocking, 1, 1);
    if (registry)
        actions->addWidget(CreateCopyDiagnosticsButton(original, current), 1, 0);
    layout->addLayout(actions);
    auto unload = new QGridLayout();
    unload->setRowMinimumHeight(0, registry ? buttonHeight : 0);
    unload->addWidget(notice, 0, 0);
    layout->addLayout(unload);
    if (registry) {
        auto warning = new QLabel(tr("Do not terminate System or delete the hive file."));
        warning->setWordWrap(true);
        layout->addWidget(warning);
    }
    setPage(Page_Run, page);
    setStartId(Page_Run);
    setOption(QWizard::NoBackButtonOnStartPage);
    setOption(QWizard::NoCancelButton);
    setButtonText(QWizard::FinishButton, tr("Close"));
    resize(660, 540);

    // Keep this worker separate from m_pEngine: diagnostics never apply
    // shadows on Finish or prompt about unsaved settings on Cancel.
    auto engine = new CCleanupEngine(page);
    auto retry = QSharedPointer<CSbieAPI::SHiveAction>::create();
    auto timeout = new QTimer(page);
    timeout->setSingleShot(true);
    timeout->setInterval(3000);
    auto fallback = [=]() {
        if (this->page(Page_Run) != page)
            return;
        timeout->stop();
        progress->Reset();
        disconnect(engine, nullptr, engine, nullptr);
        removePage(Page_Run);
        page->deleteLater();
        ShowNativeCleanup(report, args, boxHint);
        restart();
    };
    connect(timeout, &QTimer::timeout, page, fallback);
    connect(engine, &CBoxEngine::StateChanged, engine, [=](int state, const QString&) {
        if (this->page(Page_Run) != page)
            return;
        if (state == CBoxEngine::eRunning)
            return;
        if (state != CBoxEngine::eQuery) {
            timeout->start(0);
            return;
        }
        const QVariantMap query = engine->GetQuery();
        const QString type = query.value("type").toString();
        const QString text = query.value("text").toString();
        if (type == "hive" && registry && !boxes->currentData().toString().isEmpty()) {
            // One live query per user action. Scripts cannot supply a box or paths.
            if (current->property("queried").toBool()) {
                timeout->start(0);
                return;
            }
            current->setProperty("queried", true);
            // The watchdog measures script time, not native handle enumeration.
            timeout->stop();
            const QString name = boxes->currentData().toString();
            CSandBoxPtr box = theAPI ? theAPI->GetBoxByName(name) : CSandBoxPtr();
            QVariantMap snapshot;
            QString info;
            const QString regRoot = box ? box->GetRegRoot() : QString();
            if (!box || (fixed && (box->GetRegRoot() != args.at(3).toString() ||
                                   box->GetFileRoot() != args.at(4).toString()))) {
                snapshot["unavailable"] = true;
                info = tr("The original sandbox is unavailable or its paths have changed.");
            } else {
                info = CSandMan::FormatHiveDiagnostics(name, regRoot, box->GetFileRoot(), QString(), &snapshot, retry.data());
                if (info.isEmpty())
                    info = tr("No current mount could be confirmed. This does not prove the hive is unloaded.");
            }
            if (snapshot.value("tracked").toBool() || snapshot.value("busy").toBool())
                progress->Prepare(name, box->GetRegRoot(), box->GetFileRoot());
            current->setPlainText(tr("Last check: %1").arg(name) + "\n" + info);
            notice->ShowBlocked(snapshot, *retry, regRoot);
            showResult(true);
            timeout->start();
            engine->SetResult(snapshot);
            return;
        }

        const bool select = type == "select" && registry && !fixed;
        QStringList choices = query.value("choices").toStringList();
        if (select)
            choices = QStringList() << tr("Check registry hive");
        if (text.isEmpty() || text.size() > 2048 || (!select && type != "finish" && type != "form")
            || (type != "finish" && (choices.isEmpty() || choices.size() > 5))) {
            timeout->start(0);
            return;
        }
        timeout->stop();
        prompt->setText(theGUI->GetScripts()->Tr(text));
        boxes->setVisible(select);
        if (select)
            showResult(false);
        if (type == "finish") {
            // Stop at the final query. No success or submission page.
            engine->deleteLater();
            return;
        }

        const int permanentActions = actions->count();
        // Older external scripts still offer Finish between Refresh and Choose.
        const bool legacyFinish = registry && choices.value(1) == QStringLiteral("Finish diagnostics");
        const bool watch = progress->Prepared() && !select;
        const bool offerRetry = (!retry->boxName.isEmpty() || watch) && !select;
        for (int i = 0; i < choices.size() + (offerRetry ? 1 : 0); ++i) {
            const bool nativeRetry = i == choices.size();
            if (legacyFinish && i == 1)
                continue;
            auto button = new QPushButton(nativeRetry ? tr("Retry unloading") : theGUI->GetScripts()->Tr(choices.at(i)));
            button->setAutoDefault(false);
            // Keep script reply indices independent of the native Copy and Blocking buttons.
            if (nativeRetry)
                unload->addWidget(button, 0, 0);
            else {
                int cell = i;
                if (registry && !select) {
                    const int choice = legacyFinish && i > 1 ? i - 1 : i;
                    cell = choice < 2 ? 1 - choice : choice + 2;
                }
                else if (i >= 3)
                    ++cell; // Reserve the bottom-right cell for Blocking applications.
                actions->addWidget(button, cell / 2, cell % 2);
            }
            if (select) {
                button->setEnabled(boxes->currentIndex() > 0);
                connect(boxes, QOverload<int>::of(&QComboBox::currentIndexChanged), button,
                    [button](int index) { button->setEnabled(index > 0); });
            }
            auto answer = [=](int choice) {
                progress->Reset();
                if (choice == -2 && retry->mountedPath.isEmpty())
                    progress->Prepare(retry->boxName, retry->regRoot, retry->fileRoot);
                notice->Reset();
                if (choice == -4 || choice == -5)
                    showResult(false);
                *retry = CSbieAPI::SHiveAction();
                // Keep the native controls while the script changes questions.
                for (auto grid : { actions, unload }) {
                    const int keep = grid == actions ? permanentActions : 1;
                    while (grid->count() > keep) {
                        auto item = grid->takeAt(keep);
                        item->widget()->hide();
                        item->widget()->deleteLater();
                        delete item;
                    }
                }
                boxes->hide();
                current->setProperty("queried", false);
                timeout->start();
                engine->SetResult(QVariantMap{{"choice", choice}, {"selected", select}});
            };
            if (nativeRetry) {
                BindHiveRetry(button, page, retry, answer);
                if (watch) {
                    notice->Reset();
                    progress->Watch(button, retry);
                }
            } else
                connect(button, &QPushButton::clicked, engine, [=]() { answer(i); });
        }
    }, Qt::QueuedConnection);

    QVariantMap cleanup{{"version", 4}, {"registry", registry}, {"fixed", fixed},
        {"hasFileOwners", !args.value(1).toMap().isEmpty()}};
    timeout->start();
    if (!engine->RunScript(script, "CleanupDiagnostics.js", QVariantMap{{"cleanup", cleanup}}))
        timeout->start(0);
}

void CBoxAssistant::ShowNativeCleanup(const QString& report, const QVariantList& args, const QString& boxHint)
{
    const bool registry = args.isEmpty() || args.size() >= 5;
    QWizardPage* page = new CCleanupPage();
    page->setTitle(registry ? tr("Registry hive diagnostics") : tr("Sandbox cleanup diagnostics"));
    page->setSubTitle(tr("Closing a window or unloading a hive requires confirmation. This wizard does not delete files."));
    QVBoxLayout* layout = new QVBoxLayout(page);
    layout->setSizeConstraint(QLayout::SetMinimumSize);
    layout->addWidget(new QLabel(tr("Original report:")));
    auto original = AddCleanupReport(layout, report);

    if (registry) {
        QHBoxLayout* row = new QHBoxLayout();
        row->addWidget(new QLabel(tr("Sandbox:")));
        QComboBox* boxes = new QComboBox();
        row->addWidget(boxes, 1);
        QPushButton* refresh = new QPushButton(tr("Refresh registry information"));
        layout->addLayout(row);

        // A cleanup result identifies its original box. A message's process
        // may have exited, so its box is only a hint and remains selectable.
        const bool fixed = !args.isEmpty();
        if (fixed) {
            boxes->addItem(args.at(2).toString(), args.at(2));
            boxes->setEnabled(false);
        } else {
            boxes->addItem(tr("Select a sandbox"), QString());
            if (theAPI) {
                const auto available = theAPI->GetAllBoxes();
                for (const CSandBoxPtr& box : available) {
                    boxes->addItem(CSandMan::GetBoxDisplayName(box), box->GetName());
                    if (box->GetName().compare(boxHint, Qt::CaseInsensitive) == 0)
                        boxes->setCurrentIndex(boxes->count() - 1);
                }
            }
        }

        auto current = AddCleanupReport(layout);
        auto actions = new QHBoxLayout();
        row->addWidget(refresh);
        actions->addWidget(CreateCopyDiagnosticsButton(original, current), 1);
        actions->addWidget(CreateBlockingApplicationsButton(page, args, boxes), 1);
        auto retry = QSharedPointer<CSbieAPI::SHiveAction>::create();
        auto retryButton = new QPushButton(tr("Retry unloading"));
        auto notice = new CHiveActionNotice(layout);
        auto progress = new CHiveProgress();
        layout->addWidget(progress);
        layout->addLayout(actions);
        auto unload = new QGridLayout();
        unload->setRowMinimumHeight(0, retryButton->sizeHint().height());
        unload->addWidget(notice, 0, 0);
        unload->addWidget(retryButton, 0, 0);
        layout->addLayout(unload);
        BindHiveRetry(retryButton, page, retry, [=](int result) {
            progress->Reset();
            retryButton->hide();
            if (result == -4 || result == -5) {
                current->setPlainText(result == -4 ? tr("The registry hive was unloaded.")
                    : tr("Unload not confirmed. Refresh to check the sandbox and open handles."));
                return;
            }
            if (result == -2 && !retry->mountedPath.isEmpty()) {
                *retry = CSbieAPI::SHiveAction();
                current->appendPlainText(tr("Retry requested for the previously tracked hive. Refresh to check the current state."));
                return;
            }
            if (result == -2) {
                progress->Prepare(retry->boxName, retry->regRoot, retry->fileRoot);
                *retry = CSbieAPI::SHiveAction();
                progress->Watch(retryButton, retry);
                return;
            }
            current->appendPlainText(tr("Retry not confirmed. Refresh to check the sandbox state and verify service and driver compatibility."));
        });
        auto update = [=]() {
            progress->Reset();
            retryButton->setEnabled(true);
            retryButton->hide();
            notice->Reset();
            *retry = CSbieAPI::SHiveAction();
            const QString name = boxes->currentData().toString();
            refresh->setEnabled(!name.isEmpty());
            if (name.isEmpty()) {
                current->setPlainText(tr("Select the affected sandbox to check its current registry hive."));
                return;
            }
            CSandBoxPtr box = theAPI ? theAPI->GetBoxByName(name) : CSandBoxPtr();
            if (!box || (fixed && (box->GetRegRoot() != args.at(3).toString() ||
                                  box->GetFileRoot() != args.at(4).toString()))) {
                current->setPlainText(tr("The original sandbox is unavailable or its paths have changed."));
                return;
            }
            QVariantMap snapshot;
            const QString regRoot = box->GetRegRoot();
            const QString state = CSandMan::FormatHiveDiagnostics(name, regRoot, box->GetFileRoot(), QString(), &snapshot, retry.data());
            notice->ShowBlocked(snapshot, *retry, regRoot);
            if (!retry->boxName.isEmpty())
                UpdateHiveButton(retryButton, *retry);
            retryButton->setVisible(!retry->boxName.isEmpty());
            current->setPlainText(state.isEmpty() ? tr("No current mount could be confirmed. This does not prove the hive is unloaded.")
                : tr("Last check: %1").arg(name) + "\n" + state);
            if (snapshot.value("tracked").toBool() || snapshot.value("busy").toBool()) {
                notice->Reset();
                progress->Prepare(name, box->GetRegRoot(), box->GetFileRoot());
                progress->Watch(retryButton, retry);
            }
        };
        connect(boxes, QOverload<int>::of(&QComboBox::currentIndexChanged), page, update);
        connect(refresh, &QPushButton::clicked, page, update);
        update();
    } else {
        layout->addWidget(CreateBlockingApplicationsButton(page, args, nullptr));
    }

    QLabel* guidance = new QLabel(registry
        ? tr("Save your work and close applications using the registry keys, then refresh. Do not terminate System or delete the hive file.")
        : tr("The report shows the file or folder at the time of failure. Save your work, close applications using it, then try cleanup again from the sandbox menu."));
    guidance->setWordWrap(true);
    layout->addWidget(guidance);
    setPage(Page_Cleanup, page);
    setStartId(Page_Cleanup);
    setOption(QWizard::NoBackButtonOnStartPage);
    setOption(QWizard::NoCancelButton);
    setButtonText(QWizard::FinishButton, tr("Close"));
    resize(640, registry ? 500 : 350);
}

#else
void CBoxAssistant::ShowCleanup(const QString& report, const QVariantList&, const QString&, quint32)
{
    QWizardPage* page = new QWizardPage();
    page->setTitle(tr("Sandbox cleanup diagnostics"));
    QVBoxLayout* layout = new QVBoxLayout(page);
    QPlainTextEdit* original = new QPlainTextEdit(report);
    original->setReadOnly(true);
    layout->addWidget(original);
    setPage(Page_Cleanup, page);
    setStartId(Page_Cleanup);
    setOption(QWizard::NoCancelButton);
    setButtonText(QWizard::FinishButton, tr("Close"));
}
#endif

QVariantMap CBoxAssistant::FindMessageIssue(quint32 MsgCode)
{
    QString Msg = QString("SBIE%1").arg(MsgCode & 0xFFFF);
    QMap<QString, QList<QVariantMap>> GroupedIssues = theGUI->GetScripts()->GetIssues();
    QVariantMap Issue;
    for (auto I = GroupedIssues.begin(); I != GroupedIssues.end(); ++I) {
        for(auto J = I->begin(); J != I->end(); ++J) {
            // Find message specific handler
            if (J->value("id").toString().compare(Msg, Qt::CaseInsensitive) == 0) {
                Issue = *J;
                break;
            }
            // fallback to generig message handler
            else if (Issue.isEmpty() && J->value("id").toString().compare("SBIEMSG", Qt::CaseInsensitive) == 0)
                Issue = *J;
        }
    }
    return Issue;
}

void CBoxAssistant::TryFix(quint32 MsgCode, const QStringList& MsgData, const QString& ProcessName, const QString& BoxName)
{
    const QVariantMap Issue = FindMessageIssue(MsgCode);
    if (!Issue.isEmpty()) {
        PushIssue(Issue);
        m_Params["sbieMsg"] = theGUI->FormatSbieMessage(MsgCode, MsgData, ProcessName);
        m_Params["docLink"] = theGUI->MakeSbieMsgLink(MsgCode, MsgData, ProcessName);
        m_Params["msgCode"] = MsgCode & 0xFFFF;
        m_Params["msgData"] = QStringList(MsgData.mid(1));
        m_Params["processName"] = (!ProcessName.isEmpty() && ProcessName.left(4) != "PID:") ? ProcessName : QString();
        m_Params["boxName"] = BoxName;
        setStartId(Page_Run);
    }
}

void CBoxAssistant::FixKnownIssue(const QString& BoxName, const QString& KnownFix)
{
    QMap<QString, QList<QVariantMap>> GroupedIssues = theGUI->GetScripts()->GetIssues();
    QVariantMap Issue;
    for (auto I = GroupedIssues.begin(); I != GroupedIssues.end(); ++I) {
        for(auto J = I->begin(); J != I->end(); ++J) {
            // Find message specific handler
            if (J->value("id").toString().compare(KnownFix, Qt::CaseInsensitive) == 0) {
                Issue = *J;
                break;
            }
        }
    }
    if (!Issue.isEmpty()) {
        PushIssue(Issue);
        m_Params["boxName"] = BoxName;
        setStartId(Page_Run);
    }
}

void CBoxAssistant::ShowReport(const QString& BoxName)
{
    m_Params["diag_report"] = true;
    m_Params["boxName"] = BoxName;
    setStartId(Page_Submit);
}

void CBoxAssistant::OnIssuesUpdated()
{
    CBeginPage* pBegin = qobject_cast<CBeginPage*>(currentPage());
    if (pBegin)
        pBegin->initializePage();
}

void CBoxAssistant::OnToggleDebugger()
{
    m_bUseDebugger = !m_bUseDebugger;

    //if (m_bUseDebugger && theGUI->GetAddonManager()->GetAddon("V4dbg", CAddonManager::eInstalled).isNull())
    if (m_bUseDebugger && !QFile::exists(QApplication::applicationDirPath() + "/V4ScriptDebugger.dll"))
        theGUI->GetAddonManager()->TryInstallAddon("V4dbg", this, tr("To debug troubleshooting scripts you need the V4 Script Debugger add-on, do you want to download and install it?"));

    QString title = windowTitle();
    if (m_bUseDebugger)
        setWindowTitle(title + " - " + tr("Debugger Enabled"));
    else
        setWindowTitle(title.mid(0, title.indexOf(" - ")));
}

QList<QVariantMap> CBoxAssistant::GetIssues(const QVariantMap& Root) const 
{ 
    QMap<QString, QList<QVariantMap>> GroupedIssues = theGUI->GetScripts()->GetIssues();

    if (Root.contains("id"))
        return GroupedIssues.value(Root["id"].toString()); 

    QString Class = Root["class"].toString();
    QList<QVariantMap> AllIssues;
    for (auto I = GroupedIssues.begin(); I != GroupedIssues.end(); ++I) {
        for(auto J = I->begin(); J != I->end(); ++J) {
            if (J->value("type") == "issue" 
                && (Class.isEmpty() || J->value("class").toString().compare(Class, Qt::CaseInsensitive) == 0))
                AllIssues.append(*J);
        }
    }
    return AllIssues;
}

bool CBoxAssistant::StartEngine()
{
    QVariantMap Issue = CurrentIssue();

    QString Script = Issue["script"].toString();
    QString Name = Issue["id"].toString();

    if (!Script.isEmpty()) {
        m_pEngine = new CWizardEngine(this);

        connect(m_pEngine, SIGNAL(LogMessage(const QString&)), theGUI, SLOT(AddLogMessage(const QString&)));

        connect(m_pEngine, SIGNAL(BoxUsed(const CSandBoxPtr&)), this, SLOT(OnBoxUsed(const CSandBoxPtr&)));

        m_pEngine->AppendLog(QString("Starting troubleshooting script: %1").arg(Issue["id"].toString())); // no tr

        if (m_bUseDebugger) {
            QObject* pDebuggerBackend = m_pEngine->GetDebuggerBackend();
            if (pDebuggerBackend != NULL) {
                QObject* pDebuggerFrontend = newJSScriptDebuggerFrontendDynamic();

                QObject::connect(pDebuggerBackend, SIGNAL(sendResponse(QVariant)), pDebuggerFrontend, SLOT(processResponse(QVariant)), Qt::QueuedConnection);
                QObject::connect(pDebuggerFrontend, SIGNAL(sendRequest(QVariant)), pDebuggerBackend, SLOT(processRequest(QVariant)), Qt::QueuedConnection);

                m_pDebugger = newJSScriptDebuggerDynamic(pDebuggerFrontend);
                //connect(pDebugger, SIGNAL(detach()), this, ...);
                m_pDebugger->resize(1024, 640);
                m_pDebugger->restoreGeometry(theConf->GetBlob("DebuggerWindow/Window_Geometry"));
                CSandMan::SafeShow(m_pDebugger);
            }
            else {
                QMessageBox::critical(this, "Sandboxie-Plus", tr("V4ScriptDebuggerBackend could not be instantiated, probably V4ScriptDebugger.dll and or its dependencies are missing, script debugger could not be opened."));
            }
        }

        return m_pEngine->RunScript(Script, Name, m_Params);
    }
    return true;
}

void CBoxAssistant::KillEngine()
{
    m_pEngine->AppendLog(QString("Troubleshooting script terminated")); // no tr

    if (m_pDebugger) {

        QObject* pDebuggerBackend = m_pEngine->GetDebuggerBackend();
        QMetaObject::invokeMethod(pDebuggerBackend, "detach", Qt::DirectConnection);

        m_pDebugger->close();
        theConf->SetBlob("DebuggerWindow/Window_Geometry", m_pDebugger->saveGeometry());
        m_pDebugger->deleteLater();
        m_pDebugger = NULL;
    }

    delete m_pEngine;
    m_pEngine = NULL;
}

void CBoxAssistant::OnBoxUsed(const CSandBoxPtr& pBox)
{
    SUsedBox UsedBox;
    UsedBox.pBox = pBox;
    QDir Dir(pBox->GetFileRoot());
    foreach(const QFileInfo & Info, Dir.entryInfoList(QStringList() << "*.dmp", QDir::Files))
        UsedBox.OldDumps.append(Info.fileName());
    m_UsedBoxes.append(UsedBox);
}

void CBoxAssistant::accept()
{
    if (m_pEngine && currentId() != Page_Submit)
        m_pEngine->ApplyShadowChanges();
    QWizard::accept();
}

void CBoxAssistant::reject()
{
    if (m_pEngine && currentId() != Page_Submit) {
        if (theConf->GetInt("Options/WarnWizardOnClose", -1) == -1) {
            bool State = false;
            if (CCheckableMessageBox::question(this, "Sandboxie-Plus", tr("A troubleshooting procedure is in progress, canceling the wizard will abort it, this may leave the sandbox in an inconsistent state.")
                , tr("Don't ask in future"), &State, QDialogButtonBox::Ok | QDialogButtonBox::Cancel, QDialogButtonBox::Cancel) == QDialogButtonBox::Cancel)
                return;
            if (State)
                theConf->SetValue("Options/WarnWizardOnClose", 1);
        }
    }
    QWizard::reject();
}


//////////////////////////////////////////////////////////////////////////////////////////
// CBeginPage
// 

CBeginPage::CBeginPage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Troubleshooting Wizard"));
    QPixmap Logo = BrandSideLogo(theGUI->m_DarkTheme);
    int Scaling = theConf->GetInt("Options/FontScaling", 100);
    if(Scaling !=  100) Logo = Logo.scaled(Logo.width() * Scaling / 100, Logo.height() * Scaling / 100);
    setPixmap(QWizard::WatermarkPixmap, Logo);

    int row = 0;
    m_pLayout = new QGridLayout;
    QLabel* pTopLabel = new QLabel(tr("Welcome to the Troubleshooting Wizard for Sandboxie-Plus. "
        "This interactive assistant is designed to help you in resolving sandboxing issues."));
    pTopLabel->setWordWrap(true);
    m_pLayout->addWidget(pTopLabel, row++, 0, 1, 3);

    m_pLayout->addItem(new QSpacerItem(40, 10, QSizePolicy::Fixed, QSizePolicy::Fixed), row, 0);
    m_pLayout->addItem(new QSpacerItem(40, 10, QSizePolicy::Expanding, QSizePolicy::Fixed), row, 2);
    
    setLayout(m_pLayout);
}

void CBeginPage::initializePage() 
{
    foreach(QWidget * pWidget, m_pWidgets)
        delete pWidget;
    m_pWidgets.clear();

    int row = 2;

    auto AddIssue = [&](QVariantMap Issue) {
        QPushButton* pIssue = new QPushButton(theGUI->GetScripts()->Tr(Issue["name"].toString()));
        pIssue->setProperty("issue", Issue);
        connect(pIssue, SIGNAL(clicked(bool)), this, SLOT(OnCategory()));
        pIssue->setIcon(CSandMan::GetIcon(Issue["icon"].toString()));
        pIssue->setIconSize(QSize(32, 32));
        pIssue->setProperty("leftButton", true);
        pIssue->setStyle(new MyButtonStyle(pIssue->style()));
        m_pLayout->addWidget(pIssue, row++, 1);
        m_pWidgets.append(pIssue);
        return pIssue;
    };

    QVariantMap Root;
    Root["id"] = "root";
    foreach(auto Issue, ((CBoxAssistant*)wizard())->GetIssues(Root)) {
        if (((CBoxAssistant*)wizard())->GetIssues(Issue).isEmpty() && Issue["type"] != "issue")
            continue;
        AddIssue(Issue);
    }

    m_pLayout->addItem(new QSpacerItem(10, 10, QSizePolicy::Fixed, QSizePolicy::Expanding), row++, 0);

    if (!g_CertInfo.active || g_CertInfo.expired) {
        QLabel* pBottomLabel = new QLabel(tr("With a valid <a href=\"https://sandboxie-plus.com/go.php?to=sbie-cert\">supporter certificate</a> the wizard would be even more powerful. "
            "It could access the <a href=\"https://sandboxie-plus.com/go.php?to=sbie-issue-db\">online solution database</a> to retrieve the latest troubleshooting instructions."));
#ifdef PRODUCT_WINEBOXIE
        // Wineboxie's own pages on the same site (the text itself is left as it is translated)
        pBottomLabel->setText(pBottomLabel->text().replace("go.php?to=sbie-", "go.php?to=wbie-"));
#endif
        connect(pBottomLabel, SIGNAL(linkActivated(const QString&)), theGUI, SLOT(OpenUrl(const QString&)));
        pBottomLabel->setWordWrap(true);
        m_pLayout->addWidget(pBottomLabel, row++, 0, 1, 3);
        m_pWidgets.append(pBottomLabel);
    }
}

void CBeginPage::OnCategory()
{
    QVariantMap Issue = sender()->property("issue").toMap();
    ((CBoxAssistant*)wizard())->PushIssue(Issue);
    wizard()->next();
}

int CBeginPage::nextId() const
{
    QVariantMap Issue = ((CBoxAssistant*)wizard())->CurrentIssue();
    QString type = Issue["type"].toString();
    if (type == "issue")
        return CBoxAssistant::Page_Run;
    if (type == "list")
        return CBoxAssistant::Page_List;
    return CBoxAssistant::Page_Group;
}

bool CBeginPage::isComplete() const
{
    //return false;
     return true;
}

bool CBeginPage::validatePage() 
{
    if (((CBoxAssistant*)wizard())->CurrentIssue().isEmpty()) {
        QVariantMap Issue;
        Issue["type"] = "list";
        Issue["name"] = tr("Another issue");
        ((CBoxAssistant*)wizard())->PushIssue(Issue);
    }
    return true;
}

//////////////////////////////////////////////////////////////////////////////////////////
// CGroupPage
// 

CGroupPage::CGroupPage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Select issue from group"));
    QPixmap Logo = BrandSideLogo(theGUI->m_DarkTheme);
    int Scaling = theConf->GetInt("Options/FontScaling", 100);
    if(Scaling !=  100) Logo = Logo.scaled(Logo.width() * Scaling / 100, Logo.height() * Scaling / 100);
    setPixmap(QWizard::WatermarkPixmap, Logo);

    int row = 0;
    m_pLayout = new QGridLayout;
    m_pLayout->setSpacing(2);
    m_pTopLabel = new QLabel(tr("Please specify the exact issue:"));
    m_pTopLabel->setWordWrap(true);
    m_pLayout->addWidget(m_pTopLabel, row++, 0, 1, 2);
    
    m_pGroup = new QButtonGroup();
    connect(m_pGroup, SIGNAL(idToggled(int, bool)), this, SIGNAL(completeChanged()));

    setLayout(m_pLayout);
}

void CGroupPage::initializePage()
{
    int row = 2;

    foreach(QWidget * pWidget, m_pWidgets)
        delete pWidget;
    m_pWidgets.clear();

    m_pLayout->addItem(new QSpacerItem(40, 20, QSizePolicy::Expanding, QSizePolicy::Preferred), row++, 1);

    QVariantMap Group = ((CBoxAssistant*)wizard())->CurrentIssue();

    m_pTopLabel->setText(theGUI->GetScripts()->Tr(Group["description"].toString()));
   
    //QLabel* pCommon = new QLabel(tr("Common Issues:"));
    //m_pLayout->addWidget(pCommon, row++, 0);
    //m_pWidgets.append(pCommon);

    auto AddIssue = [&](QVariantMap Issue) {
        QRadioButton* pIssue = new QRadioButton(theGUI->GetScripts()->Tr(Issue["name"].toString()));
        pIssue->setToolTip(theGUI->GetScripts()->Tr(Issue["description"].toString()));
        pIssue->setProperty("issue", Issue);
        m_pGroup->addButton(pIssue);
        m_pLayout->addWidget(pIssue, row++, 1);
        m_pWidgets.append(pIssue);
    };

    foreach(auto Issue, ((CBoxAssistant*)wizard())->GetIssues(Group))
        AddIssue(Issue);

    if (!Group["class"].toString().isEmpty()) {
        QWidget* pSpacer = new QWidget();
	    pSpacer->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);
        m_pLayout->addWidget(pSpacer, row++, 0);
        m_pWidgets.append(pSpacer);

        //QLabel* pOther = new QLabel(tr("More Issues:"));
        //m_pLayout->addWidget(pOther, row++, 0);
        //m_pWidgets.append(pOther);

        QVariantMap Issue;
        Issue["type"] = "list";
        Issue["class"] = Group["class"];
        Issue["name"] = tr("Another issue");
        AddIssue(Issue);

        pSpacer = new QWidget();
	    pSpacer->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);
        m_pLayout->addWidget(pSpacer, row++, 0);
        m_pWidgets.append(pSpacer);
    }
}

void CGroupPage::cleanupPage()
{
    ((CBoxAssistant*)wizard())->PopIssue();

    QPointer<QWizard> w = wizard();
    QTimer::singleShot(10, [w]() {
        if (w && ((CBoxAssistant*)w.data())->m_NextCounter > 0)
            ((CBoxAssistant*)w.data())->removePage(CBoxAssistant::Page_Next + ((CBoxAssistant*)w.data())->m_NextCounter--);
        });
}

int CGroupPage::nextId() const
{
    if (QAbstractButton* pButton = m_pGroup->checkedButton()) {
        QVariantMap Issue = pButton->property("issue").toMap();
        QString type = Issue["type"].toString();
        if (type == "issue")
            return CBoxAssistant::Page_Run;
        if (type == "group")
            return CBoxAssistant::Page_Next + ((CBoxAssistant*)wizard())->m_NextCounter;
        if (type == "list")
            return CBoxAssistant::Page_List;
    }
    return CBoxAssistant::Page_Submit;
}

bool CGroupPage::isComplete() const
{
    return m_pGroup->checkedId() != -1;
}

bool CGroupPage::validatePage() 
{
    if (QAbstractButton* pButton = m_pGroup->checkedButton()) {
        QVariantMap Issue = pButton->property("issue").toMap();
        QString type = Issue["type"].toString();
        if (type == "group" || type == "list") 
            ((CBoxAssistant*)wizard())->setPage(CBoxAssistant::Page_Next + ++((CBoxAssistant*)wizard())->m_NextCounter, new CGroupPage());
        ((CBoxAssistant*)wizard())->PushIssue(Issue);
        return true;
    }
    return false;
}

//////////////////////////////////////////////////////////////////////////////////////////
// CListPage
// 

CListPage::CListPage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Select issue from full list"));
    QPixmap Logo = BrandSideLogo(theGUI->m_DarkTheme);
    int Scaling = theConf->GetInt("Options/FontScaling", 100);
    if(Scaling !=  100) Logo = Logo.scaled(Logo.width() * Scaling / 100, Logo.height() * Scaling / 100);
    setPixmap(QWizard::WatermarkPixmap, Logo);

    int row = 0;
    m_pLayout = new QGridLayout;
    m_pLayout->setSpacing(2);
    //QLabel* pTopLabel = new QLabel(tr("Please select an issue from the list"));
    //pTopLabel->setWordWrap(true);
    //m_pLayout->addWidget(pTopLabel, row++, 0, 1, 2);
    
    m_pFilter = new QLineEdit();
    m_pFilter->setPlaceholderText(tr("Search filter"));
    m_pLayout->addWidget(m_pFilter, row++, 0, 1, 2);
    connect(m_pFilter, SIGNAL(textChanged(const QString &)), this, SLOT(ApplyFilter()));

    m_pList = new QListWidget();
    m_pLayout->addWidget(m_pList, row++, 0, 1, 2);
    connect(m_pList, SIGNAL(itemClicked(QListWidgetItem *)), this, SIGNAL(completeChanged()));

    setLayout(m_pLayout);
}

void CListPage::ApplyFilter()
{
    static bool UpdatePending = false;
    if (!UpdatePending) {
        UpdatePending = true;
        QTimer::singleShot(100, [=]() {
            UpdatePending = false;
            LoadIssues();
        });
    }
}

void CListPage::LoadIssues()
{
    m_pList->clear();

    QVariantMap List = ((CBoxAssistant*)wizard())->CurrentIssue();

    int iAny = List.contains("id") ? 0 : 1;

    auto AddIssue = [&](QVariantMap Issue) {
        QListWidgetItem* pItem = new QListWidgetItem();
        pItem->setText(theGUI->GetScripts()->Tr(Issue["name"].toString()));
        pItem->setToolTip(theGUI->GetScripts()->Tr(Issue["description"].toString()));
        pItem->setData(Qt::UserRole, Issue);
        if (iAny != 1 && Issue["bold"].toBool()) {
            QFont font = pItem->font();
            font.setBold(true);
            pItem->setFont(font);
        }
        m_pList->addItem(pItem);
    };

    QString Filter = m_pFilter->text();

    foreach(auto Issue, ((CBoxAssistant*)wizard())->GetIssues(List)) {
        if(Issue["name"].toString().isEmpty())
            continue;
        if (Filter.isEmpty()
          || theGUI->GetScripts()->Tr(Issue["name"].toString()).contains(Filter, Qt::CaseInsensitive)
          || theGUI->GetScripts()->Tr(Issue["description"].toString()).contains(Filter, Qt::CaseInsensitive))
            AddIssue(Issue);
    }

    if (iAny) {
        QVariantMap Issue;
        Issue["type"] = "submit";
        Issue["name"] = tr("None of the above");
        Issue["bold"] = true;
        iAny = 2;
        AddIssue(Issue);
    }
    else
        setTitle(theGUI->GetScripts()->Tr(List["name"].toString()));
}

void CListPage::initializePage()
{
    m_pFilter->clear();
    LoadIssues();
}

void CListPage::cleanupPage()
{
    ((CBoxAssistant*)wizard())->PopIssue();

    QPointer<QWizard> w = wizard();
    QTimer::singleShot(10, [w]() {
        if (w && ((CBoxAssistant*)w.data())->m_NextCounter > 0)
            ((CBoxAssistant*)w.data())->removePage(CBoxAssistant::Page_Next + ((CBoxAssistant*)w.data())->m_NextCounter--);
        });
}

int CListPage::nextId() const
{
    if (QListWidgetItem* pItem = m_pList->currentItem()) {
        QVariantMap Issue = pItem->data(Qt::UserRole).toMap();
        QString type = Issue["type"].toString();
        if (type == "issue")
            return CBoxAssistant::Page_Run;
        if (type == "group")
            return CBoxAssistant::Page_Next + ((CBoxAssistant*)wizard())->m_NextCounter;
        if (type == "list")
            return CBoxAssistant::Page_List;
    }
    return CBoxAssistant::Page_Submit;
}

bool CListPage::isComplete() const
{
    return !m_pList->selectedItems().isEmpty();
}

bool CListPage::validatePage()
{
    if (QListWidgetItem* pItem = m_pList->currentItem()) {
        QVariantMap Issue = pItem->data(Qt::UserRole).toMap();
        QString type = Issue["type"].toString();
        if (type == "group" || type == "list") 
            ((CBoxAssistant*)wizard())->setPage(CBoxAssistant::Page_Next + ++((CBoxAssistant*)wizard())->m_NextCounter, new CGroupPage());
        ((CBoxAssistant*)wizard())->PushIssue(Issue);
        return true;
    }
    return false;
}

//////////////////////////////////////////////////////////////////////////////////////////
// CRunPage
//  

CRunPage::CRunPage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Troubleshooting ..."));
    setSubTitle(tr(""));

    m_pLayout = new QGridLayout;
    m_pTopLabel = new QLabel();
    connect(m_pTopLabel, &QLabel::linkActivated, theGUI, [this](const QString& link) {
        if (m_DocumentationCode && link == m_DocumentationLink)
            theGUI->OpenWizardMessageDocumentation(m_DocumentationCode, link);
        else
            theGUI->OpenUrl(link);
    });
    m_pTopLabel->setWordWrap(true);
    m_pLayout->addWidget(m_pTopLabel, 0, 0, 1, 2);
    m_pDocumentation = new QToolButton(this);
    m_pDocumentation->setToolButtonStyle(Qt::ToolButtonTextOnly);
    m_pDocumentation->hide();
    m_pLayout->addWidget(m_pDocumentation, 2, 0, 1, 2, Qt::AlignLeft);
    connect(m_pDocumentation, &QToolButton::clicked, this, [this]() {
        theGUI->OpenWizardMessageDocumentation(m_DocumentationCode, m_DocumentationLink);
    });
    m_pForm = NULL;

    setLayout(m_pLayout);
}

void CRunPage::SetDocumentation(quint32 code, const QString& link)
{
    m_DocumentationCode = code;
    m_DocumentationLink = link;
    const bool hasMessage = code && !link.isEmpty();
    m_pDocumentation->setVisible(hasMessage);
    if (hasMessage) {
        m_pDocumentation->setText(tr("SBIE%1 Documentation (F1)").arg(code));
        m_pDocumentation->setShortcut(QKeySequence(Qt::Key_F1));
    }
}

void CRunPage::initializePage()
{
    auto* assistant = static_cast<CBoxAssistant*>(wizard());
    QVariantMap Issue = assistant->CurrentIssue();
    const auto& params = assistant->m_Params;
    m_ManualMessage = !params.contains("msgCode") && Issue.value("id").toString().compare("SBIEMSG", Qt::CaseInsensitive) == 0;
    SetDocumentation(params.value("msgCode").toUInt(), params.value("docLink").toString());
    setTitle(theGUI->GetScripts()->Tr(Issue["name"].toString()));
    setSubTitle(theGUI->GetScripts()->Tr(Issue["description"].toString()));

    if(((CBoxAssistant*)wizard())->StartEngine()) {
        CWizardEngine* pEngine = ((CBoxAssistant*)wizard())->GetEngine();
        connect(pEngine, SIGNAL(StateChanged(int, const QString&)), this, SLOT(OnStateChanged(int, const QString&)));
    } else
        m_pTopLabel->setText(tr("This troubleshooting procedure could not be initialized. "
            "You can click on next to submit an issue report."));
}

void CRunPage::cleanupPage()
{
    ((CBoxAssistant*)wizard())->KillEngine();
}

void CRunPage::OnStateChanged(int state, const QString& Text)
{
    CWizardEngine* pEngine = ((CBoxAssistant*)wizard())->GetEngine();
    if (!pEngine || pEngine != sender())
        return;

    if (m_pForm) {
        delete m_pForm;
        m_pForm = NULL;
        m_pWidgets.clear();
    }

    bool bEnableNext = true;

    //qDebug() << "OnStateChanged" << state;
    switch (state)
    {
    case CBoxEngine::eRunning:
    case CBoxEngine::eRunningAsync:
        bEnableNext = false;
    case CBoxEngine::eReady:
        m_pTopLabel->setText(Text);
        break;
    case CBoxEngine::eQuery:
    {
        QVariantMap Query = pEngine->GetQuery();
        m_pTopLabel->setText(Query["text"].toString());

        if (Query["type"].toString().compare("form", Qt::CaseInsensitive) == 0) {

            m_pForm = new QWidget();
            QFormLayout* pForm = new QFormLayout(m_pForm);
            m_pLayout->addWidget(m_pForm, 1, 0, 1, 2);

            QVariantList Form = Query["form"].toList();
            foreach(const QVariant& vEntry, Form) {
                QVariantMap Entry = vEntry.toMap();
                QString type = Entry["type"].toString();
                QString name = theGUI->GetScripts()->Tr(Entry["name"].toString());
                QString hint = theGUI->GetScripts()->Tr(Entry["hint"].toString());
                QVariant value = Entry["value"].toString();
                QWidget* pWidget;
                if (type.compare("label", Qt::CaseInsensitive) == 0) {
                    pWidget = new QLabel(name);
                    pForm->addRow(pWidget);
                } 
                else if (type.compare("file", Qt::CaseInsensitive) == 0 || type.compare("folder", Qt::CaseInsensitive) == 0) {
                    CPathEdit* pPath = new CPathEdit(type.compare("folder", Qt::CaseInsensitive) == 0);
                    pWidget = pPath;
                    pPath->SetText(value.toString());
                    pForm->addRow(name, pPath);
                } 
                else if (type.compare("edit", Qt::CaseInsensitive) == 0) {
                    QLineEdit* pEdit = new QLineEdit();
                    pWidget = pEdit;
                    pEdit->setText(value.toString());
                    pEdit->setPlaceholderText(hint);
                    pForm->addRow(name, pEdit);
                    if (m_ManualMessage && Entry.value("id").toString() == "code") {
                        // Keep only the topic, not the form widget or the user's process and sandbox.
                        auto updateTopic = [this](const QString& text) {
                            // SBIEMSG strips the optional prefix but otherwise uses the input verbatim.
                            static const QRegularExpression pattern("^(?:SBIE)?([1-9][0-9]{3,4})\\z", QRegularExpression::CaseInsensitiveOption);
                            const uint code = pattern.match(text).captured(1).toUInt();
                            if (!code || code > 0xFFFF)
                                SetDocumentation(0, QString());
                            else
                                SetDocumentation(code, theGUI->MakeSbieMsgLink(code, QStringList(), QString()));
                        };
                        connect(pEdit, &QLineEdit::textChanged, this, updateTopic);
                        updateTopic(pEdit->text());
                    }
                } 
                else if (type.compare("check", Qt::CaseInsensitive) == 0) {
                    QCheckBox* pCheck = new QCheckBox(name);
                    pWidget = pCheck;
                    pCheck->setChecked(value.toBool());
                    pForm->addRow("", pCheck);
                } 
                else if (type.compare("radio", Qt::CaseInsensitive) == 0) {
                    QRadioButton* pRadio = new QRadioButton(name);
                    pWidget = pRadio;
                    pRadio->setChecked(value.toBool());
                    pForm->addRow("", pRadio);
                    
                    // todo: add mandatory flag for other fields
                    bEnableNext = false; // user must make a choice
                    connect(pRadio, SIGNAL(toggled(bool)), this, SLOT(CheckUserInput()));
                } 
                else if (type.compare("box", Qt::CaseInsensitive) == 0) {
                    QString Name = name;
                    //if(!Name.isEmpty()) pForm->addRow(new QLabel(Name));
                    CBoxPicker* pPicker = new CBoxPicker(value.toString());
                    pPicker->setMaximumWidth(300);
                    pWidget = pPicker;
                    pForm->addRow(Name, pPicker);
                } 
                else if (type.compare("combo", Qt::CaseInsensitive) == 0) {
                    QComboBox* pCombo = new QComboBox();
                    pWidget = pCombo;
                    foreach(const QVariant & vItem, Entry["items"].toList()) {
                        if (vItem.type() == QVariant::Map) {
                            QVariantMap Item = vItem.toMap();
                            pCombo->addItem(theGUI->GetScripts()->Tr(Item["name"].toString()), Item["value"]);
                        } else
                            pCombo->addItem(vItem.toString());
                    }
                    pForm->addRow(name, pCombo);
                }
                pWidget->setToolTip(theGUI->GetScripts()->Tr(Entry["description"].toString()));
                if (Entry["disabled"].toBool()) pWidget->setDisabled(true);
                QString id = Entry["id"].toString();
                if (!id.isEmpty()) m_pWidgets.insert(id, pWidget);
            }
        }
        break;
    }
    case CBoxEngine::eError:
        m_pTopLabel->setText(tr("Something failed internally this troubleshooting procedure can not continue. "
            "You can click on next to submit an issue report.") + (pEngine ? tr("\n\nError: ") + Text : ""));
    case CBoxEngine::eCanceled:
        break;
    case CBoxEngine::eCompleted:
    case CBoxEngine::eSuccess:
    case CBoxEngine::eFailed:
        wizard()->next();
        break;
    }

    if(bEnableNext)
        wizard()->button(QWizard::NextButton)->setEnabled(true);
}

void CRunPage::CheckUserInput()
{
    wizard()->button(QWizard::NextButton)->setEnabled(true);
}

bool CRunPage::isComplete() const 
{
    return true;
}

int CRunPage::nextId() const
{
    CWizardEngine* pEngine = ((CBoxAssistant*)wizard())->GetEngine();
    if(!pEngine || !pEngine->WasSuccessfull())
        return CBoxAssistant::Page_Submit;
    return CBoxAssistant::Page_Complete;
}

bool CRunPage::validatePage()
{
    CWizardEngine* pEngine = ((CBoxAssistant*)wizard())->GetEngine();

    if (!pEngine || !(pEngine->HasQuery() || pEngine->IsReady())) {
        // disables back button on next page
        setCommitPage(true);
        return true;
    }

    // disable back button on the current page
    wizard()->button(QWizard::BackButton)->setEnabled(false);
    // disable next button, OnStateChanged will re-enable it
    wizard()->button(QWizard::NextButton)->setEnabled(false);

    if (pEngine->HasQuery()) {
        QVariantMap Reply;
        for (auto I = m_pWidgets.begin(); I != m_pWidgets.end(); ++I) {
            QVariant Value;
            if (CPathEdit* pPath = qobject_cast<CPathEdit*>(I.value()))
                Value = pPath->GetText();
            else if (QLineEdit* pEdit = qobject_cast<QLineEdit*>(I.value()))
                Value = pEdit->text();
            else if (QCheckBox* pCheck = qobject_cast<QCheckBox*>(I.value()))
                Value = pCheck->isChecked();
            else if (QRadioButton* pRadio = qobject_cast<QRadioButton*>(I.value()))
                Value = pRadio->isChecked();
            else if (CBoxPicker* pPicker = qobject_cast<CBoxPicker*>(I.value()))
                Value = pPicker->GetBoxName();
            else if (QComboBox* pCombo = qobject_cast<QComboBox*>(I.value())) {
                Value = pCombo->currentData();
                if (!Value.isValid())
                    Value = pCombo->currentIndex();
            }
            Reply[I.key()] = Value;
        }
        pEngine->SetResult(Reply);
    }
    else if (pEngine->IsReady()) {
        pEngine->Continue();
    }

    return false;
}

//////////////////////////////////////////////////////////////////////////////////////////
// CSubmitPage
// 

CSubmitPage::CSubmitPage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Submit Issue Report"));
    QPixmap Logo = BrandSideLogo(theGUI->m_DarkTheme);
    int Scaling = theConf->GetInt("Options/FontScaling", 100);
    if(Scaling !=  100) Logo = Logo.scaled(Logo.width() * Scaling / 100, Logo.height() * Scaling / 100);
    setPixmap(QWizard::WatermarkPixmap, Logo);

    int row = 0;
    QGridLayout* pLayout = new QGridLayout;
    pLayout->setSpacing(2);
    m_pTopLabel = new QLabel();
    m_pTopLabel->setWordWrap(true);
    pLayout->addWidget(m_pTopLabel, row++, 0, 1, 3);

    m_pReport = new QTextEdit();
    m_pReport->setPlaceholderText(tr("Detailed issue description"));
    //m_pReport->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    pLayout->addWidget(m_pReport, row++, 0, 1, 3);

    m_pAttachIni = new QCheckBox(tr("Attach Sandboxie.ini"));
    m_pAttachIni->setToolTip(tr("Sandboxing compatibility is reliant on the configuration, hence attaching the Sandboxie.ini file helps a lot with finding the issue."));
    pLayout->addWidget(m_pAttachIni, row, 0);

    m_pAttachLog = new QCheckBox(tr("Attach Logs"));
    m_pAttachLog->setTristate(true);
    m_pAttachLog->setToolTip(tr("Selecting partially checked state sends only the message log, but not the trace log.\nBefore sending, you can review the logs in the main window."));
    pLayout->addWidget(m_pAttachLog, row, 1);

    m_pAttachDmp = new QCheckBox(tr("Attach Crash Dumps"));
    m_pAttachDmp->setToolTip(tr("An application crashed during the troubleshooting procedure, attaching a crash dump can help with the debugging."));
    pLayout->addWidget(m_pAttachDmp, row, 2);

    m_pMail = new QLineEdit();
    m_pMail->setText(theConf->GetString("User/eMail"));
    m_pMail->setPlaceholderText(tr("Email address"));
    m_pMail->setToolTip(tr("You have the option to provide an email address to receive a notification once a solution for your issue has been identified."));
    pLayout->addWidget(m_pMail, ++row, 0, 1, 3);

    setLayout(pLayout);
}

void CSubmitPage::initializePage()
{
    CBoxAssistant* pWizard = (CBoxAssistant*)wizard();
    bool bDiagReport = pWizard->m_Params["diag_report"].toBool();

    QString Info;
    if (bDiagReport) {
        setTitle(tr("Submit Diagnostic Data"));
        Info = tr("%1 has collected some valuable diagnostic data. Thank you for taking the time to review and submit this information, as it helps improve Sandboxie for everyone! :-) ").arg(pWizard->m_Params["boxName"].toString());
    } else
        Info = tr("We apologize for the inconvenience you are currently facing with Sandboxie-Plus. ");

    QString Report; // DO NOT TRANSLATE - Reports must be in English!

    CWizardEngine* pEngine = pWizard->GetEngine();
    if (pEngine) {
        if (pEngine->HasFailed() || pEngine->HasError())
            Info += tr("Unfortunately, the automated troubleshooting procedure failed. ");

        QVariantMap Issue = pWizard->CurrentIssue();
        Report = QString("Troubleshooting procedure '%1'").arg(Issue["id"].toString());
    }
    else if (bDiagReport) {
        Report = CBoxReport::AssembleDiagData(pWizard->m_Params["boxName"].toString());
    }
    else {
        Info += tr("Regrettably, there is no automated troubleshooting procedure available for the specific issue you have described. ");

        Report = "[PLEASE ENTER YOUR ISSUE DESCRIPTION HERE]";
    }

    if (bDiagReport)
        m_pMail->setVisible(false);
    else
        Info += tr("If you wish to submit an issue report, please review the report below and click 'Finish'.");

    m_pTopLabel->setText(Info);

    Report += CBoxReport::AssembleDiagInfo();

    bool bNewDumps = false;
    foreach(auto & UsedBox, pWizard->m_UsedBoxes) {
        QDir Dir(UsedBox.pBox->GetFileRoot());
        foreach(const QFileInfo & Info, Dir.entryInfoList(QStringList() << "*.dmp", QDir::Files)) {
            if (!UsedBox.OldDumps.contains(Info.fileName())) {
                bNewDumps = true;
                break;
            }
        }
#ifdef _WIN32
        Report += "Used Sandbox: " + UsedBox.pBox->GetName() + "\n";
#else
        Report += "Used Box: " + UsedBox.pBox->GetName() + "\n";
#endif
    }

    if (pEngine) {
        QVariantMap Values = pEngine->GetReport();
        for (auto I = Values.begin(); I != Values.end(); ++I)
            Report += I.key() + ": " + I->toString() + "\n";
    }
    
    m_pReport->setText(Report);


    m_pAttachIni->setChecked(true);

    m_pAttachLog->setChecked(true);
    //bool bHasLog = !theAPI->GetTrace().isEmpty();
    //m_pAttachLog->setEnabled(bHasLog);
    //m_pAttachLog->setChecked(bHasLog);

    m_pAttachDmp->setEnabled(bNewDumps);
    m_pAttachDmp->setChecked(bNewDumps);
}

bool CSubmitPage::validatePage()
{
    CBoxAssistant* pWizard = (CBoxAssistant*)wizard();

    CBoxReport::SSubmission Request;
    Request.Text = m_pReport->toPlainText();
    Request.AttachLog = CBoxReport::AttachLogFrom(m_pAttachLog->checkState());
    Request.bAttachIni = m_pAttachIni->isChecked();

    // Only dumps that appeared during this procedure: the box may have been
    // littered with old ones before the wizard ever ran.
    if (m_pAttachDmp->isChecked()) {
        foreach(auto & UsedBox, pWizard->m_UsedBoxes) {
            QDir Dir(UsedBox.pBox->GetFileRoot());
            foreach(const QFileInfo & Info, Dir.entryInfoList(QStringList() << "*.dmp", QDir::Files)) {
                if (!UsedBox.OldDumps.contains(Info.fileName()))
                    Request.CrashDumps.append(Info);
            }
        }
    }

    Request.Mail = m_pMail->text();
    CBoxReport::RememberMail(Request.Mail);

    // The upload, the progress and the tracker's answer all live in
    // CBoxReport now, because the agent session submits through the same
    // path from its own window.
    CBoxReport::Submit(this, Request, [this](bool bOk) {
        if (bOk)
            wizard()->close();
    });

    // Never advances by itself: the page closes the wizard when the tracker
    // has accepted, and stays put so it can be retried when it has not.
    return false;
}

//////////////////////////////////////////////////////////////////////////////////////////
// CCompletePage
// 

CCompletePage::CCompletePage(QWidget *parent)
    : QWizardPage(parent)
{
    setTitle(tr("Troubleshooting Completed"));
    QPixmap Logo = BrandSideLogo(theGUI->m_DarkTheme);
    int Scaling = theConf->GetInt("Options/FontScaling", 100);
    if(Scaling !=  100) Logo = Logo.scaled(Logo.width() * Scaling / 100, Logo.height() * Scaling / 100);
    setPixmap(QWizard::WatermarkPixmap, Logo);

    QVBoxLayout *pLayout = new QVBoxLayout;

    m_pLabel = new QLabel;
    m_pLabel->setWordWrap(true);
    m_pLabel->setText(tr("Thank you for using the Troubleshooting Wizard for Sandboxie-Plus. We apologize for any inconvenience you experienced during the process. " 
        "If you have any additional questions or need further assistance, please don't hesitate to reach out. We're here to help. "
        "Thank you for your understanding and cooperation. \n\nYou can click Finish to close this wizard."));
    pLayout->addWidget(m_pLabel);

    // todo: report success optionally

    setLayout(pLayout);
}

void CCompletePage::initializePage()
{
    //wizard()->button(QWizard::CancelButton)->setEnabled(false);
}