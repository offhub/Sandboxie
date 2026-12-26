#pragma once
#include "BoxEngine.h"

// Diagnostics use the wizard query channel, but have no settings, report,
// system or sandbox mutation objects. The GUI owns the selected box.
class JCleanupWizard : public QObject
{
    Q_OBJECT
public:
    JCleanupWizard(CWizardEngine* engine) : QObject(engine->GetEngine()), m_engine(engine) {}

    Q_INVOKABLE int showForm(const QString& text, const QStringList& choices) {
        return ask("form", text, choices).value("choice", -1).toInt();
    }

    Q_INVOKABLE bool selectBox(const QString& text) {
        return ask("select", text).value("selected").toBool();
    }

    Q_INVOKABLE QVariantMap queryHive() {
        return ask("hive");
    }

    Q_INVOKABLE void finish(const QString& text) {
        ask("finish", text);
    }

private:
    QVariantMap ask(const QString& type, const QString& text = QString(), const QStringList& choices = QStringList()) {
        QMutexLocker lock(&m_engine->m_Mutex);
        if (!m_engine->TestRunning())
            return {};
        m_engine->m_Data = QVariantMap{{"type", type}, {"text", text}, {"choices", choices}};
        m_engine->SetState(CBoxEngine::eQuery);
        if (!m_engine->WaitLocked())
            return {};
        return m_engine->m_Data;
    }

    CWizardEngine* m_engine;
};

class JWizardObject : public QObject
{
    Q_OBJECT
public:
    JWizardObject(CWizardEngine* pEngine) : m_pEngine(pEngine) {}

    /*Q_INVOKABLE QJSValue showMessageBox(const QString& Type, const QString& Text){

        //Type = "info_yes_NO_cancel";

        return "cancel";
    }*/

    Q_INVOKABLE QJSValue showForm(const QJSValue& form, const QString& Text = ""){

        QMutexLocker Locker(&m_pEngine->m_Mutex);
        if (!m_pEngine->TestRunning()) return QJSValue();

        QVariantMap Data;
        Data["type"] = "form";
        Data["form"] = form.toVariant().toList();
        Data["text"] = Text;
        m_pEngine->m_Data = Data;

        m_pEngine->SetState(CBoxEngine::eQuery);
        if (!m_pEngine->WaitLocked()) return QJSValue();

        return m_pEngine->m_pEngine->toScriptValue(m_pEngine->m_Data);
    }

    Q_INVOKABLE void showStatus(const QString& Text, bool bWait = false){

        QMutexLocker Locker(&m_pEngine->m_Mutex);
        if (!m_pEngine->TestRunning()) return;
        
        m_pEngine->SetState(bWait ? CBoxEngine::eReady : CBoxEngine::eRunningAsync, Text);
        if(bWait) m_pEngine->WaitLocked();
    }

    Q_INVOKABLE void setResult(bool bSuccess, const QString& Text = "") {

        QMutexLocker Locker(&m_pEngine->m_Mutex);
        if (!m_pEngine->TestRunning()) return;

        if(bSuccess) m_pEngine->SetState(CBoxEngine::eSuccess);
        else m_pEngine->SetState(CBoxEngine::eFailed, Text);
    }

    Q_INVOKABLE void reportAdd(const QString& name, const QString& value) {
        m_pEngine->m_Report[name] = value;
    }

    Q_INVOKABLE void openSettings(const QString& page) {

        QMutexLocker Locker(&m_pEngine->m_Mutex);
        if (!m_pEngine->TestRunning()) return;

        QMetaObject::invokeMethod(m_pEngine, "OpenSettings", Qt::QueuedConnection, Q_ARG(QString, page));

        m_pEngine->WaitLocked();
    }

    Q_INVOKABLE void openOptions(const QString& box, const QString& page) {

        QMutexLocker Locker(&m_pEngine->m_Mutex);
        if (!m_pEngine->TestRunning()) return;

        QMetaObject::invokeMethod(m_pEngine, "OpenOptions", Qt::QueuedConnection, Q_ARG(QString, box), Q_ARG(QString, page));

        m_pEngine->WaitLocked();
    }

protected:
    CWizardEngine* m_pEngine;
};
