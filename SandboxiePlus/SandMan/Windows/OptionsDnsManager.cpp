#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QAbstractSocket>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QCompleter>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHeaderView>
#include <QHostAddress>
#include <QHBoxLayout>
#include <QKeySequence>
#include <QClipboard>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMap>
#include <QMessageBox>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPalette>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QStandardItemModel>
#include <QSpacerItem>
#include <QSpinBox>
#include <QStackedWidget>
#include <QSet>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#ifdef Q_OS_WIN
#include <windows.h>
#endif
#include <algorithm>
#include <functional>
#include <utility>

// The driver requires the complete key=value line to be shorter than CONF_LINE_LEN.
static int DnsFilterMaxLength(const QString& key)
{
	return 1999 - int(key.size()) - 1;
}

namespace {

const int kDnsManagerRuleIdRole = Qt::UserRole + 360;
const int kDnsManagerInheritedRole = Qt::UserRole + 361;
enum EDnsManagerColumn
{
	kDnsManagerEnabledColumn,
	kDnsManagerSettingColumn,
	kDnsManagerProgramColumn,
	kDnsManagerMatchColumn,
	kDnsManagerDetailsColumn,
	kDnsManagerModeColumn,
	kDnsManagerSourceColumn,
	kDnsManagerColumnCount
};
const char kDnsManagerPresetKey[] = "UIConfig/EncryptedDnsPresets";
const char kDnsManagerGeometryKey[] = "OptionsWindow/DnsManager_Geometry";
const char kDnsManagerColumnsKey[] = "OptionsWindow/DnsManager_Columns_v2";
const char kDnsManagerShowDisabledKey[] = "OptionsWindow/DnsManager_ShowDisabled";
const char kDnsManagerShowGlobalKey[] = "OptionsWindow/DnsManager_ShowGlobal";
const char kDnsManagerShowTemplatesKey[] = "OptionsWindow/DnsManager_ShowTemplates";
const char kDnsManagerShowReadOnlyKey[] = "OptionsWindow/DnsManager_ShowReadOnly";
const char kDnsManagerShowDefaultsKey[] = "OptionsWindow/DnsManager_ShowDefaults";
const char kDnsManagerOptionsExpandedKey[] = "OptionsWindow/DnsManager_OptionsExpanded";

const QStringList kDnsManagerSettings = QStringList()
	<< "NetworkDnsFilter"
	<< "NetworkDnsFilterExclude"
	<< "NetworkDnsFilterType"
	<< "FilterDnsApi"
	<< "FilterRawDns"
	<< "FilterWinHttp"
	<< "FilterMsQuic"
	<< "DnsMapIpv4ToIpv6"
	<< "DnsDebug"
	<< "SuppressDnsLog"
	<< "DnsTrace"
	<< "DnsRebindProtection"
	<< "FilterDnsIP"
	<< "EncryptedDnsServer";

const QStringList kDnsManagerInjectSettings = QStringList()
	<< "InjectDll" << "InjectDll64" << "InjectDllARM64";

struct DnsManagerSource
{
	QSharedPointer<CSbieIni> ini;
	QString key;
	QString label;
	bool writable = true;
	QList<int> assignedTemplates;
};

struct DnsManagerRule
{
	int source = -1;
	QString setting;
	QString value;
	bool enabled = true;
	bool blockDns = false;
	bool inherited = false;
	bool defaultValue = false;
	bool implicitExclude = false;
	bool overrideBackup = false;
	bool hasLocalOverride = false;
	bool readOnlyOverride = false;
	QString inheritedFrom;
	int enabledOrder = 0;
	int disabledOrder = 0;
};

static QString DnsManagerTokenDescription(const QString& token)
{
	if (token.compare("@nodot@", Qt::CaseInsensitive) == 0)
		return COptionsWindow::tr("Single-label names, such as local device names. System DNS may know names that public encrypted resolvers do not.");
	if (token.compare("@ip@", Qt::CaseInsensitive) == 0)
		return COptionsWindow::tr("IP-literal queries. System DNS handles these locally without sending them to a public resolver.");
	if (token.compare("@pip@", Qt::CaseInsensitive) == 0)
		return COptionsWindow::tr("Private or local IP addresses. This keeps local address lookups on the system resolver.");
	if (token.compare("@lrdns@", Qt::CaseInsensitive) == 0)
		return COptionsWindow::tr("Local reverse-DNS names. System DNS can resolve names for local devices.");
	return QString();
}

static QString DnsManagerTokenLabel(const QString& token)
{
	if (token.compare("@nodot@", Qt::CaseInsensitive) == 0) return COptionsWindow::tr("Single-label name");
	if (token.compare("@ip@", Qt::CaseInsensitive) == 0) return COptionsWindow::tr("IP literal");
	if (token.compare("@pip@", Qt::CaseInsensitive) == 0) return COptionsWindow::tr("Private IP");
	if (token.compare("@lrdns@", Qt::CaseInsensitive) == 0) return COptionsWindow::tr("Local reverse DNS");
	return QString();
}

struct DnsManagerPreset
{
	QString name;
	QString url;
};

class CDnsManagerTreeItem : public QTreeWidgetItem
{
public:
	explicit CDnsManagerTreeItem(QTreeWidget* parent) : QTreeWidgetItem(parent) {}

	bool operator<(const QTreeWidgetItem& other) const override
	{
		if (treeWidget() && treeWidget()->sortColumn() == kDnsManagerEnabledColumn)
			return static_cast<int>(checkState(kDnsManagerEnabledColumn))
				< static_cast<int>(other.checkState(kDnsManagerEnabledColumn));
		return QTreeWidgetItem::operator<(other);
	}
};

static void DnsManagerSplitProcess(const QString& line, QString& program, QString& value)
{
	program.clear();
	value = line.trimmed();
	const int comma = value.indexOf(',');
	const int equal = value.indexOf('=');
	const int semicolon = value.indexOf(';');
	if (comma >= 0 && (equal < 0 || comma < equal) && (semicolon < 0 || comma < semicolon)) {
		program = value.left(comma).trimmed();
		value = value.mid(comma + 1).trimmed();
	}
}

static int DnsManagerSelectorPriority(const QString& program)
{
	// DNS settings in this manager are consumed by the DLL configuration
	// matchers: an unqualified rule and '*' are both global level 2, negated
	// selectors are level 1, and explicit selectors are level 0.
	QString selector = program.trimmed();
	if (selector.startsWith('!')) {
		selector.remove(0, 1);
		if (selector == "*")
			return 2;
		return 1;
	}
	if (selector.isEmpty() || selector == "*")
		return 2;
	return 0;
}

static QString DnsManagerProgramText(QString program)
{
	const bool negate = program.startsWith('!');
	if (negate)
		program.remove(0, 1);
	QString text;
	if (program.isEmpty() || program == "*")
		text = COptionsWindow::tr("All Programs");
	else if (program.startsWith('<') && program.endsWith('>'))
		text = COptionsWindow::tr("Group: %1").arg(program.mid(1, program.size() - 2));
	else
		text = program;
	return negate ? COptionsWindow::tr("NOT %1").arg(text) : text;
}

static bool DnsManagerHasDirectDnsSettings(const QSharedPointer<CSbieIni>& ini, bool withTemplates = false)
{
	if (ini.isNull())
		return false;
	foreach (const QString& setting, kDnsManagerSettings) {
		if (!ini->GetTextList(setting, withTemplates).isEmpty()
			|| !ini->GetTextList(setting + "Disabled", withTemplates).isEmpty())
			return true;
	}
	return false;
}

static bool DnsManagerHasEnabledMsQuic(const QStringList& values)
{
	foreach (const QString& entry, values) {
		QString program, value;
		DnsManagerSplitProcess(entry, program, value);
		Q_UNUSED(program);
		if (value.section(';', 0, 0).trimmed().compare("y", Qt::CaseInsensitive) == 0)
			return true;
	}
	return false;
}

static bool DnsManagerContainsTemplate(const QStringList& templates, const QString& name)
{
	foreach (QString templateName, templates) {
		templateName = templateName.trimmed();
		if (templateName.startsWith("Template_", Qt::CaseInsensitive))
			templateName = templateName.mid(9);
		if (templateName.compare(name, Qt::CaseInsensitive) == 0)
			return true;
	}
	return false;
}

static void DnsManagerAddSource(QVector<DnsManagerSource>& sources,
	QMap<QString, int>& indexes, const QString& key,
	const QSharedPointer<CSbieIni>& ini, const QString& label,
	bool writable = true)
{
	if (ini.isNull() || indexes.contains(key))
		return;
	DnsManagerSource source;
	source.ini = ini;
	source.key = key;
	source.label = label;
	source.writable = writable;
	indexes.insert(key, sources.size());
	sources.append(source);
}

static QVector<DnsManagerSource> DnsManagerBuildSources(CBoxAPI* api, const QString& requestedSource)
{
	QVector<DnsManagerSource> sources;
	if (!api)
		return sources;

	QMap<QString, int> indexes;
	QMap<QString, QString> templateNames;
	QSharedPointer<CSbieIni> global = api->GetGlobalSettings();
	DnsManagerAddSource(sources, indexes, "global", global,
		COptionsWindow::tr("Global settings"));
	CSbieIni::CollectTemplateNames(global, templateNames);

	const QMap<QString, CSandBoxPtr> boxes = api->GetAllBoxes();
	for (auto it = boxes.constBegin(); it != boxes.constEnd(); ++it) {
		const CSandBoxPtr& box = it.value();
		if (box.isNull() || box->GetName().trimmed().isEmpty())
			continue;
		const QString boxName = box->GetName();
		const QString alias = box->GetText("BoxAlias").trimmed();
		QString label = COptionsWindow::tr("Box: %1").arg(boxName);
		if (!alias.isEmpty() && alias.compare(boxName, Qt::CaseInsensitive) != 0)
			label += COptionsWindow::tr(" (Alias: %1)").arg(alias);
		if (!box->IsEnabled())
			label += COptionsWindow::tr(" (disabled)");
		QSharedPointer<CSbieIni> boxIni = box;
		DnsManagerAddSource(sources, indexes, "box:" + box->GetName().toLower(),
			boxIni, label);
		CSbieIni::CollectTemplateNames(boxIni, templateNames);
	}

	QMap<QString, QStringList> templateReferences;
	QSet<QString> dnsTemplates;
	// An explicitly opened template may have neither assignments nor DNS rules yet.
	if (requestedSource.startsWith("template:")) {
		const QString name = requestedSource.mid(9);
		templateNames.insert(name.toLower(), name);
		dnsTemplates.insert(name.toLower());
	}
	for (auto it = templateNames.constBegin(); it != templateNames.constEnd(); ++it) {
		const QString name = it.value();
		QSharedPointer<CSbieIni> ini(new CSbieIni("Template_" + name, api));
		const bool withTemplates = !name.startsWith("Local_", Qt::CaseInsensitive);
		const QStringList references = ini->GetTextList("Template", withTemplates);
		templateReferences.insert(name.toLower(), references);
		if (DnsManagerHasDirectDnsSettings(ini, withTemplates)
			|| DnsManagerContainsTemplate(references, "BlockDNS"))
			dnsTemplates.insert(name.toLower());
	}
	for (bool changed = true; changed;) {
		changed = false;
		for (auto it = templateReferences.constBegin(); it != templateReferences.constEnd(); ++it) {
			if (dnsTemplates.contains(it.key()))
				continue;
			foreach (QString reference, it.value()) {
				reference = reference.trimmed();
				if (reference.startsWith("Template_", Qt::CaseInsensitive))
					reference = reference.mid(9);
				if (dnsTemplates.contains(reference.toLower())) {
					dnsTemplates.insert(it.key());
					changed = true;
					break;
				}
			}
		}
	}

	for (auto it = templateNames.constBegin(); it != templateNames.constEnd(); ++it) {
		const QString name = it.value();
		if (!dnsTemplates.contains(name.toLower()))
			continue;
		const QString section = "Template_" + name;
		QSharedPointer<CSbieIni> ini(new CSbieIni(section, api));
		const bool writable = name.startsWith("Local_", Qt::CaseInsensitive);
		QString label = COptionsWindow::tr("Template: %1").arg(name);
		if (!writable)
			label += COptionsWindow::tr(" (read-only)");
		DnsManagerAddSource(sources, indexes, "template:" + name.toLower(),
			ini, label, writable);
	}

	// The runtime loads this built-in section explicitly for rebind defaults.
	QSharedPointer<CSbieIni> rebindDefaults(new CSbieIni("TemplateDnsRebindProtection", api));
	if (DnsManagerHasDirectDnsSettings(rebindDefaults, true))
		DnsManagerAddSource(sources, indexes, "builtin:dnsrebindprotection",
			rebindDefaults, COptionsWindow::tr("Built-in DNS rebind defaults (read-only)"),
			false);
	return sources;
}

static QStringList DnsManagerTypeNames()
{
	return QStringList() << "A" << "NS" << "CNAME" << "SOA" << "PTR" << "MX"
		<< "TXT" << "AAAA" << "SRV" << "SVCB" << "HTTPS" << "ANY" << "*";
}

static bool DnsManagerValidType(QString type)
{
	type = type.trimmed();
	if (type.startsWith('!'))
		type.remove(0, 1);
	foreach (const QString& known, DnsManagerTypeNames())
		if (type.compare(known, Qt::CaseInsensitive) == 0)
			return true;
	if (type.startsWith("TYPE", Qt::CaseInsensitive))
		type = type.mid(4);
	bool ok = false;
	const uint number = type.toUInt(&ok);
	return ok && number <= 65535;
}

static QList<DnsManagerPreset> DnsManagerBuiltInPresets()
{
	QList<DnsManagerPreset> presets;
	DnsManagerPreset preset;
	preset.name = COptionsWindow::tr("Cloudflare (IP)");
	preset.url = "https://1.1.1.1/dns-query";
	presets.append(preset);
	preset.name = COptionsWindow::tr("Cloudflare (hostname)");
	preset.url = "https://cloudflare-dns.com/dns-query";
	presets.append(preset);
	preset.name = COptionsWindow::tr("Google (IP)");
	preset.url = "https://8.8.8.8/dns-query";
	presets.append(preset);
	preset.name = COptionsWindow::tr("Google (hostname)");
	preset.url = "https://dns.google/dns-query";
	presets.append(preset);
	preset.name = COptionsWindow::tr("Quad9 (IP)");
	preset.url = "https://9.9.9.9/dns-query";
	presets.append(preset);
	preset.name = COptionsWindow::tr("Quad9 (hostname)");
	preset.url = "https://dns.quad9.net/dns-query";
	presets.append(preset);
	return presets;
}

static QList<DnsManagerPreset> DnsManagerParsePresets(const QStringList& values)
{
	QList<DnsManagerPreset> presets;
	foreach (const QString& value, values) {
		const int separator = value.indexOf('\t');
		if (separator <= 0)
			continue;
		DnsManagerPreset preset;
		preset.name = value.left(separator);
		preset.url = value.mid(separator + 1);
		if (!preset.name.trimmed().isEmpty() && !preset.url.trimmed().isEmpty())
			presets.append(preset);
	}
	return presets;
}

static QStringList DnsManagerSerializePresets(const QList<DnsManagerPreset>& presets)
{
	QStringList values;
	foreach (const DnsManagerPreset& preset, presets)
		values.append(preset.name + "\t" + preset.url);
	return values;
}

static bool DnsManagerValidateServerUrl(const QString& value, QString* error = NULL)
{
	const QString trimmed = value.trimmed();
	const QUrl url(trimmed);
	const QString authorityAndPath = trimmed.mid(trimmed.indexOf("://") + 3).section('?', 0, 0);
	const QString authority = authorityAndPath.section('/', 0, 0);
	const QString host = authority.startsWith('[') ? authority.section(']', 0, 0).mid(1)
		: authority.section(':', 0, 0);
	const int pathStart = authorityAndPath.indexOf('/');
	const int pathLength = pathStart < 0 ? 0 : authorityAndPath.size() - pathStart;
	const QStringList schemes = QStringList() << "https" << "httpx" << "quic"
		<< "quicx" << "auto" << "autox";
	if (trimmed.isEmpty() || trimmed.size() >= 512 || trimmed.contains(',')
		|| trimmed.contains(';') || trimmed.contains('#') || !url.isValid() || url.host().isEmpty()
		|| host.size() >= 256
		|| !trimmed.startsWith(url.scheme() + "://", Qt::CaseSensitive)
		|| !schemes.contains(url.scheme().toLower()) || !url.userInfo().isEmpty()
		|| !url.fragment().isEmpty() || pathLength >= 256) {
		if (error)
			*error = COptionsWindow::tr("Enter a valid encrypted DNS endpoint using https, httpx, quic, quicx, auto, or autox. The URL must not contain commas, semicolons, or fragments.");
		return false;
	}
	return true;
}

static QString DnsManagerEndpointMode(const QString& endpoint)
{
	const QUrl url(endpoint);
	const QStringList options = endpoint.section('?', 1).split('&', Qt::SkipEmptyParts);
	QString configuredMode;
	bool modeSpecified = false;
	foreach (const QString& option, options) {
		const int separator = option.indexOf('=');
		const QString name = separator < 0 ? QString() : option.left(separator).trimmed();
		if (name.compare("mode", Qt::CaseInsensitive) == 0) {
			configuredMode = option.mid(separator + 1).trimmed().toLower();
			modeSpecified = true;
			break;
		}
	}
	if (modeSpecified) {
		if (configuredMode == "auto") return COptionsWindow::tr("Auto (all modes)");
		if (configuredMode == "doh") return "DoH";
		if (configuredMode == "doh2") return "DoH2";
		if (configuredMode == "doh3") return "DoH3";
		if (configuredMode == "doq") return "DoQ";
		if (configuredMode == "dot") return COptionsWindow::tr("DoT (not implemented)");
		return COptionsWindow::tr("Unknown mode: %1").arg(configuredMode);
	}

	const QString scheme = url.scheme().toLower();
	if (scheme == "https" || scheme == "httpx")
		return COptionsWindow::tr("Default (HTTP modes)");
	if (scheme == "quic" || scheme == "quicx")
		return COptionsWindow::tr("Default (DoQ)");
	if (scheme == "auto" || scheme == "autox")
		return COptionsWindow::tr("Default (all modes)");
	return COptionsWindow::tr("Unknown");
}

static QString DnsManagerNormalizeIpLiteral(QString value)
{
	value = value.trimmed();
	if (value.startsWith('[') && value.endsWith(']'))
		value = value.mid(1, value.size() - 2).trimmed();
	return value;
}

static bool DnsManagerValidIpLiteral(QString value)
{
	value = DnsManagerNormalizeIpLiteral(value);
	if (value.isEmpty() || value.size() >= 128)
		return false;
	static const QRegularExpression ipv4Pattern("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$");
	static const QRegularExpression ipv6Pattern("^[0-9A-Fa-f:.]+$");
	if (value.contains(':') ? !ipv6Pattern.match(value).hasMatch()
		: !ipv4Pattern.match(value).hasMatch())
		return false;
	QHostAddress address;
	return address.setAddress(value);
}

static bool DnsManagerValidIpSpec(QString value)
{
	value = value.trimmed();
	if (value.isEmpty() || value.size() >= 256)
		return false;
	const int rangeSeparator = value.indexOf('-');
	const int prefixSeparator = value.indexOf('/');
	if (rangeSeparator >= 0 && prefixSeparator >= 0)
		return false;
	if (rangeSeparator >= 0) {
		if (rangeSeparator != value.lastIndexOf('-'))
			return false;
		const QString first = value.left(rangeSeparator).trimmed();
		const QString last = value.mid(rangeSeparator + 1).trimmed();
		if (!DnsManagerValidIpLiteral(first) || !DnsManagerValidIpLiteral(last))
			return false;
		QHostAddress firstAddress, lastAddress;
		firstAddress.setAddress(DnsManagerNormalizeIpLiteral(first));
		lastAddress.setAddress(DnsManagerNormalizeIpLiteral(last));
		return firstAddress.protocol() == lastAddress.protocol();
	}
	if (prefixSeparator >= 0) {
		if (prefixSeparator != value.lastIndexOf('/'))
			return false;
		const QString addressText = value.left(prefixSeparator).trimmed();
		const QString prefixText = value.mid(prefixSeparator + 1).trimmed();
		if (!DnsManagerValidIpLiteral(addressText) || prefixText.isEmpty())
			return false;
		for (int i = 0; i < prefixText.size(); ++i)
			if (prefixText[i].unicode() < '0' || prefixText[i].unicode() > '9')
				return false;
		bool ok = false;
		const int prefix = prefixText.toInt(&ok);
		QHostAddress address;
		address.setAddress(DnsManagerNormalizeIpLiteral(addressText));
		const int maxPrefix = address.protocol() == QAbstractSocket::IPv4Protocol ? 32 : 128;
		return ok && prefix >= 0 && prefix <= maxPrefix;
	}
	return DnsManagerValidIpLiteral(value);
}

static QString DnsManagerCanonicalType(QString type)
{
	type = type.trimmed().toUpper();
	static const QMap<QString, uint> namedTypes = {
		{ "A", 1 }, { "NS", 2 }, { "CNAME", 5 }, { "SOA", 6 },
		{ "PTR", 12 }, { "MX", 15 }, { "TXT", 16 }, { "AAAA", 28 },
		{ "SRV", 33 }, { "SVCB", 64 }, { "HTTPS", 65 }, { "ANY", 255 }
	};
	const auto namedType = namedTypes.constFind(type);
	if (namedType != namedTypes.constEnd())
		return "TYPE" + QString::number(namedType.value());
	if (type.startsWith("TYPE"))
		type = type.mid(4);
	bool ok = false;
	const uint number = type.toUInt(&ok);
	return ok ? "TYPE" + QString::number(number) : type;
}

static QString DnsManagerCategory(const QString& setting)
{
	if (setting == "NetworkDnsFilter" || setting == "NetworkDnsFilterExclude")
		return COptionsWindow::tr("Domain rules");
	if (setting == "NetworkDnsFilterType")
		return COptionsWindow::tr("DNS record types");
	if (setting == "DnsRebindProtection" || setting == "FilterDnsIP")
		return COptionsWindow::tr("Rebind and IP rules");
	if (setting == "EncryptedDnsServer")
		return COptionsWindow::tr("Encrypted DNS");
	if (setting == "DnsDebug" || setting == "SuppressDnsLog" || setting == "DnsTrace")
		return COptionsWindow::tr("Logging");
	if (setting == "BlockDNS")
		return COptionsWindow::tr("DNS behavior");
	return COptionsWindow::tr("DNS behavior");
}

static QString DnsManagerGetTag(const QStringList& tags, const QString& name)
{
	foreach (const QString& tag, tags) {
		const int separator = tag.indexOf('=');
		if (separator > 0 && tag.left(separator).trimmed().compare(name, Qt::CaseInsensitive) == 0)
			return tag.mid(separator + 1).trimmed();
	}
	return QString();
}

static bool DnsManagerIsReadOnlyOverride(const DnsManagerRule& candidate,
	const DnsManagerRule& inherited)
{
	if (!candidate.enabled || candidate.inherited)
		return false;
	QString program, value;
	DnsManagerSplitProcess(candidate.value, program, value);
	QStringList parts = value.split(';', Qt::KeepEmptyParts);
	if (parts.isEmpty())
		return false;
	if (inherited.implicitExclude && candidate.setting == "NetworkDnsFilterExclude"
		&& program == "*") {
		QStringList inheritedParts = inherited.value.split(';', Qt::KeepEmptyParts);
		return !inheritedParts.isEmpty()
			&& parts.first().trimmed().compare(inheritedParts.first().trimmed(), Qt::CaseInsensitive) == 0
			&& DnsManagerGetTag(parts.mid(1), "Resolve").compare("enc", Qt::CaseInsensitive) == 0;
	}
	if (inherited.setting == "FilterDnsIP"
		&& inherited.inheritedFrom == "TemplateDnsRebindProtection"
		&& candidate.setting == "FilterDnsIP"
		&& (program.isEmpty() || program == "*")
		&& parts.first().trimmed().compare("n", Qt::CaseInsensitive) == 0) {
		QString inheritedProgram, inheritedValue;
		DnsManagerSplitProcess(inherited.value, inheritedProgram, inheritedValue);
		QStringList inheritedParts = inheritedValue.split(';', Qt::KeepEmptyParts);
		if (inheritedParts.isEmpty())
			return false;
		return DnsManagerGetTag(parts.mid(1), "Address").compare(
			DnsManagerGetTag(inheritedParts.mid(1), "Address"), Qt::CaseInsensitive) == 0
			&& DnsManagerGetTag(parts.mid(1), "Domain").compare(
				DnsManagerGetTag(inheritedParts.mid(1), "Domain"), Qt::CaseInsensitive) == 0;
	}
	return false;
}

class CDnsManagerEndpointDialog : public QDialog
{
public:
	CDnsManagerEndpointDialog(const QString& rawUrl, QWidget* parent = NULL)
		: QDialog(parent)
	{
		setWindowTitle(COptionsWindow::tr("Encrypted DNS Endpoint (EncryptedDnsServer)"));
		resize(640, 520);
		QVBoxLayout* layout = new QVBoxLayout(this);
		QLabel* info = new QLabel(COptionsWindow::tr("Enter a server IP address or hostname. The endpoint URL is assembled from these fields; query options use the runtime's EncryptedDnsServer syntax."), this);
		info->setWordWrap(true);
		layout->addWidget(info);

		QFormLayout* form = new QFormLayout();
		m_scheme = new QComboBox(this);
		m_scheme->addItem(COptionsWindow::tr("HTTPS, signed certificate"), "https");
		m_scheme->addItem(COptionsWindow::tr("HTTPS, allow self-signed"), "httpx");
		m_scheme->addItem(COptionsWindow::tr("DoQ, signed certificate"), "quic");
		m_scheme->addItem(COptionsWindow::tr("DoQ, allow self-signed"), "quicx");
		m_scheme->addItem(COptionsWindow::tr("Auto, signed certificate"), "auto");
		m_scheme->addItem(COptionsWindow::tr("Auto, allow self-signed"), "autox");
		form->addRow(COptionsWindow::tr("Transport/trust:"), m_scheme);

		m_host = new QLineEdit(this);
		m_host->setPlaceholderText(COptionsWindow::tr("1.1.1.1, dns.example.com, or IPv6 address"));
		form->addRow(COptionsWindow::tr("Server IP or hostname:"), m_host);

		m_port = new QSpinBox(this);
		m_port->setRange(0, 65535);
		m_port->setSpecialValueText(COptionsWindow::tr("Default for selected protocol"));
		form->addRow(COptionsWindow::tr("Port:"), m_port);

		m_path = new QLineEdit(this);
		m_path->setPlaceholderText("/dns-query");
		form->addRow(COptionsWindow::tr("HTTP request path:"), m_path);

		m_mode = new QComboBox(this);
		m_mode->addItem(COptionsWindow::tr("Use transport default"), "");
		m_mode->addItem(COptionsWindow::tr("Auto (all supported modes)"), "auto");
		m_mode->addItem(COptionsWindow::tr("DoH (HTTP/1.1 or HTTP/2)"), "doh");
		m_mode->addItem(COptionsWindow::tr("DoH2 (HTTP/2 only)"), "doh2");
		m_mode->addItem(COptionsWindow::tr("DoH3 (HTTP/3 only)"), "doh3");
		m_mode->addItem(COptionsWindow::tr("DoQ (DNS over QUIC only)"), "doq");
		m_mode->addItem(COptionsWindow::tr("DoT (reserved, not implemented)"), "dot");
		m_mode->setToolTip(COptionsWindow::tr("Each endpoint has its own mode. Use transport default to follow the URL scheme; Auto enables fallback across supported modes. DoT is reserved and not implemented."));
		const int dotModeIndex = m_mode->findData("dot");
		QStandardItemModel* modeModel = qobject_cast<QStandardItemModel*>(m_mode->model());
		if (modeModel && dotModeIndex >= 0 && modeModel->item(dotModeIndex))
			modeModel->item(dotModeIndex)->setEnabled(false);
		form->addRow(COptionsWindow::tr("Protocol mode:"), m_mode);

		m_ocsp = CreateTriState(COptionsWindow::tr("Default OCSP behavior"), this);
		form->addRow(COptionsWindow::tr("OCSP checking:"), m_ocsp);
		m_agent = CreateTriState(COptionsWindow::tr("Default User-Agent behavior"), this);
		form->addRow(COptionsWindow::tr("User-Agent header:"), m_agent);
		m_strict = new QComboBox(this);
		m_strict->addItem(COptionsWindow::tr("Default"), "");
		m_strict->addItem(COptionsWindow::tr("Strict binding behavior"), "1");
		m_strict->addItem(COptionsWindow::tr("Allow QUIC under strict binding"), "0");
		form->addRow(COptionsWindow::tr("Strict binding:"), m_strict);

		m_unknownInfo = new QLabel(this);
		m_unknownInfo->setWordWrap(true);
		m_unknownInfo->setText(COptionsWindow::tr("None"));
		form->addRow(COptionsWindow::tr("Other URL options:"), m_unknownInfo);
		layout->addLayout(form);

		QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
		layout->addWidget(buttons);
		connect(buttons, &QDialogButtonBox::accepted, this, [this]() { accept(); });
		connect(buttons, &QDialogButtonBox::rejected, this, [this]() { reject(); });
		connect(m_scheme, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged),
			this, [this](int) {
				if (m_path->text().isEmpty() && m_scheme->currentData().toString() != "quic"
					&& m_scheme->currentData().toString() != "quicx")
					m_path->setText("/dns-query");
			});

		m_path->setText("/dns-query");
		if (!rawUrl.isEmpty())
			Load(rawUrl);
	}

	QString url() const
	{
		QString host = m_host->text().trimmed();
		if (host.startsWith('[') && host.endsWith(']'))
			host = host.mid(1, host.size() - 2);
		QUrl base;
		base.setScheme(m_scheme->currentData().toString());
		base.setHost(host);
		if (m_port->value() != 0)
			base.setPort(m_port->value());
		QString path = m_path->text().trimmed();
		if (!path.isEmpty() && !path.startsWith('/'))
			path.prepend('/');
		base.setPath(path);
		QString result = base.toString(QUrl::FullyEncoded);
		QStringList options;
		const QString mode = m_mode->currentData().toString();
		if (!mode.isEmpty()) options.append("mode=" + mode);
		const QString ocsp = m_ocsp->currentData().toString();
		if (!ocsp.isEmpty()) options.append("ocsp=" + ocsp);
		const QString agent = m_agent->currentData().toString();
		if (!agent.isEmpty()) options.append("agent=" + agent);
		const QString strict = m_strict->currentData().toString();
		if (!strict.isEmpty()) options.append("strict=" + strict);
		options.append(m_unknownQuery);
		options.removeAll(QString());
		if (!options.isEmpty())
			result += "?" + options.join("&");
		return result;
	}

public slots:
	void accept() override
	{
		QString error;
		if (!DnsManagerValidateServerUrl(url(), &error)) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), error);
			return;
		}
		QDialog::accept();
	}

private:
	static QComboBox* CreateTriState(const QString& defaultText, QWidget* parent)
	{
		QComboBox* combo = new QComboBox(parent);
		combo->addItem(defaultText, "");
		combo->addItem(COptionsWindow::tr("Enable"), "1");
		combo->addItem(COptionsWindow::tr("Disable"), "0");
		return combo;
	}

	void Load(const QString& rawUrl)
	{
		const QUrl parsed(rawUrl);
		const QString scheme = parsed.scheme().toLower();
		const int schemeIndex = m_scheme->findData(scheme);
		if (schemeIndex >= 0)
			m_scheme->setCurrentIndex(schemeIndex);
		m_host->setText(parsed.host());
		m_port->setValue(parsed.port(0));
		m_path->setText(parsed.path());

		QStringList unknown;
		QSet<QString> seenOptions;
		const QStringList parts = rawUrl.section('?', 1).split('&', Qt::SkipEmptyParts);
		for (int index = 0; index < parts.size(); ++index) {
			const QString part = parts[index];
			const int separator = part.indexOf('=');
			const QString key = separator < 0 ? QString() : part.left(separator).trimmed().toLower();
			const QString value = separator < 0 ? QString() : part.mid(separator + 1).trimmed();
			QComboBox* target = NULL;
			if (key == "mode") target = m_mode;
			else if (key == "ocsp") target = m_ocsp;
			else if (key == "agent") target = m_agent;
			else if (key == "strict") target = m_strict;
			if (target) {
				// The runtime uses only the first occurrence of each known option.
				if (seenOptions.contains(key))
					continue;
				seenOptions.insert(key);
				const int optionIndex = target->findData(value.toLower());
				if (optionIndex >= 0)
					target->setCurrentIndex(optionIndex);
				else {
					target->addItem(COptionsWindow::tr("Unrecognized value: %1").arg(value), value);
					target->setCurrentIndex(target->count() - 1);
				}
			}
			else
				unknown.append(part);
		}
		m_unknownQuery = unknown;
		m_unknownInfo->setText(unknown.isEmpty()
			? COptionsWindow::tr("None")
			: COptionsWindow::tr("%1 unrecognized option(s) will be preserved when editing this endpoint.").arg(unknown.size()));
	}

	QComboBox* m_scheme = NULL;
	QLineEdit* m_host = NULL;
	QSpinBox* m_port = NULL;
	QLineEdit* m_path = NULL;
	QComboBox* m_mode = NULL;
	QComboBox* m_ocsp = NULL;
	QComboBox* m_agent = NULL;
	QComboBox* m_strict = NULL;
	QLabel* m_unknownInfo = NULL;
	QStringList m_unknownQuery;
};

class CDnsManagerPresetEntryDialog : public QDialog
{
public:
	CDnsManagerPresetEntryDialog(const DnsManagerPreset& preset, QWidget* parent = NULL)
		: QDialog(parent), m_url(preset.url)
	{
		setWindowTitle(COptionsWindow::tr("Encrypted DNS Preset"));
		QVBoxLayout* layout = new QVBoxLayout(this);
		QFormLayout* form = new QFormLayout();
		m_name = new QLineEdit(preset.name, this);
		form->addRow(COptionsWindow::tr("Preset name:"), m_name);
		m_endpoint = new QLabel(preset.url, this);
		m_endpoint->setWordWrap(true);
		QPushButton* configure = new QPushButton(COptionsWindow::tr("Configure endpoint..."), this);
		QWidget* endpointWidget = new QWidget(this);
		QVBoxLayout* endpointLayout = new QVBoxLayout(endpointWidget);
		endpointLayout->setContentsMargins(0, 0, 0, 0);
		endpointLayout->addWidget(m_endpoint);
		endpointLayout->addWidget(configure);
		form->addRow(COptionsWindow::tr("Endpoint:"), endpointWidget);
		layout->addLayout(form);
		QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
		layout->addWidget(buttons);
		connect(configure, &QPushButton::clicked, this, [this]() {
			CDnsManagerEndpointDialog dialog(m_url, this);
			dialog.setWindowModality(Qt::WindowModal);
			if (dialog.exec() == QDialog::Accepted) {
				m_url = dialog.url();
				m_endpoint->setText(m_url);
			}
		});
		connect(buttons, &QDialogButtonBox::accepted, this, [this]() { accept(); });
		connect(buttons, &QDialogButtonBox::rejected, this, [this]() { reject(); });
	}

	DnsManagerPreset preset() const
	{
		DnsManagerPreset result;
		result.name = m_name->text().trimmed();
		result.url = m_url;
		return result;
	}

public slots:
	void accept() override
	{
		QString error;
		if (m_name->text().trimmed().isEmpty() || m_name->text().contains('\t')
			|| m_name->text().contains('\n') || m_name->text().contains('\r')
			|| !DnsManagerValidateServerUrl(m_url, &error)) {
			if (error.isEmpty()) error = COptionsWindow::tr("Enter a preset name without tabs or newlines.");
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), error);
			return;
		}
		QDialog::accept();
	}

private:
	QLineEdit* m_name = NULL;
	QLabel* m_endpoint = NULL;
	QString m_url;
};

class CDnsManagerPresetCatalogDialog : public QDialog
{
public:
	CDnsManagerPresetCatalogDialog(const QList<DnsManagerPreset>& presets, QWidget* parent = NULL)
		: QDialog(parent), m_presets(presets)
	{
		setWindowTitle(COptionsWindow::tr("Custom Encrypted DNS Presets"));
		resize(760, 440);
		QVBoxLayout* layout = new QVBoxLayout(this);
		QLabel* info = new QLabel(COptionsWindow::tr("Built-in endpoints are read-only. Custom presets are stored in Sandboxie-Plus.ini and do not change DNS configuration until selected in a rule."), this);
		info->setWordWrap(true);
		layout->addWidget(info);
		m_tree = new QTreeWidget(this);
		m_tree->setColumnCount(2);
		m_tree->setHeaderLabels(QStringList() << COptionsWindow::tr("Name") << COptionsWindow::tr("Endpoint URL"));
		m_tree->setRootIsDecorated(false);
		m_tree->setSelectionMode(QAbstractItemView::SingleSelection);
		layout->addWidget(m_tree);
		QHBoxLayout* actions = new QHBoxLayout();
		QPushButton* add = new QPushButton(COptionsWindow::tr("Add Custom..."), this);
		QPushButton* edit = new QPushButton(COptionsWindow::tr("Edit..."), this);
		QPushButton* remove = new QPushButton(COptionsWindow::tr("Remove"), this);
		actions->addWidget(add);
		actions->addWidget(edit);
		actions->addWidget(remove);
		actions->addStretch();
		layout->addLayout(actions);
		QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
		layout->addWidget(buttons);
		connect(add, &QPushButton::clicked, this, [this]() { EditPreset(-1); });
		connect(edit, &QPushButton::clicked, this, [this]() { EditPreset(m_tree->indexOfTopLevelItem(m_tree->currentItem())); });
		connect(remove, &QPushButton::clicked, this, [this]() {
			const int index = m_tree->indexOfTopLevelItem(m_tree->currentItem())
				- DnsManagerBuiltInPresets().size();
			if (index >= 0 && index < m_presets.size()) {
				m_presets.removeAt(index);
				Refresh();
			}
		});
		connect(m_tree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
			EditPreset(m_tree->indexOfTopLevelItem(item));
		});
		connect(buttons, &QDialogButtonBox::accepted, this, [this]() { accept(); });
		connect(buttons, &QDialogButtonBox::rejected, this, [this]() { reject(); });
		Refresh();
	}

	QList<DnsManagerPreset> presets() const { return m_presets; }

private:
	void Refresh()
	{
		m_tree->clear();
		foreach (const DnsManagerPreset& preset, DnsManagerBuiltInPresets()) {
			QTreeWidgetItem* item = new QTreeWidgetItem(m_tree);
			item->setText(0, preset.name);
			item->setText(1, preset.url);
			item->setFlags(item->flags() & ~Qt::ItemIsEditable);
			item->setToolTip(0, COptionsWindow::tr("Built-in preset"));
		}
		foreach (const DnsManagerPreset& preset, m_presets) {
			QTreeWidgetItem* item = new QTreeWidgetItem(m_tree);
			item->setText(0, preset.name);
			item->setText(1, preset.url);
			item->setData(0, Qt::UserRole, true);
		}
		m_tree->resizeColumnToContents(0);
	}

	void EditPreset(int index)
	{
		if (index >= 0) {
			QTreeWidgetItem* item = m_tree->topLevelItem(index);
			if (!item || !item->data(0, Qt::UserRole).toBool())
				return;
			index -= DnsManagerBuiltInPresets().size();
			if (index < 0 || index >= m_presets.size())
				return;
		}
		DnsManagerPreset preset;
		if (index >= 0) preset = m_presets[index];
		CDnsManagerPresetEntryDialog dialog(preset, this);
		dialog.setWindowModality(Qt::WindowModal);
		if (dialog.exec() != QDialog::Accepted)
			return;
		preset = dialog.preset();
		for (int i = 0; i < m_presets.size(); ++i) {
			if (i != index && (m_presets[i].name.compare(preset.name, Qt::CaseInsensitive) == 0
				|| m_presets[i].url.compare(preset.url, Qt::CaseInsensitive) == 0)) {
				QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), COptionsWindow::tr("A custom preset with the same name or endpoint already exists."));
				return;
			}
		}
		foreach (const DnsManagerPreset& builtin, DnsManagerBuiltInPresets()) {
			if (builtin.url.compare(preset.url, Qt::CaseInsensitive) == 0) {
				QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), COptionsWindow::tr("This endpoint is already available as a built-in preset."));
				return;
			}
		}
		if (index >= 0)
			m_presets[index] = preset;
		else
			m_presets.append(preset);
		Refresh();
	}

	QTreeWidget* m_tree = NULL;
	QList<DnsManagerPreset> m_presets;
};

class CDnsManagerPresetPickerDialog : public QDialog
{
public:
	CDnsManagerPresetPickerDialog(const QStringList& selected,
		const QList<DnsManagerPreset>& custom, QWidget* parent = NULL)
		: QDialog(parent), m_selected(selected), m_custom(custom)
	{
		setWindowTitle(COptionsWindow::tr("Select Encrypted DNS Endpoints"));
		resize(780, 480);
		QVBoxLayout* layout = new QVBoxLayout(this);
		QLabel* info = new QLabel(COptionsWindow::tr("Select one or more endpoints. Custom presets are stored in Sandboxie-Plus.ini."), this);
		info->setWordWrap(true);
		layout->addWidget(info);
		m_tree = new QTreeWidget(this);
		m_tree->setColumnCount(2);
		m_tree->setHeaderLabels(QStringList() << COptionsWindow::tr("Endpoint") << COptionsWindow::tr("URL"));
		m_tree->setRootIsDecorated(false);
		layout->addWidget(m_tree);
		QPushButton* manage = new QPushButton(COptionsWindow::tr("Manage Custom Presets..."), this);
		layout->addWidget(manage);
		QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
		layout->addWidget(buttons);
		connect(manage, &QPushButton::clicked, this, [this]() {
			CaptureSelection();
			CDnsManagerPresetCatalogDialog dialog(m_custom, this);
			dialog.setWindowModality(Qt::WindowModal);
			if (dialog.exec() == QDialog::Accepted) {
				m_custom = dialog.presets();
				Refresh();
			}
		});
		connect(buttons, &QDialogButtonBox::accepted, this, [this]() { CaptureSelection(); accept(); });
		connect(buttons, &QDialogButtonBox::rejected, this, [this]() { reject(); });
		Refresh();
	}

	QStringList selected() const { return m_selected; }
	QList<DnsManagerPreset> customPresets() const { return m_custom; }

private:
	QList<DnsManagerPreset> AllPresets() const
	{
		QList<DnsManagerPreset> result = DnsManagerBuiltInPresets();
		foreach (const DnsManagerPreset& preset, m_custom) {
			bool exists = false;
			foreach (const DnsManagerPreset& existing, result)
				if (existing.url.compare(preset.url, Qt::CaseInsensitive) == 0) exists = true;
			if (!exists) result.append(preset);
		}
		return result;
	}

	void Refresh()
	{
		m_tree->clear();
		foreach (const DnsManagerPreset& preset, AllPresets()) {
			QTreeWidgetItem* item = new QTreeWidgetItem(m_tree);
			item->setText(0, preset.name);
			item->setText(1, preset.url);
			item->setData(0, Qt::UserRole, preset.url);
			item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
			item->setCheckState(0, m_selected.contains(preset.url, Qt::CaseInsensitive) ? Qt::Checked : Qt::Unchecked);
		}
		m_tree->resizeColumnToContents(0);
	}

	void CaptureSelection()
	{
		m_selected.clear();
		for (int i = 0; i < m_tree->topLevelItemCount(); ++i) {
			QTreeWidgetItem* item = m_tree->topLevelItem(i);
			if (item->checkState(0) == Qt::Checked)
				m_selected.append(item->data(0, Qt::UserRole).toString());
		}
	}

	QTreeWidget* m_tree = NULL;
	QStringList m_selected;
	QList<DnsManagerPreset> m_custom;
};

class CDnsManagerRuleDialog : public QDialog
{
public:
	CDnsManagerRuleDialog(const QString& setting, const QString& rawValue,
		const QStringList& groups, const QStringList& programs,
		const QStringList& domains, const QStringList& addresses,
		const QList<DnsManagerPreset>& customPresets, QWidget* parent = NULL, bool enabled = true)
		: QDialog(parent), m_setting(setting), m_ruleEnabled(enabled), m_domains(domains),
		m_addresses(addresses), m_customPresets(customPresets)
	{
		setWindowTitle(COptionsWindow::tr("DNS Setting"));
		resize(760, 700);
		QVBoxLayout* layout = new QVBoxLayout(this);
		QFormLayout* form = new QFormLayout();
		m_program = new QComboBox(this);
		m_program->addItem(COptionsWindow::tr("All Programs"), "");
		foreach (const QString& group, groups) {
			QString label = group;
			if (label.startsWith('<') && label.endsWith('>'))
				label = COptionsWindow::tr("Group: %1").arg(label.mid(1, label.size() - 2));
			m_program->addItem(label, group);
		}
		foreach (const QString& program, programs)
			if (!program.trimmed().isEmpty() && m_program->findData(program) < 0)
				m_program->addItem(program, program);
		m_program->setEditable(true);
		m_not = new QCheckBox(COptionsWindow::tr("Negate program selector"), this);
		QWidget* programWidget = new QWidget(this);
		QVBoxLayout* programLayout = new QVBoxLayout(programWidget);
		programLayout->setContentsMargins(0, 0, 0, 0);
		programLayout->addWidget(m_program);
		programLayout->addWidget(m_not);
		form->addRow(COptionsWindow::tr("Program or process group:"), programWidget);
		m_selectorLabel = form->labelForField(programWidget);
		layout->addLayout(form);

		m_pages = new QStackedWidget(this);
		CreatePages();
		AddLineEditSuggestions(m_domain, m_domains);
		AddLineEditSuggestions(m_typeDomain, m_domains);
		AddLineEditSuggestions(m_ipAddress, m_addresses);
		AddLineEditSuggestions(m_ipDomain, m_domains);
		QStringList answerAddresses;
		foreach (const QString& address, m_addresses) {
			QHostAddress parsed;
			if (parsed.setAddress(address))
				answerAddresses.append(address);
		}
		AddComboSuggestions(m_filterIpSuggestion, answerAddresses);
		AddComboSuggestions(m_excludePattern, m_domains);
		AddComboSuggestions(m_rebindDomain, m_domains);
		layout->addWidget(m_pages, 1);
		QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
		layout->addWidget(buttons);
		connect(buttons, &QDialogButtonBox::accepted, this, [this]() { accept(); });
		connect(buttons, &QDialogButtonBox::rejected, this, [this]() { reject(); });

		QString program, value;
		DnsManagerSplitProcess(rawValue, program, value);
		if (m_setting == "DnsTrace") {
			value = rawValue.trimmed();
			program.clear();
			programWidget->hide();
			if (m_selectorLabel) m_selectorLabel->hide();
		}
		if (program.startsWith('!')) {
			m_not->setChecked(true);
			program.remove(0, 1);
		}
		int programIndex = m_program->findData(program);
		if (programIndex >= 0)
			m_program->setCurrentIndex(programIndex);
		else if (!program.isEmpty())
			m_program->setCurrentText(program);
		LoadValue(value);
		SelectPage();
	}

	QString value() const
	{
		QString raw;
		QStringList tags;
		if (m_setting == "NetworkDnsFilter") {
			raw = m_domain->text().trimmed();
			const QStringList ips = SplitLines(m_filterIps->toPlainText());
			if (!ips.isEmpty()) raw += ":" + ips.join(";");
		}
		else if (m_setting == "NetworkDnsFilterExclude") {
			raw = SelectedComboValue(m_excludePattern);
			if (!m_resolve->currentData().toString().isEmpty())
				tags.append("Resolve=" + m_resolve->currentData().toString());
		}
		else if (m_setting == "NetworkDnsFilterType") {
			raw = m_typeDomain->text().trimmed();
			AppendCheckedTypes(tags, m_typeAllowed, false);
			AppendCheckedTypes(tags, m_typeDenied, true);
			foreach (const QString& type, SplitLines(m_typeCustomAllowed->text())) tags.append("Type=" + type);
			foreach (const QString& type, SplitLines(m_typeCustomDenied->text())) tags.append("Type=!" + type);
		}
		else if (m_setting == "FilterRawDns") {
			raw = m_rawEnabled->currentData().toString();
			foreach (const QString& port, SplitLines(m_rawPorts->toPlainText())) tags.append("Port=" + port);
		}
		else if (m_setting == "FilterMsQuic") {
			raw = m_msQuicEnabled->currentData().toString();
			if (!m_msQuicMode->currentData().toString().isEmpty())
				tags.append("Mode=" + m_msQuicMode->currentData().toString());
		}
		else if (m_setting == "DnsRebindProtection") {
			raw = m_rebindEnabled->currentData().toString();
			const QString domain = SelectedComboValue(m_rebindDomain);
			if (!domain.isEmpty())
				tags.append("Domain=" + domain);
		}
		else if (m_setting == "FilterDnsIP") {
			raw = m_ipEnabled->currentData().toString();
			if (!m_ipAddress->text().trimmed().isEmpty())
				tags.append("Address=" + m_ipAddress->text().trimmed());
			if (!m_ipDomain->text().trimmed().isEmpty())
				tags.append("Domain=" + m_ipDomain->text().trimmed());
		}
		else if (m_setting == "EncryptedDnsServer") {
			for (int i = 0; i < m_servers->count(); ++i)
				tags.append("Server=" + m_servers->item(i)->text());
		}
		else
			raw = m_bool->currentData().toString();

		foreach (const QString& tag, m_unknownTags)
			if (!tag.trimmed().isEmpty()) tags.append(tag.trimmed());
		if (!tags.isEmpty()) {
			if (!raw.isEmpty()) raw += ";";
			raw += tags.join(";");
		}

		if (m_setting == "DnsTrace")
			return raw;
		QString program = SelectedProgram();
		if (m_not->isChecked() && !program.isEmpty() && !program.startsWith('!'))
			program.prepend('!');
		return program.isEmpty() ? raw : program + "," + raw;
	}

	QList<DnsManagerPreset> customPresets() const { return m_customPresets; }
	bool presetsChanged() const { return m_presetsChanged; }
	void RequireMoreSpecificSelector(int priority) { m_requiredSelectorPriority = priority; }

public slots:
	void accept() override
	{
		QString error;
		QString program = SelectedProgram();
		if (m_setting != "DnsTrace" && m_not->isChecked() && program.isEmpty()) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"),
				COptionsWindow::tr("Select a program or process group before negating the selector."));
			return;
		}
		if (m_setting != "DnsTrace" && (program.contains(',') || program.contains(';') || program.contains('='))) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), COptionsWindow::tr("The process selector cannot contain commas, semicolons, or equals signs."));
			return;
		}
		QString effectiveProgram = program;
		if (m_not->isChecked() && !effectiveProgram.isEmpty() && !effectiveProgram.startsWith('!'))
			effectiveProgram.prepend('!');
		if (m_requiredSelectorPriority >= 0
			&& DnsManagerSelectorPriority(effectiveProgram) >= m_requiredSelectorPriority) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"),
				COptionsWindow::tr("Choose a more specific process selector for this override. An unqualified selector and '*' have the same DNS priority."));
			return;
		}
		if (!Validate(&error)) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), error);
			return;
		}
		if (m_setting == "NetworkDnsFilterType") {
			QStringList positive = SplitLines(m_typeCustomAllowed->text());
			QStringList negative = SplitLines(m_typeCustomDenied->text());
			AppendCheckedTypes(positive, m_typeAllowed, false);
			AppendCheckedTypes(negative, m_typeDenied, true);
			if (positive.isEmpty() && !negative.isEmpty()) {
				QMessageBox warning(QMessageBox::Warning, COptionsWindow::tr("DNS Type Filter"),
					COptionsWindow::tr("Only types to exempt are selected. This type rule will filter no query types (for example, Type=!HTTPS alone does nothing). Save it anyway?"),
					QMessageBox::Yes | QMessageBox::No, this);
				warning.setDefaultButton(QMessageBox::No);
				warning.setWindowModality(Qt::WindowModal);
				if (warning.exec() != QMessageBox::Yes)
					return;
			}
		}
		QDialog::accept();
	}

private:
	static QStringList SplitLines(const QString& text)
	{
		QStringList values;
		foreach (const QString& line, text.split(QRegularExpression("[,;\\s]+"), Qt::SkipEmptyParts))
			if (!line.trimmed().isEmpty()) values.append(line.trimmed());
		return values;
	}

	static void AppendCheckedTypes(QStringList& tags, QListWidget* list, bool negate)
	{
		for (int i = 0; i < list->count(); ++i) {
			QListWidgetItem* item = list->item(i);
			if (item->checkState() == Qt::Checked)
				tags.append(QStringLiteral("Type=") + (negate ? QStringLiteral("!") : QString()) + item->text());
		}
	}

	static void AddTypeItems(QListWidget* list)
	{
		foreach (const QString& name, DnsManagerTypeNames()) {
			QListWidgetItem* item = new QListWidgetItem(name, list);
			item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
			item->setCheckState(Qt::Unchecked);
		}
	}

	static void AddPatternTokens(QComboBox* combo)
	{
		combo->setEditable(true);
		combo->addItem("");
		const QStringList tokens = QStringList() << "@nodot@" << "@ip@" << "@pip@" << "@lrdns@";
		foreach (const QString& token, tokens) {
			combo->addItem(token + " (" + DnsManagerTokenLabel(token) + ")", token);
			combo->setItemData(combo->count() - 1, DnsManagerTokenDescription(token), Qt::ToolTipRole);
		}
	}

	static QString SelectedComboValue(const QComboBox* combo)
	{
		if (!combo)
			return QString();
		const int index = combo->currentIndex();
		if (index >= 0 && combo->currentText().compare(combo->itemText(index), Qt::CaseInsensitive) == 0)
			return combo->itemData(index).toString().trimmed();
		return combo->currentText().trimmed();
	}

	static void AddLineEditSuggestions(QLineEdit* edit, const QStringList& suggestions)
	{
		if (!edit || suggestions.isEmpty())
			return;
		QCompleter* completer = new QCompleter(suggestions, edit);
		completer->setCaseSensitivity(Qt::CaseInsensitive);
		completer->setFilterMode(Qt::MatchContains);
		edit->setCompleter(completer);
	}

	static void AddComboSuggestions(QComboBox* combo, const QStringList& suggestions)
	{
		if (!combo)
			return;
		foreach (const QString& suggestion, suggestions) {
			bool found = false;
			for (int i = 0; i < combo->count(); ++i)
				if (combo->itemData(i).toString().compare(suggestion, Qt::CaseInsensitive) == 0
					|| combo->itemText(i).compare(suggestion, Qt::CaseInsensitive) == 0) {
					found = true;
					break;
				}
			if (!found)
				combo->addItem(suggestion, suggestion);
		}
		if (combo->completer()) {
			combo->completer()->setCaseSensitivity(Qt::CaseInsensitive);
			combo->completer()->setFilterMode(Qt::MatchContains);
		}
	}

	void CreatePages()
	{
		m_domainPage = new QWidget(this);
		QFormLayout* domainForm = new QFormLayout(m_domainPage);
		m_domain = new QLineEdit(m_domainPage);
		domainForm->addRow(COptionsWindow::tr("Domain pattern:"), m_domain);
		m_filterIps = new QPlainTextEdit(m_domainPage);
		m_filterIps->setPlaceholderText(COptionsWindow::tr("One IPv4 or IPv6 answer per line. Leave empty to block the domain."));
		domainForm->addRow(COptionsWindow::tr("Redirect addresses:"), m_filterIps);
		QWidget* ipSuggestions = new QWidget(m_domainPage);
		QHBoxLayout* ipSuggestionLayout = new QHBoxLayout(ipSuggestions);
		ipSuggestionLayout->setContentsMargins(0, 0, 0, 0);
		m_filterIpSuggestion = new QComboBox(ipSuggestions);
		m_filterIpSuggestion->addItem(COptionsWindow::tr("Select an address used in another rule"), "");
		QPushButton* addIpSuggestion = new QPushButton(COptionsWindow::tr("Add address"), ipSuggestions);
		ipSuggestionLayout->addWidget(m_filterIpSuggestion, 1);
		ipSuggestionLayout->addWidget(addIpSuggestion);
		domainForm->addRow(QString(), ipSuggestions);
		connect(addIpSuggestion, &QPushButton::clicked, this, [this]() {
			const QString address = m_filterIpSuggestion->currentData().toString().trimmed();
			if (address.isEmpty())
				return;
			foreach (const QString& existing, SplitLines(m_filterIps->toPlainText()))
				if (existing.compare(address, Qt::CaseInsensitive) == 0) return;
			m_filterIps->appendPlainText(address);
		});
		m_pages->addWidget(m_domainPage);

		m_excludePage = new QWidget(this);
		QVBoxLayout* excludeLayout = new QVBoxLayout(m_excludePage);
		QLabel* excludeInfo = new QLabel(COptionsWindow::tr("The runtime only loads exclusion rules when NetworkDnsFilter rules are configured."), m_excludePage);
		excludeInfo->setWordWrap(true);
		excludeLayout->addWidget(excludeInfo);
		QFormLayout* excludeForm = new QFormLayout();
		QLabel* tokenInfo = new QLabel(COptionsWindow::tr("Built-in encrypted-DNS exceptions keep local names and addresses on System DNS. Select a listed pattern and choose Encrypted DNS to override that behavior."), m_excludePage);
		tokenInfo->setWordWrap(true);
		excludeLayout->addWidget(tokenInfo);
		m_excludePattern = new QComboBox(m_excludePage);
		AddPatternTokens(m_excludePattern);
		excludeForm->addRow(COptionsWindow::tr("Domain pattern or token:"), m_excludePattern);
		m_resolve = new QComboBox(m_excludePage);
		m_resolve->addItem(COptionsWindow::tr("Default"), "");
		m_resolve->addItem(COptionsWindow::tr("System DNS"), "sys");
		m_resolve->addItem(COptionsWindow::tr("Encrypted DNS"), "enc");
		excludeForm->addRow(COptionsWindow::tr("Resolve through:"), m_resolve);
		excludeLayout->addLayout(excludeForm);
		excludeLayout->addItem(new QSpacerItem(0, 0, QSizePolicy::Minimum, QSizePolicy::Expanding));
		m_pages->addWidget(m_excludePage);

		m_typePage = new QWidget(this);
		QVBoxLayout* typeLayout = new QVBoxLayout(m_typePage);
		QLabel* typeInfo = new QLabel(COptionsWindow::tr(
			"Choose which DNS record types this domain rule handles. A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV, SVCB, HTTPS, ANY, *, and numeric type codes are supported.\n\n"
			"Types to filter are affected by the rule (Type=A filters A; it does not allow A). Types to exempt pass through to the configured DNS path (Type=!A exempts A). Without *, other unlisted types pass through. Exemptions alone filter nothing; use * plus exemptions to filter everything else.\n\n"
			"Block mode blocks every type. Redirects can create A, AAAA, and ANY answers only."), m_typePage);
		typeInfo->setWordWrap(true);
		typeLayout->addWidget(typeInfo);
		QFormLayout* typeForm = new QFormLayout();
		m_typeDomain = new QLineEdit(m_typePage);
		typeForm->addRow(COptionsWindow::tr("Domain pattern:"), m_typeDomain);
		typeLayout->addLayout(typeForm);
		QHBoxLayout* typeLists = new QHBoxLayout();
		QVBoxLayout* allowedLayout = new QVBoxLayout();
		allowedLayout->addWidget(new QLabel(COptionsWindow::tr("Types to filter:"), m_typePage));
		m_typeAllowed = new QListWidget(m_typePage);
		AddTypeItems(m_typeAllowed);
		allowedLayout->addWidget(m_typeAllowed);
		m_typeCustomAllowed = new QLineEdit(m_typePage);
		m_typeCustomAllowed->setPlaceholderText(COptionsWindow::tr("Other DNS type codes, comma separated"));
		allowedLayout->addWidget(m_typeCustomAllowed);
		QVBoxLayout* deniedLayout = new QVBoxLayout();
		deniedLayout->addWidget(new QLabel(COptionsWindow::tr("Types to exempt:"), m_typePage));
		m_typeDenied = new QListWidget(m_typePage);
		AddTypeItems(m_typeDenied);
		deniedLayout->addWidget(m_typeDenied);
		m_typeCustomDenied = new QLineEdit(m_typePage);
		m_typeCustomDenied->setPlaceholderText(COptionsWindow::tr("Other DNS type codes, comma separated"));
		deniedLayout->addWidget(m_typeCustomDenied);
		typeLists->addLayout(allowedLayout);
		typeLists->addLayout(deniedLayout);
		typeLayout->addLayout(typeLists, 1);
		m_pages->addWidget(m_typePage);

		m_boolPage = new QWidget(this);
		QFormLayout* boolForm = new QFormLayout(m_boolPage);
		m_bool = new QComboBox(m_boolPage);
		m_bool->addItem(COptionsWindow::tr("Yes"), "y");
		m_bool->addItem(COptionsWindow::tr("No"), "n");
		boolForm->addRow(COptionsWindow::tr("Value:"), m_bool);
		m_pages->addWidget(m_boolPage);

		m_rawPage = new QWidget(this);
		QFormLayout* rawForm = new QFormLayout(m_rawPage);
		m_rawEnabled = new QComboBox(m_rawPage);
		m_rawEnabled->addItem(COptionsWindow::tr("Enabled"), "y");
		m_rawEnabled->addItem(COptionsWindow::tr("Disabled"), "n");
		rawForm->addRow(COptionsWindow::tr("Raw DNS filtering:"), m_rawEnabled);
		m_rawPorts = new QPlainTextEdit(m_rawPage);
		m_rawPorts->setPlaceholderText(COptionsWindow::tr("One port per line. When supplied, this list replaces the default port 53."));
		rawForm->addRow(COptionsWindow::tr("DNS ports:"), m_rawPorts);
		m_pages->addWidget(m_rawPage);

		m_msQuicPage = new QWidget(this);
		QFormLayout* quicForm = new QFormLayout(m_msQuicPage);
		m_msQuicEnabled = new QComboBox(m_msQuicPage);
		m_msQuicEnabled->addItem(COptionsWindow::tr("Enabled"), "y");
		m_msQuicEnabled->addItem(COptionsWindow::tr("Disabled"), "n");
		quicForm->addRow(COptionsWindow::tr("MsQuic filtering:"), m_msQuicEnabled);
		m_msQuicMode = new QComboBox(m_msQuicPage);
		m_msQuicMode->addItem(COptionsWindow::tr("Runtime default (block)"), "");
		m_msQuicMode->addItem(COptionsWindow::tr("Block matching DNS traffic"), "block");
		m_msQuicMode->addItem(COptionsWindow::tr("Allow matching DNS traffic"), "allow");
		quicForm->addRow(COptionsWindow::tr("Mode:"), m_msQuicMode);
		m_pages->addWidget(m_msQuicPage);

		m_rebindPage = new QWidget(this);
		QFormLayout* rebindForm = new QFormLayout(m_rebindPage);
		m_rebindEnabled = new QComboBox(m_rebindPage);
		m_rebindEnabled->addItem(COptionsWindow::tr("Enabled"), "y");
		m_rebindEnabled->addItem(COptionsWindow::tr("Disabled"), "n");
		rebindForm->addRow(COptionsWindow::tr("Protection:"), m_rebindEnabled);
		m_rebindDomain = new QComboBox(m_rebindPage);
		AddPatternTokens(m_rebindDomain);
		rebindForm->addRow(COptionsWindow::tr("Optional domain pattern or token:"), m_rebindDomain);
		m_pages->addWidget(m_rebindPage);

		m_ipPage = new QWidget(this);
		QFormLayout* ipForm = new QFormLayout(m_ipPage);
		m_ipEnabled = new QComboBox(m_ipPage);
		m_ipEnabled->addItem(COptionsWindow::tr("Block matching address"), "y");
		m_ipEnabled->addItem(COptionsWindow::tr("Allow matching address"), "n");
		ipForm->addRow(COptionsWindow::tr("Action:"), m_ipEnabled);
		m_ipAddress = new QLineEdit(m_ipPage);
		m_ipAddress->setPlaceholderText(COptionsWindow::tr("IP, CIDR, or IP range"));
		ipForm->addRow(COptionsWindow::tr("Address:"), m_ipAddress);
		m_ipDomain = new QLineEdit(m_ipPage);
		m_ipDomain->setPlaceholderText(COptionsWindow::tr("Optional domain pattern"));
		ipForm->addRow(COptionsWindow::tr("Domain:"), m_ipDomain);
		m_pages->addWidget(m_ipPage);

		m_encryptedPage = new QWidget(this);
		QVBoxLayout* encryptedLayout = new QVBoxLayout(m_encryptedPage);
		QLabel* encryptedInfo = new QLabel(COptionsWindow::tr("The runtime scans at most the first 8 EncryptedDnsServer entries before matching process selectors. Each entry can contain up to 16 Server endpoints. Protocol mode is configured per endpoint, so one entry can use multiple modes; Auto enables protocol fallback."), m_encryptedPage);
		encryptedInfo->setWordWrap(true);
		encryptedLayout->addWidget(encryptedInfo);
		m_servers = new QListWidget(m_encryptedPage);
		encryptedLayout->addWidget(m_servers, 1);
		QHBoxLayout* serverActions = new QHBoxLayout();
		QPushButton* addPreset = new QPushButton(COptionsWindow::tr("Add from catalog..."), m_encryptedPage);
		QPushButton* addCustom = new QPushButton(COptionsWindow::tr("Add endpoint..."), m_encryptedPage);
		QPushButton* editServer = new QPushButton(COptionsWindow::tr("Edit..."), m_encryptedPage);
		QPushButton* removeServer = new QPushButton(COptionsWindow::tr("Remove"), m_encryptedPage);
		QPushButton* moveUp = new QPushButton(COptionsWindow::tr("Move up"), m_encryptedPage);
		QPushButton* moveDown = new QPushButton(COptionsWindow::tr("Move down"), m_encryptedPage);
		serverActions->addWidget(addPreset);
		serverActions->addWidget(addCustom);
		serverActions->addWidget(editServer);
		serverActions->addWidget(removeServer);
		serverActions->addWidget(moveUp);
		serverActions->addWidget(moveDown);
		encryptedLayout->addLayout(serverActions);
		m_pages->addWidget(m_encryptedPage);
		connect(addPreset, &QPushButton::clicked, this, [this]() { AddServerPresets(); });
		connect(addCustom, &QPushButton::clicked, this, [this]() { AddCustomServer(); });
		connect(editServer, &QPushButton::clicked, this, [this]() { EditServer(); });
		connect(removeServer, &QPushButton::clicked, this, [this]() { delete m_servers->currentItem(); });
		connect(moveUp, &QPushButton::clicked, this, [this]() { MoveServer(-1); });
		connect(moveDown, &QPushButton::clicked, this, [this]() { MoveServer(1); });
	}

	void SelectPage()
	{
		if (m_setting == "NetworkDnsFilter") m_pages->setCurrentWidget(m_domainPage);
		else if (m_setting == "NetworkDnsFilterExclude") m_pages->setCurrentWidget(m_excludePage);
		else if (m_setting == "NetworkDnsFilterType") m_pages->setCurrentWidget(m_typePage);
		else if (m_setting == "FilterRawDns") m_pages->setCurrentWidget(m_rawPage);
		else if (m_setting == "FilterMsQuic") m_pages->setCurrentWidget(m_msQuicPage);
		else if (m_setting == "DnsRebindProtection") m_pages->setCurrentWidget(m_rebindPage);
		else if (m_setting == "FilterDnsIP") m_pages->setCurrentWidget(m_ipPage);
		else if (m_setting == "EncryptedDnsServer") m_pages->setCurrentWidget(m_encryptedPage);
		else m_pages->setCurrentWidget(m_boolPage);
	}

	QString SelectedProgram() const
	{
		QString program = m_program->currentData().toString();
		const QString text = m_program->currentText().trimmed();
		if (m_program->currentIndex() < 0
			|| m_program->itemText(m_program->currentIndex()).compare(text, Qt::CaseInsensitive) != 0)
			program = text;
		if (text.compare(COptionsWindow::tr("All Programs"), Qt::CaseInsensitive) == 0)
			program.clear();
		return program;
	}

	void LoadValue(const QString& value)
	{
		m_unknownTags.clear();
		if (m_setting == "NetworkDnsFilter") {
			const int colon = value.indexOf(':');
			m_domain->setText(colon < 0 ? value : value.left(colon));
			if (colon >= 0)
				m_filterIps->setPlainText(value.mid(colon + 1).replace(';', '\n'));
			return;
		}

		QStringList parts = value.split(';', Qt::KeepEmptyParts);
		const QString first = parts.isEmpty() ? QString() : parts.takeFirst().trimmed();
		if (m_setting == "NetworkDnsFilterExclude") {
			SetComboValue(m_excludePattern, first);
			QSet<QString> seenTags;
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Resolve", Qt::CaseInsensitive) == 0) {
					if (seenTags.contains("Resolve")) {
						m_unknownTags.append(tag);
						continue;
					}
					seenTags.insert("Resolve");
					const int index = m_resolve->findData(tag.mid(separator + 1).trimmed().toLower());
					if (index >= 0) m_resolve->setCurrentIndex(index); else m_unknownTags.append(tag);
				}
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
		}
		else if (m_setting == "NetworkDnsFilterType") {
			m_typeDomain->setText(first);
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Type", Qt::CaseInsensitive) == 0) {
					QString type = tag.mid(separator + 1).trimmed();
					const bool negate = type.startsWith('!');
					if (negate) type.remove(0, 1);
					QListWidget* list = negate ? m_typeDenied : m_typeAllowed;
					int found = -1;
					for (int i = 0; i < list->count(); ++i)
						if (list->item(i)->text().compare(type, Qt::CaseInsensitive) == 0) found = i;
					if (found >= 0) list->item(found)->setCheckState(Qt::Checked);
					else if (DnsManagerValidType(type)) {
						QLineEdit* custom = negate ? m_typeCustomDenied : m_typeCustomAllowed;
						custom->setText(custom->text().isEmpty() ? type : custom->text() + "," + type);
					}
					else m_unknownTags.append(tag);
				}
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
		}
		else if (m_setting == "FilterRawDns") {
			SetComboData(m_rawEnabled, first.toLower());
			QStringList ports;
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Port", Qt::CaseInsensitive) == 0)
					ports.append(tag.mid(separator + 1).trimmed());
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
			m_rawPorts->setPlainText(ports.join("\n"));
		}
		else if (m_setting == "FilterMsQuic") {
			SetComboData(m_msQuicEnabled, first.toLower());
			bool modeSeen = false;
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Mode", Qt::CaseInsensitive) == 0) {
					if (modeSeen) {
						m_unknownTags.append(tag);
						continue;
					}
					modeSeen = true;
					const int index = m_msQuicMode->findData(tag.mid(separator + 1).trimmed().toLower());
					if (index >= 0) m_msQuicMode->setCurrentIndex(index); else m_unknownTags.append(tag);
				}
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
		}
		else if (m_setting == "DnsRebindProtection") {
			SetComboData(m_rebindEnabled, first.toLower());
			bool domainSeen = false;
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Domain", Qt::CaseInsensitive) == 0 && !domainSeen) {
					domainSeen = true;
					SetComboValue(m_rebindDomain, tag.mid(separator + 1).trimmed());
				}
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
		}
		else if (m_setting == "FilterDnsIP") {
			SetComboData(m_ipEnabled, first.toLower());
			bool addressSeen = false, domainSeen = false;
			foreach (const QString& tag, parts) {
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Address", Qt::CaseInsensitive) == 0 && !addressSeen) {
					addressSeen = true;
					m_ipAddress->setText(tag.mid(separator + 1).trimmed());
				}
				else if (separator > 0 && tag.left(separator).trimmed().compare("Domain", Qt::CaseInsensitive) == 0 && !domainSeen) {
					domainSeen = true;
					m_ipDomain->setText(tag.mid(separator + 1).trimmed());
				}
				else if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
			}
		}
		else if (m_setting == "EncryptedDnsServer") {
			const QStringList encryptedParts = value.split(';', Qt::KeepEmptyParts);
			for (int i = 0; i < encryptedParts.size(); ++i) {
				const QString tag = encryptedParts[i].trimmed();
				const int separator = tag.indexOf('=');
				if (separator > 0 && tag.left(separator).trimmed().compare("Server", Qt::CaseInsensitive) == 0) {
					const QString url = tag.mid(separator + 1).trimmed();
					if (!url.isEmpty()) m_servers->addItem(url);
				}
				else if (!tag.isEmpty()) m_unknownTags.append(tag);
			}
		}
		else {
			SetComboData(m_bool, first.toLower());
			foreach (const QString& tag, parts)
				if (!tag.trimmed().isEmpty()) m_unknownTags.append(tag);
		}
		if (!m_unknownTags.isEmpty())
			setToolTip(COptionsWindow::tr("Unknown tags are preserved when this rule is edited: %1").arg(m_unknownTags.join(";")));
	}

	static void SetComboData(QComboBox* combo, const QString& value)
	{
		const int index = combo->findData(value);
		if (index >= 0)
			combo->setCurrentIndex(index);
		else if (!value.isEmpty()) {
			combo->addItem(COptionsWindow::tr("Unrecognized value: %1").arg(value), value);
			combo->setCurrentIndex(combo->count() - 1);
		}
	}

	static void SetComboValue(QComboBox* combo, const QString& value)
	{
		for (int i = 0; i < combo->count(); ++i) {
			if (combo->itemData(i).toString().compare(value, Qt::CaseInsensitive) == 0) {
				combo->setCurrentIndex(i);
				return;
			}
		}
		combo->setCurrentText(value);
	}

	bool Validate(QString* error) const
	{
		const QString raw = value();
		if (raw.trimmed().isEmpty()) {
			if (error) *error = COptionsWindow::tr("A value is required.");
			return false;
		}
		if (m_setting == "NetworkDnsFilter")
			return COptionsWindow::ValidateDnsFilter(raw, m_domain->text().trimmed(), SplitLines(m_filterIps->toPlainText()), error, m_ruleEnabled);
		const int maxLength = m_setting == "EncryptedDnsServer" ? 1007
			: (m_setting == "NetworkDnsFilterType" || m_setting == "NetworkDnsFilterExclude") ? DnsFilterMaxLength(m_setting + (m_ruleEnabled ? "" : "Disabled")) : 0;
		if (maxLength && raw.size() > maxLength) {
			if (error) *error = COptionsWindow::tr("This setting supports at most %1 characters, including the process selector and tags. Shorten the value before saving.").arg(maxLength);
			return false;
		}
		if (m_setting == "NetworkDnsFilterType" || m_setting == "NetworkDnsFilterExclude") {
			const QString domain = m_setting == "NetworkDnsFilterType" ? m_typeDomain->text().trimmed() : SelectedComboValue(m_excludePattern);
			if (domain.isEmpty() || domain.contains(',') || domain.contains(';') || domain.contains('=')) {
				if (error) *error = COptionsWindow::tr("Enter a domain pattern without commas, semicolons, or equals signs.");
				return false;
			}
		}
		if (m_setting == "NetworkDnsFilterType") {
			if (m_typeDomain->text().trimmed().size() > 255) {
				if (error) *error = COptionsWindow::tr("A DNS record type rule supports a domain pattern of at most 255 characters.");
				return false;
			}
			QStringList positive = SplitLines(m_typeCustomAllowed->text());
			QStringList negative = SplitLines(m_typeCustomDenied->text());
			for (int i = 0; i < m_typeAllowed->count(); ++i)
				if (m_typeAllowed->item(i)->checkState() == Qt::Checked) positive.append(m_typeAllowed->item(i)->text());
			for (int i = 0; i < m_typeDenied->count(); ++i)
				if (m_typeDenied->item(i)->checkState() == Qt::Checked) negative.append(m_typeDenied->item(i)->text());
			if (positive.isEmpty() && negative.isEmpty()) {
				if (error) *error = COptionsWindow::tr("Select at least one type to filter or exempt.");
				return false;
			}
			if (positive.size() - positive.count("*") > 31 || negative.size() - negative.count("*") > 31) {
				if (error) *error = COptionsWindow::tr("A rule can contain at most 31 types to filter and 31 types to exempt, excluding wildcards.");
				return false;
			}
			QSet<QString> selectedTypes;
			foreach (const QString& type, positive + negative) {
				if (type.size() + (negative.contains(type) ? 1 : 0) >= 64 || type.startsWith('!') || !DnsManagerValidType(type)) {
					if (error) *error = COptionsWindow::tr("Enter a type code without !. Use Types to exempt for types to exclude.");
					return false;
				}
				const QString canonicalType = DnsManagerCanonicalType(type);
				if (selectedTypes.contains(canonicalType)) {
					if (error) *error = COptionsWindow::tr("Choose each type only once, either under Types to filter or Types to exempt.");
					return false;
				}
				selectedTypes.insert(canonicalType);
			}
		}
		if (m_setting == "FilterRawDns") {
			const QStringList ports = SplitLines(m_rawPorts->toPlainText());
			if (ports.size() > 16) {
				if (error) *error = COptionsWindow::tr("At most 16 custom DNS ports are supported.");
				return false;
			}
			foreach (const QString& port, ports) {
				bool ok = false;
				const int number = port.toInt(&ok);
				if (!ok || number < 1 || number > 65535
					|| port.contains(QRegularExpression("[^0-9]"))) {
					if (error) *error = COptionsWindow::tr("Each port must be between 1 and 65535.");
					return false;
				}
			}
		}
		if (m_setting == "FilterDnsIP") {
			const QString address = m_ipAddress->text().trimmed();
			if (!DnsManagerValidIpSpec(address)) {
				if (error) *error = COptionsWindow::tr("Enter an IP literal, CIDR, or IP range.");
				return false;
			}
			const QString domain = m_ipDomain->text().trimmed();
			if (domain.contains(',') || domain.contains(';') || domain.contains('=')) {
				if (error) *error = COptionsWindow::tr("The optional domain pattern cannot contain commas, semicolons, or equals signs.");
				return false;
			}
		}
		if (m_setting == "DnsRebindProtection") {
			const QString domain = SelectedComboValue(m_rebindDomain);
			if (domain.contains(',') || domain.contains(';') || domain.contains('=')) {
				if (error) *error = COptionsWindow::tr("The optional domain pattern cannot contain commas, semicolons, or equals signs.");
				return false;
			}
		}
		if (m_setting == "EncryptedDnsServer") {
			if (m_servers->count() == 0 || m_servers->count() > 16) {
				if (error) *error = COptionsWindow::tr("A line must contain between 1 and 16 encrypted DNS servers.");
				return false;
			}
			for (int i = 0; i < m_servers->count(); ++i)
				if (!DnsManagerValidateServerUrl(m_servers->item(i)->text(), error)) return false;
		}
		return true;
	}

	void AddServerPresets()
	{
		QStringList selected;
		for (int i = 0; i < m_servers->count(); ++i) selected.append(m_servers->item(i)->text());
		CDnsManagerPresetPickerDialog dialog(selected, m_customPresets, this);
		dialog.setWindowModality(Qt::WindowModal);
		if (dialog.exec() != QDialog::Accepted)
			return;
		const QList<DnsManagerPreset> newCustom = dialog.customPresets();
		if (DnsManagerSerializePresets(newCustom) != DnsManagerSerializePresets(m_customPresets)) {
			m_customPresets = newCustom;
			m_presetsChanged = true;
		}
		const QStringList urls = dialog.selected();
		foreach (const QString& url, urls) AddServer(url);
	}

	void AddCustomServer()
	{
		CDnsManagerEndpointDialog dialog(QString(), this);
		dialog.setWindowModality(Qt::WindowModal);
		if (dialog.exec() == QDialog::Accepted) AddServer(dialog.url());
	}

	void EditServer()
	{
		QListWidgetItem* item = m_servers->currentItem();
		if (!item) return;
		CDnsManagerEndpointDialog dialog(item->text(), this);
		dialog.setWindowModality(Qt::WindowModal);
		if (dialog.exec() != QDialog::Accepted) return;
		const QString url = dialog.url();
		for (int i = 0; i < m_servers->count(); ++i)
			if (m_servers->item(i) != item && m_servers->item(i)->text().compare(url, Qt::CaseInsensitive) == 0) {
				QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), COptionsWindow::tr("This server is already in the line."));
				return;
			}
		item->setText(url);
	}

	void AddServer(const QString& url)
	{
		if (m_servers->count() >= 16) {
			QMessageBox::warning(this, COptionsWindow::tr("Sandboxie-Plus"), COptionsWindow::tr("A configuration line can contain at most 16 servers."));
			return;
		}
		for (int i = 0; i < m_servers->count(); ++i)
			if (m_servers->item(i)->text().compare(url, Qt::CaseInsensitive) == 0) return;
		m_servers->addItem(url);
	}

	void MoveServer(int direction)
	{
		const int index = m_servers->currentRow();
		const int target = index + direction;
		if (index < 0 || target < 0 || target >= m_servers->count()) return;
		QListWidgetItem* item = m_servers->takeItem(index);
		m_servers->insertItem(target, item);
		m_servers->setCurrentRow(target);
	}

	QString m_setting;
	bool m_ruleEnabled;
	QStringList m_domains;
	QStringList m_addresses;
	QList<DnsManagerPreset> m_customPresets;
	bool m_presetsChanged = false;
	QStringList m_unknownTags;
	QComboBox* m_program = NULL;
	QCheckBox* m_not = NULL;
	QWidget* m_selectorLabel = NULL;
	QStackedWidget* m_pages = NULL;
	QWidget* m_domainPage = NULL;
	QWidget* m_excludePage = NULL;
	QWidget* m_typePage = NULL;
	QWidget* m_boolPage = NULL;
	QWidget* m_rawPage = NULL;
	QWidget* m_msQuicPage = NULL;
	QWidget* m_rebindPage = NULL;
	QWidget* m_ipPage = NULL;
	QWidget* m_encryptedPage = NULL;
	QLineEdit* m_domain = NULL;
	QPlainTextEdit* m_filterIps = NULL;
	QComboBox* m_filterIpSuggestion = NULL;
	QComboBox* m_excludePattern = NULL;
	QComboBox* m_resolve = NULL;
	QLineEdit* m_typeDomain = NULL;
	QListWidget* m_typeAllowed = NULL;
	QListWidget* m_typeDenied = NULL;
	QLineEdit* m_typeCustomAllowed = NULL;
	QLineEdit* m_typeCustomDenied = NULL;
	QComboBox* m_bool = NULL;
	QComboBox* m_rawEnabled = NULL;
	QPlainTextEdit* m_rawPorts = NULL;
	QComboBox* m_msQuicEnabled = NULL;
	QComboBox* m_msQuicMode = NULL;
	QComboBox* m_rebindEnabled = NULL;
	QComboBox* m_rebindDomain = NULL;
	QComboBox* m_ipEnabled = NULL;
	QLineEdit* m_ipAddress = NULL;
	QLineEdit* m_ipDomain = NULL;
	QListWidget* m_servers = NULL;
	int m_requiredSelectorPriority = -1;
};

class CDnsManagerDialog : public QDialog
{
public:
	CDnsManagerDialog(CBoxAPI* api, const QString& initialSource,
		std::function<bool()> hasPendingChanges, std::function<void()> refreshMain)
		: QDialog(Q_NULLPTR), m_api(api), m_hasPendingChanges(hasPendingChanges), m_refreshMain(refreshMain)
	{
		setWindowTitle(COptionsWindow::tr("DNS Configuration Manager"));
		setWindowFlags(Qt::Window | Qt::WindowTitleHint | Qt::WindowSystemMenuHint
			| Qt::WindowMinimizeButtonHint | Qt::WindowMaximizeButtonHint
			| Qt::WindowCloseButtonHint);
#ifdef Q_OS_WIN
		HWND window = (HWND)winId();
		LONG_PTR extendedStyle = GetWindowLongPtr(window, GWL_EXSTYLE);
		extendedStyle = (extendedStyle | WS_EX_APPWINDOW) & ~WS_EX_TOOLWINDOW;
		SetWindowLongPtr(window, GWL_EXSTYLE, extendedStyle);
		SetWindowPos(window, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE
			| SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
#endif
		setModal(false);
		setWindowModality(Qt::NonModal);
		setMinimumSize(1160, 650);
		resize(1540, 900);
		m_sources = DnsManagerBuildSources(api, initialSource);
		m_customPresets = DnsManagerParsePresets(theConf->GetStringList(kDnsManagerPresetKey));
		m_originalPresets = DnsManagerSerializePresets(m_customPresets);

		QVBoxLayout* layout = new QVBoxLayout(this);
		QLabel* info = new QLabel(COptionsWindow::tr("Configure DNS settings across global settings, boxes, and templates. Ordinary rules are parked under their Disabled-suffix setting when disabled. Read-only DNS rebind defaults and encrypted-DNS exclusions instead use active box overrides; enabling them removes the matching override. Enabling FilterMsQuic adds installed MsQuic DLLs to matching InjectDll settings. DnsTrace uses a source-level y/n value; Block DNS toggles BlockDNS template membership."), this);
		info->setWordWrap(true);
		layout->addWidget(info);
		if (!g_CertInfo.opt_net) {
			QLabel* certInfo = new QLabel(COptionsWindow::tr("Network interception features require a valid Network Interception certificate. Saved settings remain visible but may not be enforced."), this);
			certInfo->setWordWrap(true);
			certInfo->setStyleSheet("color: #a06000;");
			layout->addWidget(certInfo);
		}

		QHBoxLayout* filters = new QHBoxLayout();
		m_sourceFilter = new QComboBox(this);
		m_sourceFilter->setEditable(true);
		m_sourceFilter->setInsertPolicy(QComboBox::NoInsert);
		m_sourceFilter->lineEdit()->setPlaceholderText(COptionsWindow::tr("Search sources"));
		m_sourceFilter->lineEdit()->setClearButtonEnabled(true);
		if (m_sourceFilter->completer()) {
			m_sourceFilter->completer()->setCaseSensitivity(Qt::CaseInsensitive);
			m_sourceFilter->completer()->setFilterMode(Qt::MatchContains);
		}
		m_sourceFilter->addItem(COptionsWindow::tr("All sources"), -1);
		for (int i = 0; i < m_sources.size(); ++i)
			m_sourceFilter->addItem(m_sources[i].label, i);
		filters->addWidget(new QLabel(COptionsWindow::tr("Source:"), this));
		filters->addWidget(m_sourceFilter, 2);
		m_categoryFilter = new QComboBox(this);
		m_categoryFilter->addItem(COptionsWindow::tr("All DNS settings"), "");
		m_categoryFilter->addItem(COptionsWindow::tr("Domain rules"), COptionsWindow::tr("Domain rules"));
		m_categoryFilter->addItem(COptionsWindow::tr("DNS record types"), COptionsWindow::tr("DNS record types"));
		m_categoryFilter->addItem(COptionsWindow::tr("DNS behavior"), COptionsWindow::tr("DNS behavior"));
		m_categoryFilter->addItem(COptionsWindow::tr("Logging"), COptionsWindow::tr("Logging"));
		m_categoryFilter->addItem(COptionsWindow::tr("Rebind and IP rules"), COptionsWindow::tr("Rebind and IP rules"));
		m_categoryFilter->addItem(COptionsWindow::tr("Encrypted DNS"), COptionsWindow::tr("Encrypted DNS"));
		filters->addWidget(m_categoryFilter, 1);
		m_search = new QLineEdit(this);
		m_search->setPlaceholderText(COptionsWindow::tr("Search domains, settings, programs, modes, or sources"));
		m_search->setClearButtonEnabled(true);
		m_search->installEventFilter(this);
		filters->addWidget(m_search, 2);
		QPushButton* refresh = new QPushButton(COptionsWindow::tr("Refresh"), this);
		filters->addWidget(refresh);
		QToolButton* options = new QToolButton(this);
		options->setIcon(CSandMan::GetIcon("List"));
		options->setText(COptionsWindow::tr("Options"));
		options->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
		options->setCheckable(true);
		options->setAutoRaise(true);
		options->setToolTip(COptionsWindow::tr("Show or hide DNS Manager view options."));
		filters->addWidget(options);
		layout->addLayout(filters);

		QWidget* optionsWidget = new QWidget(this);
		QHBoxLayout* optionsLayout = new QHBoxLayout(optionsWidget);
		optionsLayout->setContentsMargins(0, 0, 0, 0);
		m_showGlobal = new QCheckBox(COptionsWindow::tr("Global"), this);
		m_showGlobal->setChecked(!theConf || theConf->GetBool(kDnsManagerShowGlobalKey, true));
		m_showGlobal->setToolTip(COptionsWindow::tr("Show settings from Global Settings. When viewing a box, include global settings alongside it."));
		optionsLayout->addWidget(m_showGlobal);
		m_showTemplates = new QCheckBox(COptionsWindow::tr("Template"), this);
		m_showTemplates->setChecked(!theConf || theConf->GetBool(kDnsManagerShowTemplatesKey, true));
		m_showTemplates->setToolTip(COptionsWindow::tr("Show template source rows from DNS-related templates assigned in Global Settings or the selected box. Inherited copies are controlled separately by Defaults."));
		optionsLayout->addWidget(m_showTemplates);
		QFrame* separator = new QFrame(optionsWidget);
		separator->setFrameShape(QFrame::VLine);
		separator->setFrameShadow(QFrame::Sunken);
		optionsLayout->addWidget(separator);
		m_showDisabled = new QCheckBox(COptionsWindow::tr("Disabled"), this);
		m_showDisabled->setChecked(!theConf || theConf->GetBool(kDnsManagerShowDisabledKey, true));
		m_showDisabled->setToolTip(COptionsWindow::tr("Include rules stored under Disabled-suffix settings. Inherited and read-only rules use separate options."));
		optionsLayout->addWidget(m_showDisabled);
		m_showReadOnly = new QCheckBox(COptionsWindow::tr("Read-only"), this);
		m_showReadOnly->setChecked(!theConf || theConf->GetBool(kDnsManagerShowReadOnlyKey, true));
		m_showReadOnly->setToolTip(COptionsWindow::tr("Show read-only template rows, inherited DNS rebind defaults, and built-in encrypted-DNS exclusions. Built-in exclusions are listed even before encrypted DNS is configured; they apply when encrypted DNS is active. Use a box source to override supported rules."));
		optionsLayout->addWidget(m_showReadOnly);
		m_showDefaults = new QCheckBox(COptionsWindow::tr("Defaults"), this);
		m_showDefaults->setChecked(theConf && theConf->GetBool(kDnsManagerShowDefaultsKey, false));
		m_showDefaults->setToolTip(COptionsWindow::tr("Show values inherited from assigned templates, independently of the Template source filter. Double-click an inherited value to override it at this source."));
		optionsLayout->addWidget(m_showDefaults);
		m_warningsOnly = new QCheckBox(COptionsWindow::tr("Warnings only"), this);
		m_warningsOnly->setToolTip(COptionsWindow::tr("Show enabled DNS rules with warnings. Select a sandbox to check its global and assigned template rules together. Warnings compare matching selectors and patterns and do not prevent saving."));
		optionsLayout->addWidget(m_warningsOnly);
		connect(m_warningsOnly, &QCheckBox::toggled, this, [this]() { RefreshTree(); });
		optionsLayout->addStretch();
		const bool optionsExpanded = !theConf
			|| theConf->GetBool(kDnsManagerOptionsExpandedKey, true);
		options->setChecked(optionsExpanded);
		optionsWidget->setVisible(optionsExpanded);
		layout->addWidget(optionsWidget);

		m_tree = new QTreeWidget(this);
		m_tree->setColumnCount(kDnsManagerColumnCount);
		m_tree->setHeaderLabels(QStringList() << COptionsWindow::tr("Enabled")
			<< COptionsWindow::tr("Setting") << COptionsWindow::tr("Program")
			<< COptionsWindow::tr("Domain / match") << COptionsWindow::tr("Options / servers")
			<< COptionsWindow::tr("Mode")
			<< COptionsWindow::tr("Source"));
		m_tree->setRootIsDecorated(false);
		m_tree->setSelectionMode(QAbstractItemView::ExtendedSelection);
		m_tree->setUniformRowHeights(true);
		m_tree->header()->setSectionsClickable(true);
		layout->addWidget(m_tree, 1);
		QHBoxLayout* countLayout = new QHBoxLayout();
		m_ruleCount = new QLabel(this);
		m_ruleCount->setTextInteractionFlags(Qt::TextSelectableByMouse);
		m_ruleCount->setToolTip(COptionsWindow::tr("Total, read-only, and disabled counts cover the selected source scope before search, category, disabled, read-only, and default-value filters. Shown counts the rows currently displayed."));
		countLayout->addWidget(m_ruleCount);
		countLayout->addStretch();
		layout->addLayout(countLayout);

		QHBoxLayout* actions = new QHBoxLayout();
		m_addSetting = new QComboBox(this);
		foreach (const QString& setting, kDnsManagerSettings)
			m_addSetting->addItem(setting, setting);
		m_addSetting->addItem(COptionsWindow::tr("Block DNS (UDP/53)"), "BlockDNS");
		QPushButton* add = new QPushButton(COptionsWindow::tr("Add setting..."), this);
		QPushButton* edit = new QPushButton(COptionsWindow::tr("Edit..."), this);
		QPushButton* remove = new QPushButton(COptionsWindow::tr("Remove"), this);
		QPushButton* presets = new QPushButton(COptionsWindow::tr("Manage DNS presets..."), this);
		QPushButton* revert = new QPushButton(COptionsWindow::tr("Revert"), this);
		m_apply = new QPushButton(COptionsWindow::tr("Apply"), this);
		QPushButton* ok = new QPushButton(COptionsWindow::tr("OK"), this);
		QPushButton* cancel = new QPushButton(COptionsWindow::tr("Cancel"), this);
		QPushButton* close = new QPushButton(COptionsWindow::tr("Close"), this);
		ok->setDefault(true);
		ok->setToolTip(COptionsWindow::tr("Apply DNS changes and close the manager."));
		cancel->setToolTip(COptionsWindow::tr("Discard unapplied DNS changes and keep the manager open."));
		m_apply->setToolTip(COptionsWindow::tr("Apply DNS changes and keep the manager open."));
		close->setToolTip(COptionsWindow::tr("Close the manager and discard unapplied DNS changes."));
		actions->addWidget(m_addSetting);
		actions->addWidget(add);
		actions->addWidget(edit);
		actions->addWidget(remove);
		actions->addWidget(revert);
		actions->addWidget(presets);
		actions->addStretch();
		actions->addWidget(ok);
		actions->addWidget(cancel);
		actions->addWidget(m_apply);
		actions->addWidget(close);
		layout->addLayout(actions);

		connect(add, &QPushButton::clicked, this, [this]() { AddRule(); });
		connect(edit, &QPushButton::clicked, this, [this]() { EditRule(); });
		connect(remove, &QPushButton::clicked, this, [this]() { RemoveRules(); });
		connect(presets, &QPushButton::clicked, this, [this]() { ManagePresets(); });
		connect(revert, &QPushButton::clicked, this, [this]() { RevertChanges(); });
		connect(m_apply, &QPushButton::clicked, this, [this]() { ApplyChanges(); });
		connect(ok, &QPushButton::clicked, this, [this]() { accept(); });
		connect(cancel, &QPushButton::clicked, this, [this]() { CancelChanges(); });
		connect(close, &QPushButton::clicked, this, [this]() { reject(); });
		connect(refresh, &QPushButton::clicked, this, [this]() { RefreshSources(); });
		connect(options, &QToolButton::toggled, this, [optionsWidget](bool expanded) {
			if (theConf) theConf->SetValue(kDnsManagerOptionsExpandedKey, expanded);
			optionsWidget->setVisible(expanded);
		});
		connect(m_sourceFilter, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged),
			this, [this](int) { RefreshTree(); UpdateButtons(); });
		connect(m_sourceFilter->lineEdit(), &QLineEdit::textEdited, this,
			[this](const QString&) { RefreshTree(); UpdateButtons(); });
		connect(m_categoryFilter, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged),
			this, [this](int) { RefreshTree(); });
		m_searchTimer.setSingleShot(true);
		connect(&m_searchTimer, &QTimer::timeout, this, [this]() { RefreshTree(); });
		connect(m_search, &QLineEdit::textChanged, this, [this](const QString& text) {
			if (text.isEmpty()) RefreshTree();
			else m_searchTimer.start(200);
		});
		connect(m_showDisabled, &QCheckBox::toggled, this, [this](bool checked) {
			if (theConf) theConf->SetValue(kDnsManagerShowDisabledKey, checked);
			RefreshTree();
		});
		connect(m_showGlobal, &QCheckBox::toggled, this, [this](bool checked) {
			if (theConf) theConf->SetValue(kDnsManagerShowGlobalKey, checked);
			RefreshTree();
		});
		connect(m_showTemplates, &QCheckBox::toggled, this, [this](bool checked) {
			if (theConf) theConf->SetValue(kDnsManagerShowTemplatesKey, checked);
			RefreshTree();
		});
		connect(m_showReadOnly, &QCheckBox::toggled, this, [this](bool checked) {
			if (theConf) theConf->SetValue(kDnsManagerShowReadOnlyKey, checked);
			RefreshTree();
		});
		connect(m_showDefaults, &QCheckBox::toggled, this, [this](bool checked) {
			if (theConf) theConf->SetValue(kDnsManagerShowDefaultsKey, checked);
			RefreshTree();
		});
		connect(m_tree, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int column) { OnItemChanged(item, column); });
		m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
		connect(m_tree, &QTreeWidget::itemDoubleClicked, this,
			[this](QTreeWidgetItem* item, int column) {
				if (column == kDnsManagerSourceColumn)
					OpenSource(item);
				else
					EditRule(item);
			});
		connect(m_tree, &QTreeWidget::customContextMenuRequested, this,
			[this](const QPoint& pos) { ShowContextMenu(pos); });

		QAction* resizeColumns = new QAction(COptionsWindow::tr("Resize All Columns to Contents"), this);
		resizeColumns->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift++")));
		resizeColumns->setShortcutContext(Qt::WidgetWithChildrenShortcut);
		addAction(resizeColumns);
		connect(resizeColumns, &QAction::triggered, this, [this]() {
			ResizeAllColumnsToContents();
		});

		LoadRules();
		const int initialIndex = FindSource(initialSource);
		m_sourceFilter->setCurrentIndex(initialIndex + 1);
		const bool restoredColumns = m_tree->header()->restoreState(theConf->GetBlob(kDnsManagerColumnsKey));
		m_tree->setSortingEnabled(true);
		if (!restoredColumns)
			m_tree->sortByColumn(kDnsManagerSourceColumn, Qt::AscendingOrder);
		restoreGeometry(theConf->GetBlob(kDnsManagerGeometryKey));
		RefreshTree();
		ResizeAllColumnsToContents();
		UpdateButtons();
	}

	void SetCallbacks(std::function<bool()> hasPendingChanges, std::function<void()> refreshMain)
	{
		m_hasPendingChanges = hasPendingChanges;
		m_refreshMain = refreshMain;
	}

	void ShowForSource(const QString& sourceKey)
	{
		const int source = FindSource(sourceKey);
		if (source >= 0)
			m_sourceFilter->setCurrentIndex(source + 1);
		else
			RefreshSources(sourceKey);
		if (windowState() & Qt::WindowMinimized)
			setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
		show();
		raise();
		activateWindow();
	}

protected:
	bool eventFilter(QObject* object, QEvent* event) override
	{
		if (object == m_search && event->type() == QEvent::KeyPress) {
			QKeyEvent* keyEvent = static_cast<QKeyEvent*>(event);
			if (keyEvent->key() == Qt::Key_Escape) {
				if (!m_search->text().isEmpty())
					m_search->clear();
				else
					reject();
				return true;
			}
		}
		return QDialog::eventFilter(object, event);
	}

	void closeEvent(QCloseEvent* event) override
	{
		if (HasUserChanges() && QMessageBox::question(this, COptionsWindow::tr("DNS Configuration Manager"),
			COptionsWindow::tr("Discard changes that have not been applied?"), QMessageBox::Yes | QMessageBox::No,
			QMessageBox::No) != QMessageBox::Yes) {
			event->ignore();
			return;
		}
		theConf->SetBlob(kDnsManagerGeometryKey, saveGeometry());
		theConf->SetBlob(kDnsManagerColumnsKey, m_tree->header()->saveState());
		QDialog::closeEvent(event);
	}

public slots:
	void accept() override
	{
		if (ApplyChanges())
			QDialog::accept();
	}

	void reject() override
	{
		if (HasUserChanges() && QMessageBox::question(this, COptionsWindow::tr("DNS Configuration Manager"),
			COptionsWindow::tr("Discard changes that have not been applied?"), QMessageBox::Yes | QMessageBox::No,
			QMessageBox::No) != QMessageBox::Yes)
			return;
		QDialog::reject();
	}

private:
	int FindSource(const QString& key) const
	{
		for (int i = 0; i < m_sources.size(); ++i)
			if (m_sources[i].key.compare(key, Qt::CaseInsensitive) == 0) return i;
		return -1;
	}

	bool IsTemplateAssignedTo(int targetSource, int templateSource) const
	{
		if (targetSource < 0 || targetSource >= m_sources.size()
			|| templateSource < 0 || templateSource >= m_sources.size()
			|| !m_sources[templateSource].key.startsWith("template:")
			|| (m_sources[targetSource].key != "global"
				&& !m_sources[targetSource].key.startsWith("box:")))
			return false;
		QMap<QString, QString> assignedTemplates;
		CSbieIni::CollectTemplateNames(m_sources[targetSource].ini, assignedTemplates);
		if (m_sources[targetSource].key.startsWith("box:")) {
			const int globalSource = FindSource("global");
			if (globalSource >= 0)
				CSbieIni::CollectTemplateNames(m_sources[globalSource].ini, assignedTemplates);
		}
		return assignedTemplates.contains(
			m_sources[templateSource].key.mid(QString("template:").size()).toLower());
	}

	void OpenSource(QTreeWidgetItem* item)
	{
		if (!item || !m_api || !theGUI)
			return;
		const int ruleIndex = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
		if (ruleIndex < 0 || ruleIndex >= m_rules.size())
			return;
		const int sourceIndex = m_rules[ruleIndex].source;
		if (sourceIndex < 0 || sourceIndex >= m_sources.size())
			return;

		const DnsManagerSource& source = m_sources[sourceIndex];
		const QString tab = m_rules[ruleIndex].setting == "NetworkDnsFilter" ? "DNS" : "Edit";
		if (source.key == "global") {
			theGUI->OpenSettings("Edit");
			return;
		}
		if (source.key.startsWith("box:")) {
			CSandBoxPtr box = m_api->GetBoxByName(source.ini->GetName());
			if (!box.isNull() && theGUI->GetBoxView()) {
				theGUI->GetBoxView()->ShowOptions(box);
				QSharedPointer<CSandBoxPlus> boxPlus = box.objectCast<CSandBoxPlus>();
				if (!boxPlus.isNull() && boxPlus->m_pOptionsWnd)
					boxPlus->m_pOptionsWnd->showTab(tab);
			}
			return;
		}

		COptionsWindow* options = new COptionsWindow(source.ini, source.label, this);
		options->setAttribute(Qt::WA_DeleteOnClose);
		options->showTab(tab);
	}

	void SelectSourceFromItem(QTreeWidgetItem* item)
	{
		if (!item)
			return;
		const int ruleIndex = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
		if (ruleIndex < 0 || ruleIndex >= m_rules.size())
			return;
		const int sourceIndex = m_rules[ruleIndex].source;
		if (sourceIndex < 0 || sourceIndex >= m_sources.size())
			return;
		m_sourceFilter->setCurrentIndex(sourceIndex + 1);
		m_sourceFilter->setFocus(Qt::OtherFocusReason);
	}

	void SetSelectedEnabled(bool enabled)
	{
		QSet<int> selectedRules;
		foreach (QTreeWidgetItem* item, m_tree->selectedItems()) {
			const int ruleIndex = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
			if (ruleIndex >= 0 && ruleIndex < m_rules.size())
				selectedRules.insert(ruleIndex);
		}
		bool changed = false;
		foreach (int ruleIndex, selectedRules) {
			DnsManagerRule& rule = m_rules[ruleIndex];
			if (m_sources[rule.source].writable && !rule.inherited && !rule.overrideBackup
				&& !rule.readOnlyOverride
				&& rule.enabled != enabled) {
				rule.enabled = enabled;
				changed = true;
			}
		}
		if (changed) {
			m_readOnlyStateDirty = true;
			RefreshTree();
		}
		m_tree->setFocus(Qt::OtherFocusReason);
	}

	void ShowContextMenu(const QPoint& pos)
	{
		QTreeWidgetItem* item = m_tree->itemAt(pos);
		if (!item)
			return;
		if (!item->isSelected()) {
			m_tree->clearSelection();
			item->setSelected(true);
		}
		m_tree->setCurrentItem(item);
		const int column = m_tree->columnAt(pos.x());
		const int ruleIndex = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
		QMenu menu(this);
		connect(m_tree->model(), &QAbstractItemModel::modelAboutToBeReset, &menu, &QMenu::close);
		QAction* copyValue = menu.addAction(COptionsWindow::tr("Copy Value"));
		copyValue->setEnabled(column >= 0 && !item->text(column).isEmpty());
		connect(copyValue, &QAction::triggered, this, [item, column]() {
			QApplication::clipboard()->setText(item->text(column));
		});
		QAction* useInSearch = menu.addAction(COptionsWindow::tr("Use in search"));
		useInSearch->setEnabled(column >= 0 && !item->text(column).isEmpty());
		connect(useInSearch, &QAction::triggered, this, [this, item, column]() {
			m_search->setText(item->text(column));
			m_search->setFocus(Qt::OtherFocusReason);
		});
		menu.addSeparator();
		if (column == kDnsManagerSourceColumn) {
			QAction* selectSource = menu.addAction(COptionsWindow::tr("Select as source"));
			connect(selectSource, &QAction::triggered, this,
				[this, item]() { SelectSourceFromItem(item); });
		}
		if (ruleIndex >= 0 && ruleIndex < m_rules.size() && m_rules[ruleIndex].defaultValue) {
			QAction* editDefault = menu.addAction(COptionsWindow::tr("Edit inherited value in this source"));
			connect(editDefault, &QAction::triggered, this, [this, item]() { EditRule(item); });
		}
		else if (ruleIndex >= 0 && ruleIndex < m_rules.size()
			&& IsToggleableReadOnlyRule(m_rules[ruleIndex])) {
			const DnsManagerRule& rule = m_rules[ruleIndex];
			QString actionText;
			if (rule.implicitExclude)
				actionText = rule.enabled ? COptionsWindow::tr("Use encrypted DNS for this rule")
					: COptionsWindow::tr("Restore the system DNS default");
			else
				actionText = rule.enabled ? COptionsWindow::tr("Disable rebind protection for this rule")
					: COptionsWindow::tr("Enable rebind protection for this rule");
			QAction* toggle = menu.addAction(actionText);
			const bool enable = !rule.enabled;
			connect(toggle, &QAction::triggered, this,
				[this, ruleIndex, enable]() { SetInheritedRuleEnabled(ruleIndex, enable); });
		}
		else {
			if (ruleIndex >= 0 && ruleIndex < m_rules.size()
				&& CanOverrideRule(m_rules[ruleIndex])) {
				QAction* overrideRule = menu.addAction(COptionsWindow::tr("Override"));
				connect(overrideRule, &QAction::triggered, this,
					[this, ruleIndex]() { OverrideRule(ruleIndex); });
			}
			if (column == kDnsManagerSettingColumn) {
				bool hasWritable = false;
				foreach (QTreeWidgetItem* selected, m_tree->selectedItems()) {
					const int ruleIndex = selected->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
					if (ruleIndex >= 0 && ruleIndex < m_rules.size()
						&& m_sources[m_rules[ruleIndex].source].writable
						&& !m_rules[ruleIndex].inherited && !m_rules[ruleIndex].overrideBackup
						&& !m_rules[ruleIndex].readOnlyOverride) {
						hasWritable = true;
						break;
					}
				}
				QAction* enable = menu.addAction(COptionsWindow::tr("Enable"));
				QAction* disable = menu.addAction(COptionsWindow::tr("Disable"));
				enable->setEnabled(hasWritable);
				disable->setEnabled(hasWritable);
				connect(enable, &QAction::triggered, this, [this]() { SetSelectedEnabled(true); });
				connect(disable, &QAction::triggered, this, [this]() { SetSelectedEnabled(false); });
			}
		}
		if (!menu.isEmpty())
			menu.exec(m_tree->viewport()->mapToGlobal(pos));
	}

	void LoadRules()
	{
		++m_rulesGeneration;
		m_rules.clear();
		m_snapshots.clear();
		m_snapshots.resize(m_sources.size());
		QSet<QString> groups;
		QSet<QString> programs;
		for (int sourceIndex = 0; sourceIndex < m_sources.size(); ++sourceIndex) {
			const DnsManagerSource& source = m_sources[sourceIndex];
			QMap<QString, QStringList>& snapshot = m_snapshots[sourceIndex];
			const bool withTemplates = source.key == "builtin:dnsrebindprotection"
				|| (source.key.startsWith("template:") && !source.writable);
			foreach (const QString& setting, kDnsManagerSettings) {
				const QStringList active = source.ini->GetTextList(setting, withTemplates);
				const QStringList parked = source.ini->GetTextList(setting + "Disabled", withTemplates);
				snapshot.insert(setting, active);
				snapshot.insert(setting + "Disabled", parked);
				for (int i = 0; i < active.size(); ++i) {
					DnsManagerRule rule;
					rule.source = sourceIndex;
					rule.setting = setting;
					rule.value = active[i];
					rule.enabled = true;
					rule.enabledOrder = i;
					rule.disabledOrder = parked.size() + i;
					m_rules.append(rule);
				}
				for (int i = 0; i < parked.size(); ++i) {
					DnsManagerRule rule;
					rule.source = sourceIndex;
					rule.setting = setting;
					rule.value = parked[i];
					rule.enabled = false;
					rule.enabledOrder = active.size() + i;
					rule.disabledOrder = i;
					m_rules.append(rule);
				}
				foreach (const QString& value, active + parked) {
					QString program, unused;
					DnsManagerSplitProcess(value, program, unused);
					if (program.startsWith('!')) program.remove(0, 1);
					if (!program.isEmpty() && program != "*" && !program.startsWith('<')) programs.insert(program);
				}
			}
			foreach (const QString& injectSetting, kDnsManagerInjectSettings)
				snapshot.insert(injectSetting, source.ini->GetTextList(injectSetting, withTemplates));
			const QStringList templateList = source.ini->GetTextList("Template", withTemplates);
			snapshot.insert("Template", templateList);
			if (source.key != "builtin:dnsrebindprotection"
				&& DnsManagerContainsTemplate(templateList, "BlockDNS")) {
				DnsManagerRule block;
				block.source = sourceIndex;
				block.setting = "BlockDNS";
				block.value = "BlockDNS";
				block.enabled = DnsManagerContainsTemplate(templateList, "BlockDNS");
				block.blockDns = true;
				block.enabledOrder = 0;
				block.disabledOrder = 0;
				m_rules.append(block);
			}

			foreach (const QString& groupLine, source.ini->GetTextList("ProcessGroup", true)) {
				const int comma = groupLine.indexOf(',');
				if (comma <= 0) continue;
				QString group = groupLine.left(comma).trimmed();
				if (!group.startsWith('<')) group = "<" + group + ">";
				groups.insert(group);
			}
		}
		m_groups = groups.values();
		m_programs = programs.values();
		MarkOverrideBackups();
		AddTemplateDefaults();
		BuildSuggestions();
		AddInheritedRules();
		m_originalPresets = DnsManagerSerializePresets(m_customPresets);
	}

	void AddTemplateDefaults()
	{
		const int globalSource = FindSource("global");
		QVector<DnsManagerRule> defaults;
		for (int target = 0; target < m_sources.size(); ++target) {
			m_sources[target].assignedTemplates.clear();
			if (m_sources[target].key != "global" && !m_sources[target].key.startsWith("box:"))
				continue;
			QMap<QString, QString> assignedTemplates;
			CSbieIni::CollectTemplateNames(m_sources[target].ini, assignedTemplates);
			if (m_sources[target].key.startsWith("box:") && globalSource >= 0)
				CSbieIni::CollectTemplateNames(m_sources[globalSource].ini, assignedTemplates);
			for (int templateSource = 0; templateSource < m_sources.size(); ++templateSource) {
				const DnsManagerSource& templateInfo = m_sources[templateSource];
				if (!templateInfo.key.startsWith("template:"))
					continue;
				const QString templateName = templateInfo.key.mid(QString("template:").size());
				if (!assignedTemplates.contains(templateName.toLower()))
					continue;
				m_sources[target].assignedTemplates.append(templateSource);
				for (int settingIndex = 0; settingIndex < kDnsManagerSettings.size(); ++settingIndex) {
					const QString setting = kDnsManagerSettings[settingIndex];
					const QStringList active = templateInfo.ini->GetTextList(setting, !templateInfo.writable);
					const QStringList disabled = templateInfo.ini->GetTextList(setting + "Disabled", !templateInfo.writable);
					for (int i = 0; i < active.size(); ++i) {
						DnsManagerRule rule;
						rule.source = target;
						rule.setting = setting;
						rule.value = active[i];
						rule.inherited = true;
						rule.defaultValue = true;
						rule.inheritedFrom = templateInfo.label;
						rule.enabledOrder = i;
						rule.disabledOrder = disabled.size() + i;
						defaults.append(rule);
					}
					for (int i = 0; i < disabled.size(); ++i) {
						DnsManagerRule rule;
						rule.source = target;
						rule.setting = setting;
						rule.value = disabled[i];
						rule.enabled = false;
						rule.inherited = true;
						rule.defaultValue = true;
						rule.inheritedFrom = templateInfo.label;
						rule.enabledOrder = active.size() + i;
						rule.disabledOrder = i;
						defaults.append(rule);
					}
				}
			}
		}
		for (int i = 0; i < defaults.size(); ++i)
			m_rules.append(defaults[i]);
	}

	void MarkOverrideBackups()
	{
		for (int i = 0; i < m_rules.size(); ++i) {
			DnsManagerRule& parked = m_rules[i];
			if (parked.enabled || (parked.setting != "FilterDnsIP"
				&& parked.setting != "NetworkDnsFilterExclude"))
				continue;
			QString parkedProgram, parkedValue;
			DnsManagerSplitProcess(parked.value, parkedProgram, parkedValue);
			const QStringList parkedParts = parkedValue.split(';', Qt::KeepEmptyParts);
			if (parkedParts.isEmpty())
				continue;
			for (int j = 0; j < m_rules.size(); ++j) {
				const DnsManagerRule& active = m_rules[j];
				if (!active.enabled || active.source != parked.source || active.setting != parked.setting)
					continue;
				QString activeProgram, activeValue;
				DnsManagerSplitProcess(active.value, activeProgram, activeValue);
				const bool sameProgram = parkedProgram.compare(activeProgram, Qt::CaseInsensitive) == 0;
				const bool defaultProgramOverride = parkedProgram.isEmpty()
					&& (activeProgram.isEmpty() || activeProgram == "*");
				if (!sameProgram && !defaultProgramOverride)
					continue;
				const QStringList activeParts = activeValue.split(';', Qt::KeepEmptyParts);
				if (activeParts.isEmpty())
					continue;
				bool matches = false;
				if (parked.setting == "FilterDnsIP") {
					QStringList parkedTags = parkedParts;
					QStringList activeTags = activeParts;
					const QString parkedAction = parkedTags.takeFirst().trimmed();
					const QString activeAction = activeTags.takeFirst().trimmed();
					matches = parkedAction.compare("y", Qt::CaseInsensitive) == 0
						&& activeAction.compare("n", Qt::CaseInsensitive) == 0
						&& DnsManagerGetTag(parkedTags, "Address").compare(
							DnsManagerGetTag(activeTags, "Address"), Qt::CaseInsensitive) == 0
						&& DnsManagerGetTag(parkedTags, "Domain").compare(
							DnsManagerGetTag(activeTags, "Domain"), Qt::CaseInsensitive) == 0;
				}
				else {
					const QString parkedToken = parkedParts.first().trimmed();
					const QString activeToken = activeParts.first().trimmed();
					QStringList parkedTags = parkedParts;
					QStringList activeTags = activeParts;
					parkedTags.removeFirst();
					activeTags.removeFirst();
					matches = parkedToken.compare(activeToken, Qt::CaseInsensitive) == 0
						&& DnsManagerGetTag(parkedTags, "Resolve").compare("sys", Qt::CaseInsensitive) == 0
						&& DnsManagerGetTag(activeTags, "Resolve").compare("enc", Qt::CaseInsensitive) == 0;
				}
				if (matches) {
					parked.overrideBackup = true;
					break;
				}
			}
		}
	}

	void BuildSuggestions()
	{
		m_domains.clear();
		m_addresses.clear();
		for (int i = 0; i < m_rules.size(); ++i) {
			const DnsManagerRule& rule = m_rules[i];
			if (rule.inherited || rule.blockDns)
				continue;
			QString program, value;
			DnsManagerSplitProcess(rule.value, program, value);
			Q_UNUSED(program);
			auto addUnique = [](QStringList& values, const QString& candidate) {
				const QString trimmed = candidate.trimmed();
				if (trimmed.isEmpty())
					return;
				foreach (const QString& existing, values)
					if (existing.compare(trimmed, Qt::CaseInsensitive) == 0) return;
				values.append(trimmed);
			};
			if (rule.setting == "NetworkDnsFilter") {
				const int colon = value.indexOf(':');
				addUnique(m_domains, colon < 0 ? value : value.left(colon));
				if (colon >= 0)
					foreach (const QString& address, value.mid(colon + 1).split(';', Qt::SkipEmptyParts))
						addUnique(m_addresses, address);
			}
			else {
				const QStringList parts = value.split(';', Qt::KeepEmptyParts);
				if (rule.setting == "NetworkDnsFilterType" || rule.setting == "NetworkDnsFilterExclude")
					addUnique(m_domains, parts.isEmpty() ? QString() : parts.first());
				QStringList tags = parts;
				if (!tags.isEmpty()) tags.removeFirst();
				const QString domain = DnsManagerGetTag(tags, "Domain");
				const QString address = DnsManagerGetTag(tags, "Address");
				addUnique(m_domains, domain);
				addUnique(m_addresses, address);
			}
		}
	}

	void AddInheritedRules()
	{
		QVector<DnsManagerRule> defaults;
		int builtinSource = -1;
		for (int i = 0; i < m_sources.size(); ++i)
			if (m_sources[i].key == "builtin:dnsrebindprotection") builtinSource = i;

		QStringList tokens;
		tokens << "@nodot@" << "@ip@" << "@pip@" << "@lrdns@";
		for (int boxSource = 0; boxSource < m_sources.size(); ++boxSource) {
			if (!m_sources[boxSource].key.startsWith("box:"))
				continue;
			if (builtinSource >= 0) {
				for (int i = 0; i < m_rules.size(); ++i) {
					const DnsManagerRule& inherited = m_rules[i];
					if (inherited.source != builtinSource || inherited.setting != "FilterDnsIP"
						|| !inherited.enabled)
						continue;
					QString program, value;
					DnsManagerSplitProcess(inherited.value, program, value);
					Q_UNUSED(program);
					QStringList parts = value.split(';', Qt::KeepEmptyParts);
					if (parts.isEmpty() || parts.first().trimmed().compare("y", Qt::CaseInsensitive) != 0)
						continue;
					DnsManagerRule rule = inherited;
					rule.source = boxSource;
					rule.inherited = true;
					rule.inheritedFrom = "TemplateDnsRebindProtection";
					rule.enabled = true;
					rule.enabledOrder = defaults.size();
					defaults.append(rule);
				}
			}

			for (int tokenIndex = 0; tokenIndex < tokens.size(); ++tokenIndex) {
				const QString token = tokens[tokenIndex];
				DnsManagerRule rule;
				rule.source = boxSource;
				rule.setting = "NetworkDnsFilterExclude";
				rule.value = token + ";Resolve=sys";
				rule.inherited = true;
				rule.implicitExclude = true;
				rule.inheritedFrom = COptionsWindow::tr("encrypted DNS defaults");
				rule.enabledOrder = tokenIndex;
				defaults.append(rule);
			}
		}
		for (int i = 0; i < defaults.size(); ++i)
			m_rules.append(defaults[i]);
		RefreshReadOnlyOverrideStates();
	}

	bool IsReadOnlyDnsRule(const DnsManagerRule& rule) const
	{
		return rule.inherited && !rule.defaultValue && rule.source >= 0
			&& rule.source < m_sources.size() && m_sources[rule.source].key.startsWith("box:")
			&& (rule.implicitExclude || (rule.setting == "FilterDnsIP"
				&& rule.inheritedFrom == "TemplateDnsRebindProtection"));
	}

	bool IsToggleableReadOnlyRule(const DnsManagerRule& rule) const
	{
		return IsReadOnlyDnsRule(rule) && m_sources[rule.source].writable
			&& (rule.enabled || rule.hasLocalOverride);
	}

	void RefreshReadOnlyOverrideStates()
	{
		for (int i = 0; i < m_rules.size(); ++i)
			m_rules[i].readOnlyOverride = false;
		for (int i = 0; i < m_rules.size(); ++i) {
			if (!IsReadOnlyDnsRule(m_rules[i]))
				continue;
			const int boxSource = m_rules[i].source;
			bool overridden = false;
			bool localOverride = false;
			for (int j = 0; j < m_rules.size(); ++j) {
				const DnsManagerRule& configured = m_rules[j];
				if (!DnsManagerIsReadOnlyOverride(configured, m_rules[i]))
					continue;
				const bool local = configured.source == boxSource;
				bool applies = local;
				if (!applies && configured.source >= 0 && configured.source < m_sources.size()) {
					applies = m_sources[configured.source].key == "global"
						|| IsTemplateAssignedTo(boxSource, configured.source);
				}
				if (!applies)
					continue;
				overridden = true;
				if (local) {
					localOverride = true;
					m_rules[j].readOnlyOverride = true;
				}
			}
			m_rules[i].enabled = !overridden;
			m_rules[i].hasLocalOverride = localOverride;
		}
		m_readOnlyStateDirty = false;
		// Rule edits and reloads (including template assignments) converge here.
		m_warningSource = -2;
		m_ruleOrder.clear();
	}

	QVector<QMap<QString, QStringList> > BuildDesiredLists() const
	{
		QVector<QMap<QString, QStringList> > desired;
		desired.resize(m_sources.size());
		for (int sourceIndex = 0; sourceIndex < m_sources.size(); ++sourceIndex) {
			for (int keyIndex = 0; keyIndex < kDnsManagerSettings.size(); ++keyIndex) {
				const QString setting = kDnsManagerSettings[keyIndex];
				QVector<const DnsManagerRule*> active;
				QVector<const DnsManagerRule*> parked;
				for (int i = 0; i < m_rules.size(); ++i) {
					const DnsManagerRule& rule = m_rules[i];
					if (rule.source != sourceIndex || rule.blockDns || rule.inherited || rule.setting != setting) continue;
					(rule.enabled ? active : parked).append(&rule);
				}
				std::sort(active.begin(), active.end(), [](const DnsManagerRule* left, const DnsManagerRule* right) { return left->enabledOrder < right->enabledOrder; });
				std::sort(parked.begin(), parked.end(), [](const DnsManagerRule* left, const DnsManagerRule* right) { return left->disabledOrder < right->disabledOrder; });
				QStringList activeValues, parkedValues;
				foreach (const DnsManagerRule* rule, active) activeValues.append(rule->value);
				foreach (const DnsManagerRule* rule, parked) parkedValues.append(rule->value);
				desired[sourceIndex].insert(setting, activeValues);
				desired[sourceIndex].insert(setting + "Disabled", parkedValues);
			}
			const QStringList msQuic = desired[sourceIndex].value("FilterMsQuic");
			if (m_api && m_sources[sourceIndex].writable && msQuic != m_snapshots[sourceIndex].value("FilterMsQuic")
				&& DnsManagerHasEnabledMsQuic(msQuic)) {
				const QStringList architectures = QStringList() << "x86" << "x64" << "arm64";
				for (int i = 0; i < architectures.size(); ++i) {
					const QString injectSetting = kDnsManagerInjectSettings[i];
					QStringList injectValues = m_snapshots[sourceIndex].value(injectSetting);
					const QString dllPath = QDir::toNativeSeparators(QDir(m_api->GetSbiePath())
						.filePath("addons/msquic/" + architectures[i] + "/msquic.dll"));
					if (!QFileInfo(dllPath).isFile())
						continue;
					bool exists = false;
					foreach (const QString& existing, injectValues)
						if (existing.compare(dllPath, Qt::CaseInsensitive) == 0) exists = true;
					if (!exists)
						injectValues.append(dllPath);
					desired[sourceIndex].insert(injectSetting, injectValues);
				}
			}
			QStringList templateList = m_snapshots[sourceIndex].value("Template");
			for (int i = 0; i < m_rules.size(); ++i) {
				const DnsManagerRule& rule = m_rules[i];
				if (!rule.blockDns || rule.source != sourceIndex) continue;
				if (rule.enabled) {
					if (!DnsManagerContainsTemplate(templateList, "BlockDNS")) templateList.append("BlockDNS");
				}
				else {
					for (int templateIndex = templateList.size() - 1; templateIndex >= 0; --templateIndex) {
						QString templateName = templateList[templateIndex].trimmed();
						if (templateName.startsWith("Template_", Qt::CaseInsensitive))
							templateName = templateName.mid(9);
						if (templateName.compare("BlockDNS", Qt::CaseInsensitive) == 0)
							templateList.removeAt(templateIndex);
					}
				}
				break;
			}
			desired[sourceIndex].insert("Template", templateList);
		}
		return desired;
	}

	bool HasChanges() const
	{
		if (DnsManagerSerializePresets(m_customPresets) != m_originalPresets)
			return true;
		const QVector<QMap<QString, QStringList> > desired = BuildDesiredLists();
		for (int sourceIndex = 0; sourceIndex < m_sources.size(); ++sourceIndex) {
			for (auto it = desired[sourceIndex].constBegin(); it != desired[sourceIndex].constEnd(); ++it)
				if (it.value() != m_snapshots[sourceIndex].value(it.key())) return true;
		}
		return false;
	}

	bool HasUserChanges() const
	{
		if (DnsManagerSerializePresets(m_customPresets) != m_originalPresets)
			return true;
		const QVector<QMap<QString, QStringList> > desired = BuildDesiredLists();
		for (int sourceIndex = 0; sourceIndex < m_sources.size(); ++sourceIndex) {
			for (auto it = desired[sourceIndex].constBegin(); it != desired[sourceIndex].constEnd(); ++it) {
				if (kDnsManagerInjectSettings.contains(it.key()))
					continue;
				if (it.value() != m_snapshots[sourceIndex].value(it.key()))
					return true;
			}
		}
		return false;
	}

	void QueueRefreshTree()
	{
		if (m_refreshQueued)
			return;
		m_refreshQueued = true;
		QTimer::singleShot(0, this, [this]() {
			m_refreshQueued = false;
			RefreshTree();
		});
	}

	void ResizeAllColumnsToContents()
	{
		for (int column = 0; column < m_tree->columnCount(); ++column)
			m_tree->resizeColumnToContents(column);
	}

	// Analyze configured rows before display filters. The inherited rows are display
	// copies, so use their template sources to include unsaved edits exactly once.
	QMap<int, QStringList> RuleWarnings(int selected) const
	{
		struct Filter {
			int index;
			QString program;
			QString pattern;
			QString action;
		};
		auto literalProgram = [](const QString& program) {
			return !program.isEmpty() && !program.startsWith('!') && !program.startsWith('<')
				&& !program.contains('*') && !program.contains('?');
		};
		QVector<QList<Filter>> filters(m_sources.size());
		for (int i = 0; i < m_rules.size(); ++i) {
			const DnsManagerRule& rule = m_rules[i];
			if (!rule.enabled || rule.inherited || rule.overrideBackup || m_sources[rule.source].key.startsWith("builtin:")
				|| (rule.setting != "NetworkDnsFilter" && rule.setting != "NetworkDnsFilterExclude"
					&& rule.setting != "NetworkDnsFilterType"))
				continue;
			QString program, value;
			DnsManagerSplitProcess(rule.value, program, value);
			if (program == "*") program.clear();
			const bool base = rule.setting == "NetworkDnsFilter";
			const int split = value.indexOf(base ? ':' : ';');
			const QString pattern = (split < 0 ? value : value.left(split)).trimmed().toLower();
			if (pattern.isEmpty()) continue;
			QString action = split < 0 ? QString() : value.mid(split + 1).trimmed().toLower();
			if (rule.setting == "NetworkDnsFilterExclude") {
				action = DnsManagerGetTag(action.split(';'), "Resolve");
				if (action.isEmpty()) action = "sys";
			}
			else if (rule.setting == "NetworkDnsFilterType") {
				QStringList types;
				foreach (const QString& tag, action.split(';', Qt::SkipEmptyParts)) {
					if (!tag.trimmed().startsWith("type=")) continue;
					QString type = tag.section('=', 1).trimmed();
					const bool negated = type.startsWith('!');
					if (negated) type.remove(0, 1);
					if (DnsManagerValidType(type))
						types.append((negated ? "!" : "") + DnsManagerCanonicalType(type));
				}
				if (types.isEmpty()) continue;
				types.removeDuplicates();
				types.sort();
				action = types.join(';');
			}
			else if (!action.isEmpty()) {
				QStringList addresses;
				foreach (const QString& entry, action.split(';', Qt::SkipEmptyParts)) {
					QHostAddress address;
					if (address.setAddress(DnsManagerNormalizeIpLiteral(entry)))
						addresses.append(address.toString());
					else addresses.append(entry);
				}
				action = addresses.join(';');
			}
			filters[rule.source].append(Filter{ i, program.toLower(), pattern, action });
		}

		QMap<int, QStringList> warnings;
		const int global = FindSource("global");
		for (int target = 0; target < m_sources.size(); ++target) {
			if (selected >= 0 && selected != target) continue;
			if (selected < 0 && filters[target].isEmpty()) continue;
			const bool box = m_sources[target].key.startsWith("box:");
			QList<int> sources = m_sources[target].assignedTemplates;
			if (box && global >= 0) sources.append(global);
			sources.prepend(target);

			// In All Sources, annotate shared rows only in their own scope.
			auto warn = [&](int index, const QString& message) {
				if (selected < 0 && m_rules[index].source != target) return;
				if (!warnings[index].contains(message)) warnings[index].append(message);
			};
			using Selector = QPair<QString, QString>;
			QMap<QPair<QString, Selector>, QMap<QString, int>> actions;
			QSet<Selector> exclusions;
			QSet<QString> basePrograms;
			QMap<Selector, bool> baseDomains;
			QMap<QString, bool> allDomains;
			// Empty keys include selectors or patterns whose overlap is uncertain.
			auto literalDomain = [](QString pattern) {
				static const QRegularExpression exact("^[a-z0-9_.-]+$");
				if (!exact.match(pattern).hasMatch()) return QString();
				if (pattern.endsWith('.')) pattern.chop(1);
				return pattern;
			};
			for (int source : sources) {
				for (const Filter& filter : std::as_const(filters[source])) {
					const DnsManagerRule& rule = m_rules[filter.index];
					const Selector selector(filter.program, filter.pattern);
					if (rule.setting == "NetworkDnsFilter") {
						const QString program = literalProgram(filter.program) ? filter.program : QString();
						basePrograms.insert(program);
						const QString domain = literalDomain(filter.pattern);
						// An uncertain selector or pattern may cover a redirect. Warn only if none can apply.
						const bool redirect = !filter.action.isEmpty();
						baseDomains[{ program, domain }] |= redirect;
						allDomains[domain] |= redirect;
					}
					else if (rule.setting == "NetworkDnsFilterExclude")
						exclusions.insert(selector);

					const auto key = qMakePair(rule.setting, selector);
					auto& variants = actions[key];
					if (variants.contains(filter.action)) {
						const int other = variants.value(filter.action);
						const QString message = COptionsWindow::tr("Duplicate rule. The same program, pattern and action also appear in %1.");
						warn(filter.index, message.arg(m_sources[m_rules[other].source].label));
						warn(other, message.arg(m_sources[source].label));
					}
					else variants.insert(filter.action, filter.index);
				}
			}

			for (int source : sources) {
				if (selected < 0 && source != target) continue;
				for (const Filter& filter : std::as_const(filters[source])) {
					const QString& setting = m_rules[filter.index].setting;
					const auto& variants = actions.constFind({ setting, { filter.program, filter.pattern } }).value();
					if (variants.size() > 1) {
						auto other = variants.constBegin();
						if (other.key() == filter.action) ++other;
						warn(filter.index, COptionsWindow::tr("Conflicting rule in %1. The same program and pattern have different settings. Only one can take effect.")
							.arg(m_sources[m_rules[other.value()].source].label));
					}
					if (setting != "NetworkDnsFilterExclude"
						&& (exclusions.contains({ filter.program, filter.pattern }) || exclusions.contains({ QString(), filter.pattern })))
						warn(filter.index, COptionsWindow::tr("An exclusion for this pattern can bypass filtering before this rule is applied."));
					if (literalProgram(filter.program) && actions.contains({ setting, { QString(), filter.pattern } }))
						warn(filter.index, COptionsWindow::tr("This program-specific rule takes priority over the all-programs rule for the same pattern."));
					// The runtime tries both spellings and compares match priority. Keep
					// the original patterns distinct for duplicate and conflict checks.
					static const QRegularExpression domainPattern("^[a-z0-9_*?.-]+$");
					if (domainPattern.match(filter.pattern).hasMatch() && !filter.pattern.endsWith("..")) {
						const QString alternate = filter.pattern.endsWith('.') ? filter.pattern.chopped(1) : filter.pattern + '.';
						if (actions.contains({ setting, { filter.program, alternate } })
							|| (literalProgram(filter.program) && actions.contains({ setting, { QString(), alternate } })))
							warn(filter.index, COptionsWindow::tr("This rule can overlap with %1 because DNS filtering checks names with and without a trailing dot.").arg(alternate));
						if (setting != "NetworkDnsFilterExclude"
							&& (exclusions.contains({ filter.program, alternate }) || exclusions.contains({ QString(), alternate })))
							warn(filter.index, COptionsWindow::tr("An exclusion for %1 can bypass this rule because DNS filtering checks names with and without a trailing dot.").arg(alternate));
					}
					if (!box || setting == "NetworkDnsFilter") continue;
					const QString& program = filter.program;
					const bool literal = literalProgram(program);
					if (basePrograms.isEmpty() || (literal && !basePrograms.contains(QString()) && !basePrograms.contains(program))) {
						warn(filter.index, setting == "NetworkDnsFilterType"
							? COptionsWindow::tr("No enabled NetworkDnsFilter applies to this program. The record type rule needs a base filter.")
							: COptionsWindow::tr("No enabled NetworkDnsFilter applies to this program. The exclusion may still affect resolver selection."));
					}
					else if (setting == "NetworkDnsFilterType") {
						const QString domain = literalDomain(filter.pattern);
						if (domain.isEmpty()) continue;
						bool possible = false;
						bool redirect = false;
						auto check = [&](const auto& coverage, const auto& key) {
							auto it = coverage.constFind(key);
							if (it == coverage.constEnd()) return;
							possible = true;
							redirect |= it.value();
						};
						if (literal) {
							check(baseDomains, Selector(program, domain));
							check(baseDomains, Selector(program, QString()));
							check(baseDomains, Selector(QString(), domain));
							check(baseDomains, Selector());
						}
						else {
							check(allDomains, domain);
							check(allDomains, QString());
						}
						if (!possible)
							warn(filter.index, COptionsWindow::tr("No enabled NetworkDnsFilter covers this domain for the selected programs."));
						else if (!redirect)
							warn(filter.index, COptionsWindow::tr("Only blocking rules can match this domain. Record type restrictions apply only to redirects."));
					}
				}
			}
		}
		return warnings;
	}

	const QVector<int>& RuleOrder()
	{
		if (!m_ruleOrder.isEmpty()) return m_ruleOrder;
		for (int i = 0; i < m_rules.size(); ++i)
			m_ruleOrder.append(i);
		std::sort(m_ruleOrder.begin(), m_ruleOrder.end(), [this](int leftIndex, int rightIndex) {
			const DnsManagerRule& left = m_rules[leftIndex];
			const DnsManagerRule& right = m_rules[rightIndex];
			if (left.source != right.source) return left.source < right.source;
			const int leftSetting = left.blockDns ? kDnsManagerSettings.size() : kDnsManagerSettings.indexOf(left.setting);
			const int rightSetting = right.blockDns ? kDnsManagerSettings.size() : kDnsManagerSettings.indexOf(right.setting);
			if (leftSetting != rightSetting) return leftSetting < rightSetting;
			if (left.enabled != right.enabled) return left.enabled;
			const int leftOrder = left.enabled ? left.enabledOrder : left.disabledOrder;
			const int rightOrder = right.enabled ? right.enabledOrder : right.disabledOrder;
			return leftOrder == rightOrder ? leftIndex < rightIndex : leftOrder < rightOrder;
		});
		return m_ruleOrder;
	}

	void RefreshTree()
	{
		m_searchTimer.stop();
		m_loading = true;
		if (m_readOnlyStateDirty)
			RefreshReadOnlyOverrideStates();
		m_tree->clear();
		const int sourceFilter = SelectedSource();
		if (sourceFilter == -2) {
			m_loading = false;
			UpdateRuleCount(0, 0, 0, 0);
			UpdateButtons();
			return;
		}
		if (m_warningSource != sourceFilter) {
			m_ruleWarnings = RuleWarnings(sourceFilter);
			m_warningSource = sourceFilter;
		}
		const QIcon warningIcon = CSandMan::GetIcon("Warning");
		const QString category = m_categoryFilter->currentData().toString();
		const QString search = m_search->text().trimmed();
		const bool includeGlobalForSelectedBox = sourceFilter >= 0
			&& sourceFilter < m_sources.size()
			&& m_sources[sourceFilter].key.startsWith("box:")
			&& m_showGlobal->isChecked();
		const QVector<int>& ruleOrder = RuleOrder();
		int totalRules = 0;
		int readOnlyRules = 0;
		int disabledRules = 0;
		for (int orderIndex = 0; orderIndex < ruleOrder.size(); ++orderIndex) {
			const int ruleIndex = ruleOrder[orderIndex];
			const DnsManagerRule& rule = m_rules[ruleIndex];
			const DnsManagerSource& source = m_sources[rule.source];
			const bool selectedRule = sourceFilter >= 0 && rule.source == sourceFilter;
			const bool selectedTemplate = sourceFilter >= 0 && sourceFilter < m_sources.size() && m_showTemplates->isChecked()
				&& source.key.startsWith("template:")
				&& m_sources[sourceFilter].assignedTemplates.contains(rule.source);
			if (sourceFilter >= 0 && !selectedRule
				&& !(includeGlobalForSelectedBox && source.key == "global")
				&& !selectedTemplate) continue;
			if (!m_showGlobal->isChecked() && source.key == "global")
				continue;
			if (!m_showTemplates->isChecked() && source.key.startsWith("template:"))
				continue;
			++totalRules;
			if (!source.writable || (rule.inherited && !rule.defaultValue))
				++readOnlyRules;
			if (!rule.enabled)
				++disabledRules;
			const QString warning = m_ruleWarnings.value(ruleIndex).join("\n");
			if (m_warningsOnly->isChecked() && warning.isEmpty()) continue;
			if (!m_showDisabled->isChecked() && !rule.enabled) continue;
			if (!category.isEmpty() && DnsManagerCategory(rule.setting) != category) continue;
			if (!m_showReadOnly->isChecked()
				&& (!source.writable || (rule.inherited && !rule.defaultValue)))
				continue;
			if (rule.defaultValue && !m_showDefaults->isChecked())
				continue;
			QString program, value;
			DnsManagerSplitProcess(rule.value, program, value);
			QString match, details, mode, modeToolTip;
			DescribeRule(rule, program, value, match, details, mode, modeToolTip);
			const QString searchable = rule.setting + " " + program + " " + match + " "
				+ details + " " + mode + " " + warning + " " + source.label + " " + rule.inheritedFrom + " " + source.ini->GetName();
			if (!search.isEmpty() && !searchable.contains(search, Qt::CaseInsensitive)) continue;

			QTreeWidgetItem* item = new CDnsManagerTreeItem(m_tree);
			item->setData(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole, ruleIndex);
			item->setData(kDnsManagerEnabledColumn, kDnsManagerInheritedRole, rule.inherited);
			item->setText(kDnsManagerSettingColumn, rule.blockDns ? COptionsWindow::tr("Block DNS (UDP/53)") : rule.setting);
			item->setText(kDnsManagerProgramColumn, rule.blockDns || rule.setting == "DnsTrace"
				? QString() : DnsManagerProgramText(program));
			item->setText(kDnsManagerMatchColumn, match);
			item->setText(kDnsManagerDetailsColumn, details);
			item->setText(kDnsManagerModeColumn, mode);
			item->setText(kDnsManagerSourceColumn, rule.inheritedFrom.isEmpty()
				? source.label
				: COptionsWindow::tr("%1 (default from %2)").arg(source.label, rule.inheritedFrom));
			item->setToolTip(kDnsManagerModeColumn, modeToolTip);
			item->setToolTip(kDnsManagerSourceColumn, COptionsWindow::tr("Double-click to open this source."));
			item->setCheckState(kDnsManagerEnabledColumn, rule.enabled ? Qt::Checked : Qt::Unchecked);
			if (rule.defaultValue)
				item->setText(kDnsManagerEnabledColumn, rule.enabled
					? COptionsWindow::tr("Inherited") : COptionsWindow::tr("Disabled"));
			Qt::ItemFlags flags = item->flags();
			if (rule.overrideBackup || rule.defaultValue || rule.readOnlyOverride
				|| (rule.inherited && !IsToggleableReadOnlyRule(rule)))
				flags &= ~Qt::ItemIsUserCheckable;
			else flags |= Qt::ItemIsUserCheckable;
			if (!source.writable) flags &= ~Qt::ItemIsUserCheckable;
			item->setFlags(flags & ~Qt::ItemIsEditable);
			if (!source.writable) item->setForeground(kDnsManagerSettingColumn, QBrush(palette().color(QPalette::Disabled, QPalette::Text)));
			item->setToolTip(kDnsManagerSettingColumn, rule.blockDns
				? COptionsWindow::tr("This toggles BlockDNS template membership for this source. It is separate from FilterRawDns.")
				: COptionsWindow::tr("Raw value: %1\nStored in: %2%3")
					.arg(rule.value, rule.setting, rule.enabled ? QString() : "Disabled"));
			if (!warning.isEmpty()) {
				item->setIcon(kDnsManagerSettingColumn, warningIcon);
				item->setToolTip(kDnsManagerSettingColumn, warning + "\n\n" + item->toolTip(kDnsManagerSettingColumn));
				item->setToolTip(kDnsManagerDetailsColumn, warning);
			}
			if (rule.inherited) {
				const QString explanation = rule.defaultValue
					? COptionsWindow::tr("Inherited from %1. Double-click to edit this value in the selected source.").arg(rule.inheritedFrom)
					: rule.implicitExclude
					? (rule.enabled
						? COptionsWindow::tr("This built-in exclusion sends local queries to System DNS. Uncheck to add an active wildcard override that uses encrypted DNS.")
						: (rule.hasLocalOverride
							? COptionsWindow::tr("A wildcard box override uses encrypted DNS for this query. Check to remove it and restore System DNS.")
							: COptionsWindow::tr("A matching wildcard override from Global settings or an assigned template uses encrypted DNS.")))
					: (rule.enabled
						? COptionsWindow::tr("Inherited from TemplateDnsRebindProtection. Uncheck to add an active FilterDnsIP=n wildcard override for this address.")
						: (rule.hasLocalOverride
							? COptionsWindow::tr("An active FilterDnsIP=n wildcard box override disables this rule. Check to remove it.")
							: COptionsWindow::tr("A matching FilterDnsIP=n rule from Global settings or an assigned template disables this rule.")));
				item->setToolTip(kDnsManagerSettingColumn, explanation);
				item->setToolTip(kDnsManagerEnabledColumn, explanation);
				if (rule.implicitExclude) {
					item->setToolTip(kDnsManagerEnabledColumn, explanation + "\n"
						+ COptionsWindow::tr("This built-in default applies when encrypted DNS is active; displaying it does not enable encrypted DNS."));
					item->setToolTip(kDnsManagerMatchColumn,
						DnsManagerTokenDescription(rule.value.section(';', 0, 0)));
				}
			}
			if (!rule.blockDns && !rule.enabled && !rule.inherited)
				item->setToolTip(kDnsManagerEnabledColumn, COptionsWindow::tr("Disabled under %1Disabled. The runtime does not read Disabled-suffix settings.").arg(rule.setting));
		}
		const int sortColumn = m_tree->sortColumn();
		if (sortColumn >= 0 && sortColumn < kDnsManagerColumnCount)
			m_tree->sortItems(sortColumn, m_tree->header()->sortIndicatorOrder());
		m_tree->resizeColumnToContents(kDnsManagerEnabledColumn);
		m_tree->resizeColumnToContents(kDnsManagerSettingColumn);
		m_tree->resizeColumnToContents(kDnsManagerProgramColumn);
		m_tree->resizeColumnToContents(kDnsManagerMatchColumn);
		m_tree->resizeColumnToContents(kDnsManagerModeColumn);
		m_loading = false;
		UpdateRuleCount(totalRules, m_tree->topLevelItemCount(), readOnlyRules, disabledRules);
		UpdateButtons();
	}

	void DescribeRule(const DnsManagerRule& rule, const QString& program, const QString& value,
		QString& match, QString& details, QString& mode, QString& modeToolTip) const
	{
		if (rule.blockDns) {
			match = "UDP / 53";
			details = COptionsWindow::tr("NetworkAccess template; not FilterRawDns");
			return;
		}
		if (rule.setting == "NetworkDnsFilter") {
			const int colon = value.indexOf(':');
			match = colon < 0 ? value : value.left(colon);
			details = colon < 0 || value.mid(colon + 1).isEmpty()
				? COptionsWindow::tr("Block / NXDOMAIN")
				: COptionsWindow::tr("Redirect to %1").arg(value.mid(colon + 1));
		}
		else {
			const QStringList parts = value.split(';', Qt::KeepEmptyParts);
			const QString first = parts.isEmpty() ? QString() : parts.first().trimmed();
			QStringList tags = parts;
			if (!tags.isEmpty()) tags.removeFirst();
			if (rule.setting == "NetworkDnsFilterExclude" || rule.setting == "NetworkDnsFilterType")
				match = first;
			else if (rule.setting == "DnsRebindProtection") {
				match = DnsManagerGetTag(tags, "Domain");
				details = first.compare("y", Qt::CaseInsensitive) == 0 ? COptionsWindow::tr("Protection enabled") : COptionsWindow::tr("Protection disabled");
			}
			else if (rule.setting == "FilterDnsIP") {
				match = DnsManagerGetTag(tags, "Address");
				const QString domain = DnsManagerGetTag(tags, "Domain");
				details = (first.compare("y", Qt::CaseInsensitive) == 0 ? COptionsWindow::tr("Block") : COptionsWindow::tr("Allow"));
				if (!domain.isEmpty()) details += COptionsWindow::tr(" for %1").arg(domain);
			}
			else if (rule.setting == "FilterMsQuic") {
				const QString configuredMode = DnsManagerGetTag(tags, "Mode");
				if (configuredMode.isEmpty())
					mode = COptionsWindow::tr("Default (Block)");
				else if (configuredMode.compare("block", Qt::CaseInsensitive) == 0)
					mode = COptionsWindow::tr("Block");
				else if (configuredMode.compare("allow", Qt::CaseInsensitive) == 0)
					mode = COptionsWindow::tr("Allow");
				else
					mode = COptionsWindow::tr("Unknown mode: %1").arg(configuredMode);
				details = value;
			}
			else if (rule.setting == "EncryptedDnsServer") {
				tags = value.split(';', Qt::KeepEmptyParts);
				QStringList hosts, modes, endpointModes;
				foreach (const QString& tag, tags) {
					const int separator = tag.indexOf('=');
					if (separator > 0 && tag.left(separator).trimmed().compare("Server", Qt::CaseInsensitive) == 0) {
						const QString url = tag.mid(separator + 1).trimmed();
						const QUrl endpoint(url);
						const QString host = endpoint.host();
						if (!host.isEmpty() && !hosts.contains(host)) hosts.append(host);
						const QString endpointMode = DnsManagerEndpointMode(url);
						if (!modes.contains(endpointMode)) modes.append(endpointMode);
						endpointModes.append(QString("%1: %2").arg(host.isEmpty() ? url : host, endpointMode));
					}
				}
				match = COptionsWindow::tr("Encrypted DNS endpoints");
				details = COptionsWindow::tr("%1 server(s): %2").arg(hosts.size()).arg(hosts.join(", "));
				if (modes.size() == 1)
					mode = modes.first();
				else if (!modes.isEmpty())
					mode = COptionsWindow::tr("Mixed (%1)").arg(modes.join(", "));
				modeToolTip = endpointModes.join("\n");
			}
			else
				details = value;
			if (details.isEmpty()) details = first;
			if (rule.setting == "NetworkDnsFilterExclude" || rule.setting == "NetworkDnsFilterType") {
				QStringList summary;
				foreach (const QString& tag, tags) summary.append(tag.trimmed());
				details = summary.join("; ");
			}
		}
		Q_UNUSED(program);
	}

	void OnItemChanged(QTreeWidgetItem* item, int column)
	{
		if (m_loading || !item || column != kDnsManagerEnabledColumn) return;
		const int index = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
		if (index < 0 || index >= m_rules.size()) return;
		DnsManagerRule& rule = m_rules[index];
		if (rule.inherited) {
			if (IsToggleableReadOnlyRule(rule)) {
				const bool enabled = item->checkState(kDnsManagerEnabledColumn) == Qt::Checked;
				if (enabled != rule.enabled) {
					const DnsManagerRule inherited = rule;
					const quint64 generation = m_rulesGeneration;
					QTimer::singleShot(0, this, [this, inherited, generation, enabled]() {
						if (generation != m_rulesGeneration)
							return;
						for (int i = 0; i < m_rules.size(); ++i) {
							const DnsManagerRule& current = m_rules[i];
							if (current.inherited && current.source == inherited.source
								&& current.setting == inherited.setting && current.value == inherited.value
								&& current.inheritedFrom == inherited.inheritedFrom
								&& current.implicitExclude == inherited.implicitExclude
								&& current.defaultValue == inherited.defaultValue) {
								SetInheritedRuleEnabled(i, enabled);
								break;
							}
						}
					});
				}
			}
			else {
				QSignalBlocker blocker(m_tree);
				item->setCheckState(kDnsManagerEnabledColumn, rule.enabled ? Qt::Checked : Qt::Unchecked);
			}
			return;
		}
		if (rule.overrideBackup || rule.readOnlyOverride) {
			QSignalBlocker blocker(m_tree);
			item->setCheckState(kDnsManagerEnabledColumn, rule.enabled ? Qt::Checked : Qt::Unchecked);
			return;
		}
		if (!m_sources[rule.source].writable) {
			QSignalBlocker blocker(m_tree);
			item->setCheckState(kDnsManagerEnabledColumn, rule.enabled ? Qt::Checked : Qt::Unchecked);
			return;
		}
		const bool enabled = item->checkState(kDnsManagerEnabledColumn) == Qt::Checked;
		if (rule.enabled != enabled) {
			rule.enabled = enabled;
			m_readOnlyStateDirty = true;
			QueueRefreshTree();
		}
	}

	void SetInheritedRuleEnabled(int index, bool enabled)
	{
		if (index < 0 || index >= m_rules.size())
			return;
		const DnsManagerRule inherited = m_rules[index];
		if (!IsToggleableReadOnlyRule(inherited) || inherited.enabled == enabled)
			return;
		if (enabled) {
			for (int i = m_rules.size() - 1; i >= 0; --i) {
				if (m_rules[i].source == inherited.source
					&& DnsManagerIsReadOnlyOverride(m_rules[i], inherited))
					m_rules.removeAt(i);
			}
		}
		else {
			bool exists = false;
			for (int i = 0; i < m_rules.size(); ++i)
				if (m_rules[i].source == inherited.source
					&& DnsManagerIsReadOnlyOverride(m_rules[i], inherited)) {
					exists = true;
					break;
				}
			if (!exists) {
				DnsManagerRule override = inherited;
				if (inherited.implicitExclude) {
					const QString token = inherited.value.section(';', 0, 0).trimmed();
					override.value = "*," + token + ";Resolve=enc";
				}
				else {
					QString program, value;
					DnsManagerSplitProcess(inherited.value, program, value);
					QStringList parts = value.split(';', Qt::KeepEmptyParts);
					if (parts.isEmpty())
						return;
					parts[0] = "n";
					override.value = "*," + parts.join(";");
				}
				override.inherited = false;
				override.defaultValue = false;
				override.implicitExclude = false;
				override.inheritedFrom.clear();
				override.hasLocalOverride = false;
				override.readOnlyOverride = true;
				override.enabled = true;
				override.enabledOrder = NextOrder(override.source, override.setting, true);
				override.disabledOrder = NextOrder(override.source, override.setting, false);
				m_rules.append(override);
			}
		}
		RefreshReadOnlyOverrideStates();
		RefreshTree();
		m_tree->setFocus(Qt::OtherFocusReason);
	}

	int NextOrder(int source, const QString& setting, bool enabled, bool blockDns = false) const
	{
		int order = 0;
		for (int i = 0; i < m_rules.size(); ++i)
			if (m_rules[i].source == source && m_rules[i].setting == setting
				&& m_rules[i].blockDns == blockDns)
				order = qMax(order, (enabled ? m_rules[i].enabledOrder : m_rules[i].disabledOrder) + 1);
		return order;
	}

	int SelectedSource() const
	{
		const int index = m_sourceFilter->currentIndex();
		if (index < 0 || m_sourceFilter->currentText().compare(m_sourceFilter->itemText(index), Qt::CaseInsensitive) != 0)
			return -2;
		return m_sourceFilter->itemData(index).toInt();
	}

	bool ConfirmEncryptedDnsLimit(int source, const QString& setting)
	{
		if (setting != "EncryptedDnsServer")
			return true;
		QSet<int> countSources;
		countSources.insert(source);
		const int globalSource = FindSource("global");
		if (m_sources[source].key.startsWith("box:") && globalSource >= 0)
			countSources.insert(globalSource);
		int active = 0;
		for (int i = 0; i < m_rules.size(); ++i) {
			const DnsManagerRule& rule = m_rules[i];
			if (rule.setting != setting || !rule.enabled
				|| !countSources.contains(rule.source))
				continue;
			if (m_sources[source].key.startsWith("box:") && rule.defaultValue
				&& m_sources[rule.source].key == "global")
				continue;
			++active;
		}
		QString scope = m_sources[source].key.startsWith("box:")
			? COptionsWindow::tr("in this box and Global settings")
			: m_sources[source].key == "global"
				? COptionsWindow::tr("in Global settings")
				: COptionsWindow::tr("in this template");
		return active < 8 || QMessageBox::question(this,
			COptionsWindow::tr("DNS Configuration Manager"),
			COptionsWindow::tr("At least 8 active EncryptedDnsServer entries already exist %1. The runtime scans at most the first 8 entries before matching process selectors, so this entry may not be read. Add it anyway?").arg(scope),
			QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes;
	}

	void AddRule()
	{
		const int source = SelectedSource();
		if (source < 0 || source >= m_sources.size()) {
			QMessageBox::information(this, COptionsWindow::tr("DNS Configuration Manager"), COptionsWindow::tr("Select a specific global, box, or template source before adding a setting."));
			return;
		}
		if (!m_sources[source].writable) {
			QMessageBox::information(this, COptionsWindow::tr("DNS Configuration Manager"), COptionsWindow::tr("This template is read-only."));
			return;
		}
		const QString setting = m_addSetting->currentData().toString();
		if (setting == "BlockDNS") {
			for (int i = 0; i < m_rules.size(); ++i) {
				if (m_rules[i].source == source && m_rules[i].blockDns) {
					QMessageBox::information(this, COptionsWindow::tr("DNS Configuration Manager"),
						COptionsWindow::tr("Block DNS is already configured for this source."));
					return;
				}
			}
			DnsManagerRule block;
			block.source = source;
			block.setting = "BlockDNS";
			block.value = "BlockDNS";
			block.enabled = true;
			block.blockDns = true;
			block.enabledOrder = 0;
			block.disabledOrder = 0;
			m_rules.append(block);
			m_readOnlyStateDirty = true;
			RefreshTree();
			return;
		}
		if (setting == "DnsTrace") {
			for (int i = 0; i < m_rules.size(); ++i)
				if (m_rules[i].source == source && m_rules[i].setting == setting) {
					QMessageBox::information(this, COptionsWindow::tr("DNS Configuration Manager"), COptionsWindow::tr("This source already has a DnsTrace entry. Edit the existing entry instead of adding another."));
					return;
				}
		}
		if (!ConfirmEncryptedDnsLimit(source, setting))
			return;
		CDnsManagerRuleDialog* dialog = new CDnsManagerRuleDialog(setting, QString(), m_groups, m_programs,
			m_domains, m_addresses, m_customPresets, this);
		dialog->setWindowTitle(COptionsWindow::tr("Add %1").arg(setting));
		dialog->setAttribute(Qt::WA_DeleteOnClose);
		dialog->setWindowModality(Qt::WindowModal);
		const quint64 generation = m_rulesGeneration;
		connect(dialog, &QDialog::accepted, this, [this, dialog, source, setting, generation]() {
			if (generation != m_rulesGeneration)
				return;
			DnsManagerRule rule;
			rule.source = source;
			rule.setting = setting;
			rule.value = dialog->value();
			rule.enabled = true;
			rule.enabledOrder = NextOrder(source, setting, true);
			rule.disabledOrder = NextOrder(source, setting, false);
			m_rules.append(rule);
			m_readOnlyStateDirty = true;
			MergePresets(*dialog);
			RefreshTree();
		});
		dialog->open();
	}

	bool CanOverrideRule(const DnsManagerRule& rule) const
	{
		if (rule.source < 0 || rule.source >= m_sources.size()
			|| m_sources[rule.source].key.startsWith("box:")
			|| !rule.enabled || rule.inherited || rule.defaultValue
			|| rule.blockDns || rule.setting == "DnsTrace")
			return false;
		QString program, value;
		DnsManagerSplitProcess(rule.value, program, value);
		Q_UNUSED(value);
		return DnsManagerSelectorPriority(program) > 0;
	}

	void OverrideRule(int index)
	{
		if (index < 0 || index >= m_rules.size() || !CanOverrideRule(m_rules[index]))
			return;
		const int target = SelectedSource();
		if (target < 0 || target >= m_sources.size()
			|| !m_sources[target].key.startsWith("box:") || !m_sources[target].writable) {
			QMessageBox::warning(this, COptionsWindow::tr("DNS Configuration Manager"),
				COptionsWindow::tr("Select a writable box source before overriding a DNS rule."));
			return;
		}
		const DnsManagerRule sourceRule = m_rules[index];
		QString sourceProgram, sourceValue;
		DnsManagerSplitProcess(sourceRule.value, sourceProgram, sourceValue);
		Q_UNUSED(sourceValue);
		const int sourcePriority = DnsManagerSelectorPriority(sourceProgram);
		if (!ConfirmEncryptedDnsLimit(target, sourceRule.setting))
			return;
		CDnsManagerRuleDialog* dialog = new CDnsManagerRuleDialog(sourceRule.setting, sourceRule.value,
			m_groups, m_programs, m_domains, m_addresses, m_customPresets, this);
		dialog->setWindowTitle(COptionsWindow::tr("Override %1").arg(sourceRule.setting));
		dialog->RequireMoreSpecificSelector(sourcePriority);
		dialog->setAttribute(Qt::WA_DeleteOnClose);
		dialog->setWindowModality(Qt::WindowModal);
		const quint64 generation = m_rulesGeneration;
		connect(dialog, &QDialog::accepted, this,
			[this, dialog, sourceRule, target, generation]() {
				if (generation != m_rulesGeneration || target < 0 || target >= m_sources.size()
					|| !m_sources[target].key.startsWith("box:") || !m_sources[target].writable)
					return;
				DnsManagerRule overrideRule = sourceRule;
				overrideRule.source = target;
				overrideRule.value = dialog->value();
				overrideRule.enabled = true;
				overrideRule.blockDns = false;
				overrideRule.inherited = false;
				overrideRule.defaultValue = false;
				overrideRule.implicitExclude = false;
				overrideRule.overrideBackup = false;
				overrideRule.hasLocalOverride = false;
				overrideRule.readOnlyOverride = false;
				overrideRule.inheritedFrom.clear();
				overrideRule.enabledOrder = NextOrder(target, overrideRule.setting, true);
				overrideRule.disabledOrder = NextOrder(target, overrideRule.setting, false);
				m_rules.append(overrideRule);
				m_readOnlyStateDirty = true;
				MergePresets(*dialog);
				RefreshTree();
			});
		dialog->open();
	}

	void EditRule(QTreeWidgetItem* item = NULL)
	{
		if (!item) item = m_tree->currentItem();
		if (!item) return;
		const int index = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
		if (index < 0 || index >= m_rules.size()) return;
		DnsManagerRule& rule = m_rules[index];
		if (rule.inherited && !rule.enabled && !rule.defaultValue)
			return;
		if (rule.blockDns || !m_sources[rule.source].writable) return;
		CDnsManagerRuleDialog* dialog = new CDnsManagerRuleDialog(rule.setting, rule.value, m_groups, m_programs,
			m_domains, m_addresses, m_customPresets, this, rule.enabled || rule.inherited);
		dialog->setWindowTitle(COptionsWindow::tr("Edit %1").arg(rule.setting));
		dialog->setAttribute(Qt::WA_DeleteOnClose);
		dialog->setWindowModality(Qt::WindowModal);
		const quint64 generation = m_rulesGeneration;
		connect(dialog, &QDialog::accepted, this, [this, dialog, index, generation]() {
			if (generation != m_rulesGeneration)
				return;
			if (index < 0 || index >= m_rules.size()) return;
			if (IsReadOnlyDnsRule(m_rules[index])) {
				DnsManagerRule override = m_rules[index];
				QString program, value;
				DnsManagerSplitProcess(dialog->value(), program, value);
				if (program.isEmpty())
					program = "*";
				override.value = program + "," + value;
				override.inherited = false;
				override.defaultValue = false;
				override.implicitExclude = false;
				override.inheritedFrom.clear();
				override.enabled = true;
				override.hasLocalOverride = false;
				override.readOnlyOverride = false;
				override.overrideBackup = false;
				override.enabledOrder = NextOrder(override.source, override.setting, true);
				override.disabledOrder = NextOrder(override.source, override.setting, false);
				m_rules.append(override);
			}
			else if (m_rules[index].defaultValue) {
				DnsManagerRule& rule = m_rules[index];
				rule.value = dialog->value();
				rule.inherited = false;
				rule.defaultValue = false;
				rule.inheritedFrom.clear();
				rule.implicitExclude = false;
				rule.enabled = true;
				rule.overrideBackup = false;
				rule.enabledOrder = NextOrder(rule.source, rule.setting, true);
				rule.disabledOrder = NextOrder(rule.source, rule.setting, false);
			}
			else {
				m_rules[index].value = dialog->value();
				m_rules[index].inherited = false;
				m_rules[index].implicitExclude = false;
			}
			m_readOnlyStateDirty = true;
			MergePresets(*dialog);
			RefreshTree();
		});
		dialog->open();
	}

	void MergePresets(const CDnsManagerRuleDialog& dialog)
	{
		if (dialog.presetsChanged())
			m_customPresets = dialog.customPresets();
	}

	void RemoveRules()
	{
		const QList<QTreeWidgetItem*> selectedItems = m_tree->selectedItems();
		QSet<int> selectedRules;
		foreach (QTreeWidgetItem* item, selectedItems) {
			const int index = item->data(kDnsManagerEnabledColumn, kDnsManagerRuleIdRole).toInt();
			if (index >= 0 && index < m_rules.size())
				selectedRules.insert(index);
		}
		const int focusRow = selectedItems.isEmpty() ? -1 : m_tree->indexOfTopLevelItem(selectedItems.first());
		QSet<int> remove;
		foreach (int index, selectedRules) {
			if (index >= 0 && index < m_rules.size() && m_sources[m_rules[index].source].writable
				&& !m_rules[index].inherited && !m_rules[index].blockDns)
				remove.insert(index);
		}
		if (remove.isEmpty()) return;
		for (int i = m_rules.size() - 1; i >= 0; --i)
			if (remove.contains(i)) m_rules.removeAt(i);
		m_readOnlyStateDirty = true;
		RefreshTree();
		m_tree->setFocus(Qt::OtherFocusReason);
		if (m_tree->topLevelItemCount() > 0) {
			const int row = qBound(0, focusRow, m_tree->topLevelItemCount() - 1);
			m_tree->setCurrentItem(m_tree->topLevelItem(row));
			m_tree->topLevelItem(row)->setSelected(true);
		}
	}

	void ManagePresets()
	{
		CDnsManagerPresetCatalogDialog dialog(m_customPresets, this);
		dialog.setWindowModality(Qt::WindowModal);
		if (dialog.exec() == QDialog::Accepted) {
			m_customPresets = dialog.presets();
			UpdateButtons();
		}
	}

	void RefreshSources(QString selectedKey = QString())
	{
		if (HasUserChanges() && QMessageBox::question(this, COptionsWindow::tr("DNS Configuration Manager"),
			COptionsWindow::tr("Discard unapplied changes and reload DNS settings?"), QMessageBox::Yes | QMessageBox::No,
			QMessageBox::No) != QMessageBox::Yes)
			return;
		if (selectedKey.isEmpty() && SelectedSource() >= 0 && SelectedSource() < m_sources.size()) {
			const DnsManagerSource& selected = m_sources[SelectedSource()];
			selectedKey = selected.key.startsWith("template:") ? "template:" + selected.ini->GetName().mid(9) : selected.key;
		}
		m_sources = DnsManagerBuildSources(m_api, selectedKey);
		QSignalBlocker sourceBlocker(m_sourceFilter);
		m_sourceFilter->clear();
		m_sourceFilter->addItem(COptionsWindow::tr("All sources"), -1);
		for (int i = 0; i < m_sources.size(); ++i) m_sourceFilter->addItem(m_sources[i].label, i);
		const int source = FindSource(selectedKey);
		m_sourceFilter->setCurrentIndex(source + 1);
		m_customPresets = DnsManagerParsePresets(theConf->GetStringList(kDnsManagerPresetKey));
		LoadRules();
		sourceBlocker.unblock();
		RefreshTree();
	}

	void RevertChanges()
	{
		if (!HasChanges()) return;
		if (QMessageBox::question(this, COptionsWindow::tr("DNS Configuration Manager"),
			COptionsWindow::tr("Discard all changes since the last Apply?"), QMessageBox::Yes | QMessageBox::No,
			QMessageBox::No) != QMessageBox::Yes)
			return;
		m_customPresets = DnsManagerParsePresets(theConf->GetStringList(kDnsManagerPresetKey));
		LoadRules();
		RefreshTree();
	}

	void CancelChanges()
	{
		if (!HasChanges()) return;
		m_customPresets = DnsManagerParsePresets(theConf->GetStringList(kDnsManagerPresetKey));
		LoadRules();
		RefreshTree();
	}

	bool ApplyChanges()
	{
		if (m_hasPendingChanges && m_hasPendingChanges()) {
			QMessageBox::information(this, COptionsWindow::tr("DNS Configuration Manager"),
				COptionsWindow::tr("Save or cancel raw INI editing, and apply or discard pending DNS, template, or template-folder changes in an options window before applying the DNS manager."));
			return false;
		}
		if (!HasChanges()) return true;
		if (DnsManagerSerializePresets(m_customPresets) != m_originalPresets
			&& (!theConf || !theConf->IsWritable())) {
			QMessageBox::critical(this, COptionsWindow::tr("DNS Configuration Manager"),
				COptionsWindow::tr("Sandboxie-Plus.ini is not writable, so custom encrypted DNS presets cannot be saved."));
			return false;
		}

		const QVector<QMap<QString, QStringList> > desired = BuildDesiredLists();
		struct Change { int source; QString key; QStringList before; QStringList after; };
		QVector<Change> changes;
		auto matches = [this](int source, const QString& key, const QStringList& expected) {
			qint32 status = 0;
			const QStringList actual = m_sources[source].ini->GetTextList(key, false, false, false, &status);
			return status == 0 && actual == expected;
		};
		for (int sourceIndex = 0; sourceIndex < m_sources.size(); ++sourceIndex) {
			for (auto it = desired[sourceIndex].constBegin(); it != desired[sourceIndex].constEnd(); ++it) {
				const QStringList before = m_snapshots[sourceIndex].value(it.key());
				if (before == it.value()) continue;
				if (it.key().startsWith("NetworkDnsFilter")) {
					const int limit = DnsFilterMaxLength(it.key());
					for (const QString& value : it.value()) {
						if (value.size() <= limit) continue;
						QMessageBox::warning(this, COptionsWindow::tr("DNS Configuration Manager"),
							COptionsWindow::tr("%1 in %2 supports at most %3 characters per value. Shorten the rule before applying.")
								.arg(it.key(), m_sources[sourceIndex].label).arg(limit));
						return false;
					}
				}
				if (!matches(sourceIndex, it.key(), before)) {
					QMessageBox::warning(this, COptionsWindow::tr("DNS Configuration Manager"),
						COptionsWindow::tr("The setting %1 in %2 changed outside this window. Refresh before applying to avoid overwriting it.").arg(it.key(), m_sources[sourceIndex].label));
					return false;
				}
				Change change;
				change.source = sourceIndex;
				change.key = it.key();
				change.before = before;
				change.after = it.value();
				changes.append(change);
			}
		}

		// Ordinary sources share the service INI. Each portable box buffers its own file.
		bool sharedIni = false;
		QList<CSandBoxPtr> portableBoxes;
		auto commit = [&](bool rollback) {
			SB_STATUS status = SB_OK;
			if (sharedIni)
				status = m_api->CommitIniChangesEx();
			for (const CSandBoxPtr& box : portableBoxes) {
				if (!status && !rollback)
					break;
				SB_STATUS result = box->CommitIniChangesEx();
				if (!result)
					status = result;
			}
			return status;
		};
		QVector<int> attempted;
		SB_STATUS failure = SB_OK;
		for (int i = 0; i < changes.size(); ++i) {
			const Change& change = changes[i];
			if (i == 0 || changes[i - 1].source != change.source) {
				const auto& ini = m_sources[change.source].ini;
				ini->SetRefreshOnChange(false);
				CSandBoxPtr box = qSharedPointerDynamicCast<CSandBox>(ini);
				if (box && box->IsPortable())
					portableBoxes.append(box);
				else
					sharedIni = true;
			}
			failure = m_sources[change.source].ini->RestoreTextList(change.key, change.after);
			attempted.append(i);
			if (!failure)
				break;
		}
		if (failure && !changes.isEmpty()) {
			failure = commit(false);
			if (failure) {
				for (const Change& change : changes) {
					if (!matches(change.source, change.key, change.after)) {
						failure = SB_ERR(SB_ConfigFailed);
						break;
					}
				}
			}
		}
		if (!failure) {
			bool rollbackFailed = false;
			for (int i = attempted.size() - 1; i >= 0; --i) {
				const Change& change = changes[attempted[i]];
				if (!m_sources[change.source].ini->RestoreTextList(change.key, change.before))
					rollbackFailed = true;
			}
			if (!commit(true))
				rollbackFailed = true;
			for (int i : attempted) {
				const Change& change = changes[i];
				m_sources[change.source].ini->SetRefreshOnChange(true);
				if (!matches(change.source, change.key, change.before))
					rollbackFailed = true;
			}
			QString message = COptionsWindow::tr("Failed to save DNS settings. Your edits have been kept in this window.");
			if (rollbackFailed) message += " " + COptionsWindow::tr("At least one rollback also failed; review the configuration before continuing.");
			QMessageBox::critical(this, COptionsWindow::tr("DNS Configuration Manager"), message);
			return false;
		}
		for (const Change& change : changes)
			m_sources[change.source].ini->SetRefreshOnChange(true);

		if (DnsManagerSerializePresets(m_customPresets) != m_originalPresets) {
			if (!theConf->SetValue(kDnsManagerPresetKey, DnsManagerSerializePresets(m_customPresets))) {
				QMessageBox::warning(this, COptionsWindow::tr("DNS Configuration Manager"),
					COptionsWindow::tr("DNS settings were applied, but Sandboxie-Plus.ini could not save the custom preset catalog."));
				m_customPresets = DnsManagerParsePresets(theConf->GetStringList(kDnsManagerPresetKey));
			}
		}
		if (m_refreshMain) m_refreshMain();
		LoadRules();
		RefreshTree();
		return true;
	}

	void UpdateButtons()
	{
		const int source = SelectedSource();
		const bool canWrite = source >= 0 && source < m_sources.size() && m_sources[source].writable;
		m_addSetting->setEnabled(canWrite);
		m_apply->setEnabled(HasChanges());
	}

	void UpdateRuleCount(int total, int shown, int readOnly, int disabled)
	{
		m_ruleCount->setText(COptionsWindow::tr("%1 total | %2 shown | %3 read-only | %4 disabled")
			.arg(total).arg(shown).arg(readOnly).arg(disabled));
	}

	CBoxAPI* m_api = NULL;
	std::function<bool()> m_hasPendingChanges;
	std::function<void()> m_refreshMain;
	QVector<DnsManagerSource> m_sources;
	QVector<DnsManagerRule> m_rules;
	QVector<QMap<QString, QStringList> > m_snapshots;
	QStringList m_groups;
	QStringList m_programs;
	QStringList m_domains;
	QStringList m_addresses;
	QList<DnsManagerPreset> m_customPresets;
	QStringList m_originalPresets;
	QComboBox* m_sourceFilter = NULL;
	QComboBox* m_categoryFilter = NULL;
	QComboBox* m_addSetting = NULL;
	QLineEdit* m_search = NULL;
	QCheckBox* m_showDisabled = NULL;
	QCheckBox* m_showGlobal = NULL;
	QCheckBox* m_showTemplates = NULL;
	QCheckBox* m_showReadOnly = NULL;
	QCheckBox* m_showDefaults = NULL;
	QCheckBox* m_warningsOnly = NULL;
	QTreeWidget* m_tree = NULL;
	QLabel* m_ruleCount = NULL;
	QPushButton* m_apply = NULL;
	bool m_loading = false;
	bool m_refreshQueued = false;
	bool m_readOnlyStateDirty = false;
	QTimer m_searchTimer;
	QVector<int> m_ruleOrder;
	int m_warningSource = -2;
	QMap<int, QStringList> m_ruleWarnings;
	quint64 m_rulesGeneration = 0;
};

QPointer<CDnsManagerDialog> g_pDnsManagerDialog;

}

bool COptionsWindow::ValidateDnsFilter(const QString& raw, const QString& domain, const QStringList& ips, QString* error, bool enabled)
{
	const int maxLength = DnsFilterMaxLength(enabled ? "NetworkDnsFilter" : "NetworkDnsFilterDisabled");
	if (raw.size() > maxLength) {
		if (error) *error = tr("This setting supports at most %1 characters, including the process selector and tags. Shorten the value before saving.").arg(maxLength);
		return false;
	}
	if (domain.trimmed().isEmpty() || domain.contains(',') || domain.contains(';') || domain.contains('=') || domain.contains(':')) {
		if (error) *error = tr("Enter a domain pattern without commas, semicolons, equals signs, or colons.");
		return false;
	}
	for (const QString& ip : ips) {
		if (ip.size() >= 128 || !DnsManagerValidIpLiteral(ip)) {
			if (error) *error = tr("Each redirect entry must be a valid IPv4 or IPv6 address.");
			return false;
		}
	}
	return true;
}

void COptionsWindow::OnManageDns()
{
	if (m_pBox.isNull() || !m_pBox->GetAPI())
		return;

	CBoxAPI* api = m_pBox->GetAPI();
	QPointer<COptionsWindow> owner = this;
	auto collectOptionsWindows = [api, owner]() {
		QList<COptionsWindow*> options;
		auto addOptions = [&options](COptionsWindow* optionsWindow) {
			if (optionsWindow && !options.contains(optionsWindow)) options.append(optionsWindow);
		};
		if (!owner.isNull()) {
			addOptions(owner.data());
			foreach (COptionsWindow* optionsWindow, owner->findChildren<COptionsWindow*>()) addOptions(optionsWindow);
		}
		if (g_pDnsManagerDialog)
			foreach (COptionsWindow* optionsWindow, g_pDnsManagerDialog->findChildren<COptionsWindow*>()) addOptions(optionsWindow);
		const QMap<QString, CSandBoxPtr> boxes = api->GetAllBoxes();
		for (auto it = boxes.constBegin(); it != boxes.constEnd(); ++it) {
			QSharedPointer<CSandBoxPlus> box = it.value().objectCast<CSandBoxPlus>();
			if (!box.isNull()) addOptions(box->m_pOptionsWnd);
		}
		return options;
	};
	std::function<bool()> hasPendingChanges = [collectOptionsWindows]() {
		foreach (COptionsWindow* optionsWindow, collectOptionsWindows())
			if (optionsWindow->m_DnsFilterChanged || optionsWindow->m_AdvancedChanged || optionsWindow->m_NetworkChanged
				|| optionsWindow->m_TemplatesChanged || optionsWindow->m_FoldersChanged
				|| !optionsWindow->ui.btnEditIni->isEnabled())
				return true;
		return false;
	};
	std::function<void()> refreshMain = [collectOptionsWindows]() {
		foreach (COptionsWindow* optionsWindow, collectOptionsWindows()) {
			const bool holdChange = optionsWindow->m_HoldChange;
			optionsWindow->m_HoldChange = true;
			if (!optionsWindow->m_TemplatesChanged && !optionsWindow->m_FoldersChanged) {
				optionsWindow->LoadTemplates();
				optionsWindow->ui.chkBlockDns->setChecked(optionsWindow->m_BoxTemplates.contains("BlockDNS"));
			}
			if (!optionsWindow->m_DnsFilterChanged) optionsWindow->LoadDnsFilter();
			if (!optionsWindow->m_AdvancedChanged) optionsWindow->LoadAdvanced();
			if (!optionsWindow->m_NetworkChanged) optionsWindow->LoadNetwork();
			optionsWindow->m_HoldChange = holdChange;
		}
	};
	if (hasPendingChanges()) {
		QMessageBox::information(this, tr("Sandboxie-Plus"),
			tr("Save or cancel raw INI editing, and apply or discard pending DNS, template, or template-folder changes in an options window before opening the DNS manager."));
		return;
	}
	QString initialSource;
	const QString section = m_pBox->GetName();
	if (section.compare("GlobalSettings", Qt::CaseInsensitive) == 0)
		initialSource = "global";
	else if (m_Template)
		initialSource = "template:" + section.mid(9);
	else
		initialSource = "box:" + section.toLower();
	if (g_pDnsManagerDialog) {
		g_pDnsManagerDialog->SetCallbacks(hasPendingChanges, refreshMain);
		g_pDnsManagerDialog->ShowForSource(initialSource);
		return;
	}
	CDnsManagerDialog* dialog = new CDnsManagerDialog(api, initialSource,
		hasPendingChanges, refreshMain);
	g_pDnsManagerDialog = dialog;
	dialog->setAttribute(Qt::WA_DeleteOnClose);
	if (theGUI) connect(theGUI, SIGNAL(Closed()), dialog, SLOT(deleteLater()));
	connect(dialog, &QDialog::finished, [](int) { g_pDnsManagerDialog = NULL; });
	dialog->show();
	dialog->raise();
	dialog->activateWindow();
}
