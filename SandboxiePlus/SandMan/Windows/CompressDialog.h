#pragma once

#include <QtWidgets/QMainWindow>
#include "ui_CompressDialog.h"
#include "SbiePlusAPI.h"

class CCompressDialog : public QDialog
{
	Q_OBJECT

public:
	CCompressDialog(QWidget *parent = Q_NULLPTR, bool HasFileHistory = true, bool HasRegistryHistory = true,
		bool HasFileStateHistory = true);
	~CCompressDialog();

	QString GetFormat();
	int GetLevel();
	bool MakeSolid();
	bool IncludeFileHistory() const;
	bool IncludeRegistryHistory() const;
	bool IncludeFileStateHistory() const;
	bool OmitWineFiles();	// Wineboxie: Wine's own files left out, made again on the first start

	void SetMustEncrypt();
	bool UseEncryption();

private slots:
	void OnFormatChanged(int index);

private:
	Ui::CompressDialog ui;
	class QCheckBox* m_pOmitWine = NULL;
};
