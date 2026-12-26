#pragma once

// Shared by SbieDll and SandMan. Explicit numeric settings override this base.
enum FILE_VERSIONING_FIELD {
    FV_TOTAL_VERSIONS, FV_PER_FILE, FV_TOTAL_KB, FV_FILE_KB,
    FV_COALESCE_MS, FV_MAX_DELAY_MS, FV_SHUTDOWN_MS, FV_CHECKPOINT_SECONDS,
    FV_FIELD_COUNT
};

typedef struct _FILE_VERSIONING_PRESET {
    const WCHAR *Name;
    ULONG Values[FV_FIELD_COUNT];
} FILE_VERSIONING_PRESET;

static const FILE_VERSIONING_PRESET FileVersioningPresets[] = {
    { L"Balanced",     { 2500, 25, 1048576, 10240, 1000, 10000, 250,  0 } },
    { L"Minimal",      {  500,  5,  262144,  5120, 3000, 30000,  50,  0 } },
    { L"Frequent",     { 5000, 50, 2097152, 10240,  250,  2500, 500, 60 } },
    { L"Preservation", {10000,100, 4194304, 51200,  500,  5000,1000, 30 } }
};

static __inline const FILE_VERSIONING_PRESET *FileVersioningFindPreset(const WCHAR *Name)
{
    ULONG i;
    for (i = 0; i < sizeof(FileVersioningPresets) / sizeof(FileVersioningPresets[0]); ++i) {
        if (_wcsicmp(Name, FileVersioningPresets[i].Name) == 0)
            return &FileVersioningPresets[i];
    }
    return &FileVersioningPresets[0];
}
