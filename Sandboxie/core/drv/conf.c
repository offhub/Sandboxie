/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020-2023 David Xanatos, xanasoft.com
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
// Configuration
//---------------------------------------------------------------------------


#include "conf.h"
#include "process.h"
#include "api.h"
#include "api_flags.h"
#include "obj.h"
#include "util.h"
#include "session.h"

#define KERNEL_MODE
#include "common/stream.h"

#include "common/my_version.h"


//---------------------------------------------------------------------------
// Defines
//---------------------------------------------------------------------------


//---------------------------------------------------------------------------
// Structures
//---------------------------------------------------------------------------

//
// Note: we want to preserve the order of the settings when enumerating
//          hence we can not replace the list with a hash map entirely
//          instead we use both, here the hash map is used only for lookups
//          section keys borrow names, setting groups own their map keys
//

typedef struct _CONF_DATA {

    POOL *pool;
    LIST sections;      // CONF_SECTION
    HASH_MAP sections_map;
    ULONG home;         // 1 if configuration read from Driver_Home_Path
    WCHAR* path;
    ULONG encoding;     // 0 - unicode, 1 - utf8, 2 - unicode (byte swapped)
    volatile ULONG use_count;

} CONF_DATA;


// Active reload snapshots, protected by Conf_Lock rather than a wrapping counter.
typedef struct _CONF_VIRTUAL_SNAPSHOT {

    LIST_ELEM list_elem;
    BOOLEAN valid;
    BOOLEAN registered;

} CONF_VIRTUAL_SNAPSHOT;


typedef struct _CONF_SECTION {

    LIST_ELEM list_elem;
    WCHAR *name;
    LIST settings;      // CONF_SETTING
    HASH_MAP settings_map;
    BOOLEAN from_template;
    BOOLEAN is_virtual;
    WCHAR* include_path;

} CONF_SECTION;


typedef struct _CONF_SETTING {

    LIST_ELEM list_elem;
    WCHAR *name;
    WCHAR *value;
    // Only direct records own trailing strings. Inherited occurrences pin
    // that exact record even after its template is replaced or removed.
    struct _CONF_SETTING* owner;
    ULONG ref_count;            // Direct record plus its inherited occurrences.
    ULONG allocation_size;

} CONF_SETTING;

typedef struct _CONF_MERGE_CACHE {
    const WCHAR* name;
    struct _CONF_SETTING_GROUP* group;
} CONF_MERGE_CACHE;



//---------------------------------------------------------------------------
// Functions
//---------------------------------------------------------------------------


static void Conf_InvalidateVirtualSnapshots(void);

static NTSTATUS Conf_Read(ULONG session_id);

static NTSTATUS Conf_Read_OneAttempt(
    ULONG session_id, CONF_VIRTUAL_SNAPSHOT *snapshot, BOOLEAN *retry);

static NTSTATUS Conf_Read_Sections(
    STREAM *stream, CONF_DATA *data, int *linenum, BOOLEAN from_template);

static NTSTATUS Conf_Read_Settings(
    STREAM *stream, CONF_DATA *data, CONF_SECTION *section,
    WCHAR *line, int *linenum);

NTSTATUS Conf_Read_Line(STREAM *stream, WCHAR *line, int *linenum);

static CONF_SECTION* Conf_Find_Sections(CONF_DATA* data, const WCHAR* section_name);

static CONF_SECTION* Conf_Add_Sections(
    CONF_DATA* data, const WCHAR* section_name, BOOLEAN insert);

static CONF_SETTING* Conf_Add_Setting(
    CONF_DATA *data, CONF_SECTION *section, 
    const WCHAR* setting_name, const WCHAR* value, BOOLEAN insert, CONF_SETTING* owner,
    CONF_MERGE_CACHE* cache);

static void Conf_FreeSetting(CONF_SETTING* setting);

static NTSTATUS Conf_Import_AllIncludes(CONF_DATA *data, ULONG session_id);

static NTSTATUS Conf_Import_Includes(CONF_DATA *data, ULONG session_id, const WCHAR* include_path);

static NTSTATUS Conf_Import_Include(CONF_DATA *data, ULONG session_id, const WCHAR* include_path, BOOLEAN fromWildCard);

static NTSTATUS Conf_Merge_AllTemplates(CONF_DATA *data, ULONG session_id);

static NTSTATUS Conf_Merge_Templates(
    CONF_DATA *data, ULONG session_id, CONF_SECTION* sandbox, 
    CONF_SECTION* section, const WCHAR* name);

static const WCHAR *Conf_Get_Helper(
    const WCHAR *section_name, const WCHAR *setting_name,
    ULONG *index, BOOLEAN skip_tmpl);

static const WCHAR *Conf_Get_Prop(
    const WCHAR *section_name, const WCHAR *setting_name);

static const WCHAR *Conf_Get_Section_Name(ULONG index, BOOLEAN skip_tmpl);

static const WCHAR *Conf_Get_Setting_Name(
    const WCHAR *section_name, ULONG index, BOOLEAN skip_tmpl);

static NTSTATUS Conf_Drop_Section(CONF_DATA *data, CONF_SECTION *section);

static NTSTATUS Conf_Update(CONF_DATA *data, 
    const WCHAR* section_name, const WCHAR* setting_name, const WCHAR* SettingValue, ULONG uMode);


//---------------------------------------------------------------------------



//---------------------------------------------------------------------------

#ifdef ALLOC_PRAGMA
#pragma alloc_text (INIT, Conf_Init)
#endif // ALLOC_PRAGMA


//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------


static CONF_DATA Conf_Data;
static PERESOURCE Conf_Lock = NULL;
static LIST Conf_VirtualSnapshots;

static const WCHAR *Conf_GlobalSettings   = L"GlobalSettings";
static const WCHAR *Conf_UserSettings_    = L"UserSettings_";
static const WCHAR *Conf_Template_        = L"Template_";
static const WCHAR *Conf_DefaultTemplates = L"DefaultTemplates";
       const WCHAR *Conf_TemplateSettings = L"TemplateSettings";

static const WCHAR *Conf_Template = L"Template";
       const WCHAR *Conf_Tmpl     = L"Tmpl.";

static const WCHAR *Conf_IniLocation = L"IniLocation";
static const WCHAR *Conf_IsVirtual   = L"IsVirtual";

static const WCHAR *Conf_ImportBox = L"ImportBox";

static const WCHAR *Conf_H = L"H";
static const WCHAR *Conf_W = L"W";

static const WCHAR *Conf_Y = L"Y";
static const WCHAR *Conf_N = L"N";


//---------------------------------------------------------------------------
// Conf_AdjustUseCount
//---------------------------------------------------------------------------


_FX void Conf_AdjustUseCount(BOOLEAN increase)
{
    KIRQL irql;

    //
    // Serialize with exclusive live updates, reset and configuration swap.
    // The count itself is updated atomically.
    //

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceSharedLite(Conf_Lock, TRUE);

    if (increase)
        InterlockedIncrement(&Conf_Data.use_count);
    else
        InterlockedDecrement(&Conf_Data.use_count);

    ExReleaseResourceLite(Conf_Lock);
    KeLowerIrql(irql);
}


//---------------------------------------------------------------------------
// Conf_Read
//---------------------------------------------------------------------------


_FX void Conf_InvalidateVirtualSnapshots(void)
{
    // Caller holds Conf_Lock exclusively, before any live mutation.
    CONF_VIRTUAL_SNAPSHOT *snapshot = List_Head(&Conf_VirtualSnapshots);
    while (snapshot) {
        snapshot->valid = FALSE;
        snapshot = List_Next(snapshot);
    }
}


_FX NTSTATUS Conf_Read(ULONG session_id)
{
    NTSTATUS status;
    BOOLEAN retry;

    do {
        CONF_VIRTUAL_SNAPSHOT snapshot;
        snapshot.registered = FALSE;
        retry = FALSE;

        __try {
            status = Conf_Read_OneAttempt(session_id, &snapshot, &retry);
        } __finally {
            if (snapshot.registered) {
                KIRQL irql;
                KeRaiseIrql(APC_LEVEL, &irql);
                ExAcquireResourceExclusiveLite(Conf_Lock, TRUE);
                List_Remove(&Conf_VirtualSnapshots, &snapshot);
                ExReleaseResourceLite(Conf_Lock);
                KeLowerIrql(irql);
            }
        }
    } while (retry);

    return status;
}


_FX NTSTATUS Conf_Read_OneAttempt(
    ULONG session_id, CONF_VIRTUAL_SNAPSHOT *snapshot, BOOLEAN *retry)
{
    static const WCHAR *path_sandboxie = L"%s\\" SANDBOXIE_INI;
    static const WCHAR *path_templates = L"%s\\Templates.ini";
    static const WCHAR *SystemRoot = L"\\SystemRoot";
    NTSTATUS status;
    CONF_DATA data = { 0 };
    int linenum = 0;
    BOOLEAN missing_global = FALSE;
    WCHAR linenum_str[32];
    ULONG path_len;
    WCHAR *path = NULL;
    ULONG path_home;
    STREAM *stream = NULL;
    POOL *pool;

    //
    // allocate a buffer large enough for \SystemRoot\Sandboxie.ini
    // or (Home Path)\Sandboxie.ini
    //

    path_len = 260 * sizeof(WCHAR);
    //path_len = 32;      // room for \SystemRoot
    if (path_len < wcslen(Driver_HomePathDos) * sizeof(WCHAR) + 64)
        path_len = wcslen(Driver_HomePathDos) * sizeof(WCHAR) + 64;
    //path_len += 64;     // room for \Sandboxie.ini
    

    pool = Pool_Create();
    if (! pool)
        return STATUS_INSUFFICIENT_RESOURCES;

    path = Mem_Alloc(pool, path_len);
    if (! path) {
        Pool_Delete(pool);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    //
    // try open a custom configuration file, if set
    //

    UNICODE_STRING IniPath = { 0, (USHORT)path_len - (4 * sizeof(WCHAR)), path };
    status = GetRegString(RTL_REGISTRY_ABSOLUTE, Driver_RegistryPath, L"IniPath", &IniPath);
    if (NT_SUCCESS(status)) {

        if (path[0] != L'\\') {
            wmemmove(path + 4, path, (IniPath.Length / sizeof(WCHAR)) + 1);
            wmemcpy(path, L"\\??\\", 4);
        }

        path_home = 2;
        status = Stream_Open(
            &stream, path,
            FILE_GENERIC_READ, 0, FILE_SHARE_READ, FILE_OPEN, 0);
    }

    //
    // open the configuration file, try both places, home first
    //

    if (!NT_SUCCESS(status)) {

        path_home = 1;
        RtlStringCbPrintfW(path, path_len, path_sandboxie, Driver_HomePathDos);

        status = Stream_Open(
            &stream, path, FILE_GENERIC_READ, 0, FILE_SHARE_READ, FILE_OPEN, 0);
    }

    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {

		path_home = 0;
		RtlStringCbPrintfW(path, path_len, path_sandboxie, SystemRoot);

        status = Stream_Open(
            &stream, path,
            FILE_GENERIC_READ, 0, FILE_SHARE_READ, FILE_OPEN, 0);
    }

    if (! NT_SUCCESS(status)) {

        if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND)
        {
            Log_Msg_Session(MSG_CONF_NO_FILE, NULL, NULL, session_id);
            status = STATUS_SUCCESS; // we need to continue and load the Templates.ini with the defaults
        } else {
            wcscpy(linenum_str, L"(none)");
            Log_Status_Ex_Session(
                MSG_CONF_READ, 0, status, linenum_str, session_id);
        }
    }

    if (! NT_SUCCESS(status)) {
        Pool_Delete(pool);
        return status;
    }

    //
    // read data from the file
    //

    data.pool = pool;
    List_Init(&data.sections);
    map_init(&data.sections_map, data.pool);
    data.sections_map.func_key_size = NULL;
    data.sections_map.func_match_key = &str_map_match;
    data.sections_map.func_hash_key = &str_map_hash;
    map_resize(&data.sections_map, 16); // prepare some buckets for better performance
    data.home = path_home;
    data.path = NULL;
    if (path_home == 2) {
        data.path = Mem_AllocStringEx(data.pool, path, TRUE);
        if (!data.path) {
            if (stream) Stream_Close(stream);
            Pool_Delete(pool);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    data.encoding = 0;
    data.use_count = 0;

    if (stream) {

        status = Stream_Read_BOM(stream, &data.encoding);

        linenum = 1;
        if (NT_SUCCESS(status))
            status = Conf_Read_Sections(stream, &data, &linenum, FALSE);
        if (status == STATUS_END_OF_FILE)
            status = STATUS_SUCCESS;
    }

    if (stream && NT_SUCCESS(status))
        missing_global = !Conf_Find_Sections(&data, Conf_GlobalSettings);
    if (stream) Stream_Close(stream);

    //
    // read Includes
    //
    
    if (NT_SUCCESS(status)) {
        Conf_Import_AllIncludes(&data, session_id);
    }

    //
    // read (Home Path)\Templates.ini
    //

    if (NT_SUCCESS(status)) {

        RtlStringCbPrintfW(path, path_len, path_templates, Driver_HomePathDos);

        status = Stream_Open(
            &stream, path,
            FILE_GENERIC_READ, 0, FILE_SHARE_READ, FILE_OPEN, 0);

        if (! NT_SUCCESS(status)) {

            Log_Status_Ex_Session(
                MSG_CONF_NO_TMPL_FILE, 0, status, NULL, session_id);

        } else {

            status = Stream_Read_BOM(stream, NULL);

            linenum = 1;
            if (NT_SUCCESS(status))
                status = Conf_Read_Sections(stream, &data, &linenum, TRUE);
            if (status == STATUS_END_OF_FILE)
                status = STATUS_SUCCESS;

            Stream_Close(stream);

            if (! NT_SUCCESS(status))
                Log_Msg_Session(MSG_CONF_BAD_TMPL_FILE, 0, NULL, session_id);
        }
    }

    // The staging pool can be retired by another reload as soon as we publish.
    Mem_Free(path, path_len);

    //
    // merge templates
    //

    if (NT_SUCCESS(status)) {
        status = Conf_Merge_AllTemplates(&data, session_id);
        linenum = 0;
    }

    //
    // import existing virtual sections
    //

    Conf_AdjustUseCount(TRUE);
    __try {
        KIRQL irql;
        KeRaiseIrql(APC_LEVEL, &irql);
        ExAcquireResourceExclusiveLite(Conf_Lock, TRUE);
        // The pin prevents mutation before this snapshot is registered.
        snapshot->valid = TRUE;
        List_Insert_After(&Conf_VirtualSnapshots, NULL, snapshot);
        snapshot->registered = TRUE;
        ExReleaseResourceLite(Conf_Lock);
        KeLowerIrql(irql);

        if (NT_SUCCESS(status) && Conf_Data.pool) {

            // Live sections and local settings are prepended to their lists.
            // Replay oldest first to retain both list order and keyed append order.
            for (CONF_SECTION* old = List_Tail(&Conf_Data.sections); old; old = List_Prev(old)) {
                if (!old->is_virtual)
                    continue;
                if (Conf_Find_Sections(&data, old->name)) {
                    status = STATUS_OBJECT_NAME_COLLISION;
                    break;
                }
                CONF_SECTION* copy = Conf_Add_Sections(&data, old->name, TRUE);
                if (!copy) {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                    break;
                }
                copy->is_virtual = TRUE;
                for (CONF_SETTING* item = List_Tail(&old->settings); item; item = List_Prev(item)) {
                    if (!item->owner &&
                            !Conf_Add_Setting(&data, copy, item->name, item->value, TRUE, NULL, NULL)) {
                        status = STATUS_INSUFFICIENT_RESOURCES;
                        break;
                    }
                }
                if (!NT_SUCCESS(status))
                    break;
            }

            // Resolve once, after all virtual definitions have been restored.
            for (CONF_SECTION* copy = List_Head(&data.sections);
                    NT_SUCCESS(status) && copy && copy->is_virtual; copy = List_Next(copy)) {
                status = Conf_Merge_Templates(&data, session_id, copy, copy, copy->name);
            }
        }
    } __finally {
        Conf_AdjustUseCount(FALSE);
    }

    //
    // if read successfully, replace existing configuration
    //

    if (NT_SUCCESS(status)) {

        BOOLEAN done = FALSE;
        while (! done) {

            KIRQL irql;
            KeRaiseIrql(APC_LEVEL, &irql);
            ExAcquireResourceExclusiveLite(Conf_Lock, TRUE);

            // Validate and publish atomically, including after reader waits.
            if (! snapshot->valid) {
                *retry = TRUE;
                done = TRUE; // discard this entire private stage before retrying
            } else if (Conf_Data.use_count == 0) {

                Conf_InvalidateVirtualSnapshots();
                pool = Conf_Data.pool;
                memcpy(&Conf_Data, &data, sizeof(CONF_DATA));

                done = TRUE;
            }

            ExReleaseResourceLite(Conf_Lock);
            KeLowerIrql(irql);

            if (! done)
                ZwYieldExecution();
        }
    }

    if (missing_global && NT_SUCCESS(status) && !*retry)
        Log_Msg_Session(MSG_1418, NULL, NULL, session_id);

    if (pool)
        Pool_Delete(pool);  // may be either data.pool or old Conf_Data.pool

    //
    // Possible error values through Conf_Read_* functions:
    //
    // STATUS_BUFFER_OVERFLOW   (80000005) line too long
    // STATUS_TOO_MANY_COMMANDS (C00000C1) too many lines in file
    // STATUS_INVALID_PARAMETER (C000000D) syntax error
    //

    if (! NT_SUCCESS(status)) {
        RtlStringCbPrintfW(linenum_str, sizeof(linenum_str), L"%d", linenum);
        //DbgPrint("Conf error %X at line %d (%S)\n", status, linenum, linenum_str);
        if (status == STATUS_BUFFER_OVERFLOW) {
            Log_Msg_Session(
                MSG_CONF_LINE_TOO_LONG, linenum_str, NULL, session_id);
        } else if (status == STATUS_TOO_MANY_COMMANDS) {
            Log_Msg_Session(
                MSG_CONF_FILE_TOO_LONG, linenum_str, NULL, session_id);
        } else if (status == STATUS_INVALID_PARAMETER) {
            Log_Msg_Session(
                MSG_CONF_SYNTAX_ERROR, linenum_str, NULL, session_id);
        } else {
            Log_Status_Ex_Session(
                MSG_CONF_READ, 0, status, linenum_str, session_id);
        }
    }

    //
    // cache some config
    //

    Log_LogMessageEvents = Conf_Get_Boolean(NULL, L"LogMessageEvents", 0, FALSE);

    return status;
}


//---------------------------------------------------------------------------
// Conf_Find_Sections
//---------------------------------------------------------------------------


_FX CONF_SECTION* Conf_Find_Sections(CONF_DATA* data, const WCHAR* section_name)
{
    CONF_SECTION *section;
    section = map_get(&data->sections_map, section_name);
	return section;
}


//---------------------------------------------------------------------------
// Ordered setting index
//---------------------------------------------------------------------------


typedef struct _CONF_SETTING_GROUP {
    ULONG count;
    ULONG capacity;
    ULONG local_count;
    union {
        CONF_SETTING* single;
        CONF_SETTING** entries;
    };
} CONF_SETTING_GROUP;


// Store the key in the map node so removing the first occurrence cannot
// invalidate it. Retain the original string hash and comparison semantics.
_FX unsigned int Conf_SettingHash(const void* key, size_t size)
{
    const WCHAR* name = key;
    return str_map_hash(&name, size);
}


_FX void Conf_InitSettings(CONF_DATA* data, CONF_SECTION* section)
{
    List_Init(&section->settings);
    map_init(&section->settings_map, data->pool);
    section->settings_map.func_key_size = map_wcssize;
    section->settings_map.func_match_key = map_wcsimatch;
    section->settings_map.func_hash_key = Conf_SettingHash;
}


_FX CONF_SETTING* Conf_GroupAt(CONF_SETTING_GROUP* group, ULONG index)
{
    return group->capacity ? group->entries[index] : group->single;
}


_FX void Conf_FreeEntries(CONF_SETTING_GROUP* group)
{
    if (group->capacity)
        Mem_Free(group->entries, group->capacity * sizeof(CONF_SETTING*));
}


_FX void Conf_ClearIndex(CONF_SECTION* section)
{
    map_iter_t iter = map_iter();
    while (map_next(&section->settings_map, &iter))
        Conf_FreeEntries(iter.value);
    map_clear(&section->settings_map);
}


_FX CONF_SETTING_GROUP* Conf_IndexSetting(CONF_DATA* data, CONF_SECTION* section,
    CONF_SETTING* setting, const CONF_MERGE_CACHE* cache)
{
    HASH_MAP* map = &section->settings_map;
    // The setting hash preserves case. Only exact names can skip the lookup.
    BOOLEAN cached = cache && cache->name && wcscmp(cache->name, setting->name) == 0;
    CONF_SETTING_GROUP* group = cached ? cache->group : map_get(map, setting->name);
    if (!group) {
        group = map_insert(map, setting->name, NULL, sizeof(CONF_SETTING_GROUP));
        if (!group)
            return NULL;
        group->single = setting;
        group->count = 1;
        group->local_count = setting->owner ? 0 : 1;
        return group;
    }

    if (group->count >= group->capacity) {
        if (group->count > MAXULONG / sizeof(CONF_SETTING*) / 2)
            return NULL;
        // Skip the two-slot allocation when moving out of inline storage.
        ULONG capacity = group->capacity ? group->count * 2 : 4;
        CONF_SETTING** entries = Mem_Alloc(data->pool, capacity * sizeof(CONF_SETTING*));
        if (!entries)
            return NULL;
        if (group->capacity) {
            memcpy(entries, group->entries, group->count * sizeof(CONF_SETTING*));
            Conf_FreeEntries(group);
        } else
            entries[0] = group->single;
        group->entries = entries;
        group->capacity = capacity;
    }

    // Local values retain append order ahead of the inherited suffix.
    ULONG pos = setting->owner ? group->count : group->local_count++;
    if (pos < group->count)
        memmove(group->entries + pos + 1, group->entries + pos,
            (group->count - pos) * sizeof(CONF_SETTING*));
    group->entries[pos] = setting;
    ++group->count;
    return group;
}


_FX CONF_SECTION* Conf_Add_Sections(
    CONF_DATA* data, const WCHAR* section_name, BOOLEAN insert)
{
	CONF_SECTION *section;

    section = Mem_Alloc(data->pool, sizeof(CONF_SECTION));
    if (! section)
        return NULL;

    section->from_template = FALSE;
    section->is_virtual = FALSE;
    section->include_path = NULL;

    section->name = Mem_AllocString(data->pool, section_name);
    if (!section->name) {
        Mem_Free(section, sizeof(CONF_SECTION));
        return NULL;
    }

    Conf_InitSettings(data, section);

    if (!map_insert(&data->sections_map, section->name, section, 0)) {
        map_clear(&section->settings_map);
        Mem_FreeString(section->name);
        Mem_Free(section, sizeof(CONF_SECTION));
        return NULL;
    }
    if (insert) // Virtual sections precede installed templates.
        List_Insert_Before(&data->sections, NULL, section);
    else
        List_Insert_After(&data->sections, NULL, section);

    return section;
}


//---------------------------------------------------------------------------
// Conf_Read_Header
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Read_Header(
    STREAM *stream, CONF_DATA *data, WCHAR *line, WCHAR** name)
{
    WCHAR *ptr;

    //
    // extract the section name from the section name
    //

    if (line[0] != L'[') {
        return STATUS_INVALID_PARAMETER;
    }
    ptr = &line[1];
    while (*ptr && *ptr != L']')
        ++ptr;
    if (*ptr != L']') {
        return STATUS_INVALID_PARAMETER;
    }
    *ptr = L'\0';

    if (_wcsnicmp(&line[1], Conf_UserSettings_, 13) == 0) {
        if (! line[14]) {
            return STATUS_INVALID_PARAMETER;
        }
    } else if (_wcsnicmp(&line[1], Conf_Template_, 9) == 0) {
        if (! line[10]) {
            return STATUS_INVALID_PARAMETER;
        }
    } else if (! Box_IsValidName(&line[1])) {
        return STATUS_INVALID_PARAMETER;
    }

    *name = &line[1];
	return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// Conf_Read_Sections
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Read_Sections(
    STREAM *stream, CONF_DATA *data, int *linenum, BOOLEAN from_template)
{
    const int line_len = (CONF_LINE_LEN + 2) * sizeof(WCHAR);
    NTSTATUS status;
    WCHAR *line;
    CONF_SECTION *section;
    WCHAR* name;

    line = Mem_Alloc(data->pool, line_len);
    if (! line)
        return STATUS_INSUFFICIENT_RESOURCES;

    status = Conf_Read_Line(stream, line, linenum);
    //DbgPrint("Conf_Read_Line (%d/%X) --> %S\n", *linenum, status, line);
    while (NT_SUCCESS(status)) {

        status = Conf_Read_Header(stream, data, line, &name);
        if (!NT_SUCCESS(status))
            break;

        //
        // find an existing section by that name or create a new one
        //

        section = Conf_Find_Sections(data, name);
        if (!section) {

            section = Conf_Add_Sections(data, name, FALSE);
            if (!section) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }

            section->from_template = from_template;
        }

        //
        // read settings for this section
        //

        status = Conf_Read_Settings(stream, data, section, line, linenum);
    }

    Mem_Free(line, line_len);

    return status;
}


//---------------------------------------------------------------------------
// Conf_Add_Setting
//---------------------------------------------------------------------------


_FX CONF_SETTING* Conf_Add_Setting(
    CONF_DATA *data, CONF_SECTION *section, 
    const WCHAR* setting_name, const WCHAR* value, BOOLEAN insert, CONF_SETTING* owner,
    CONF_MERGE_CACHE* cache)
{
    CONF_SETTING* setting;

    ULONG bytes = sizeof(CONF_SETTING);
    SIZE_T name_bytes = 0, value_bytes = 0;
    if (owner) {
        // Merge resolves direct sources in this pool. Virtual replay copies
        // locals from the old generation before resolving any templates.
        if (owner->owner || !owner->ref_count || owner->ref_count == MAXULONG)
            return NULL;
    } else {
        SIZE_T name_len = wcslen(setting_name);
        SIZE_T value_len = wcslen(value);
        // Live updates can exceed the INI line limit. Leave room for both
        // terminators and the debug guards added by Mem_AllocEx.
        const SIZE_T max_chars = (MAXULONG - sizeof(CONF_SETTING) - 128) / sizeof(WCHAR) - 2;
        if (name_len > max_chars || value_len > max_chars - name_len)
            return NULL;

        name_bytes = (name_len + 1) * sizeof(WCHAR);
        value_bytes = (value_len + 1) * sizeof(WCHAR);
        bytes += (ULONG)(name_bytes + value_bytes);
    }
    setting = Mem_Alloc(data->pool, bytes);
    if (!setting)
        return NULL;

    setting->allocation_size = bytes;
    setting->owner = owner;
    setting->ref_count = owner ? 0 : 1;
    if (owner) {
        ++owner->ref_count;
        setting->name = owner->name;
        setting->value = owner->value;
    } else {
        setting->name = (WCHAR*)(setting + 1);
        setting->value = (WCHAR*)((UCHAR*)setting->name + name_bytes);
        memcpy(setting->name, setting_name, name_bytes);
        memcpy(setting->value, value, value_bytes);
    }
    CONF_SETTING_GROUP* group = Conf_IndexSetting(data, section, setting, cache);
    if (!group) {
        Conf_FreeSetting(setting);
        return NULL;
    }
    if (cache) {
        cache->name = setting->name;
        cache->group = group;
    }
    if (insert)
        List_Insert_Before(&section->settings, NULL, setting);
    else
        List_Insert_After(&section->settings, NULL, setting);

    return setting;
}


//---------------------------------------------------------------------------
// Conf_Read_Settings
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Read_Settings(
    STREAM *stream, CONF_DATA *data, CONF_SECTION *section,
    WCHAR *line, int *linenum)
{
    NTSTATUS status;
    WCHAR *ptr;
    WCHAR *value;
    CONF_SETTING *setting;

    while (1) {

        status = Conf_Read_Line(stream, line, linenum);
        if (! NT_SUCCESS(status))
            break;

        if (line[0] == L'[' || line[0] == L']')
            break;

        // parse setting name=value

        ptr = wcschr(line, L'=');
        if ((! ptr) || ptr == line) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        value = &ptr[1];

        // eliminate trailing whitespace in the setting name

        while (ptr > line) {
            --ptr;
            if (*ptr > 32) {
                ++ptr;
                break;
            }
        }
        *ptr = L'\0';

        // eliminate leading and trailing whitespace in value

        while (*value <= 32) {
            if (! (*value))
                break;
            ++value;
        }

        if (*value == L'\0') {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ptr = value + wcslen(value);
        while (ptr > value) {
            --ptr;
            if (*ptr > 32) {
                ++ptr;
                break;
            }
        }
        *ptr = L'\0';

        //
        // add the new setting
        //

		setting = Conf_Add_Setting(data, section, line, value, FALSE, NULL, NULL);
        if (! setting) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
    }

    return status;
}


//---------------------------------------------------------------------------
// Conf_Read_Line
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Read_Line(STREAM *stream, WCHAR *line, int *linenum)
{
    NTSTATUS status;
    WCHAR *ptr;
    USHORT ch;

    while (1) {

        // skip leading control and whitespace characters
        while (1) {
            status = Stream_Read_Wchar(stream, &ch);
            if ((! NT_SUCCESS(status)) || (ch > 32 && ch < 0xFE00))
                break;
            if (ch == L'\r')
                continue;
            if (ch == L'\n') {
                if ((++(*linenum)) > CONF_MAX_LINES) {
                    status = STATUS_TOO_MANY_COMMANDS;
                    break;
                }
            }
        }
        if (! NT_SUCCESS(status)) {
            *line = L'\0';
            break;
        }

        // read characters until hitting the newline mark
        ptr = line;
        while (1) {
            *ptr = ch;
            ++ptr;
            if (ptr - line == CONF_LINE_LEN)
                status = STATUS_BUFFER_OVERFLOW;
            else
                status = Stream_Read_Wchar(stream, &ch);
            if ((! NT_SUCCESS(status)) || ch == L'\n' || ch == L'\r')
                break;
        }

        // remove all trailing control and whitespace characters
        while (ptr > line) {
            --ptr;
            if (*ptr > 32) {
                ++ptr;
                break;
            }
        }
        *ptr = L'\0';

        // don't report end-of-file if we have data to return
        if (ptr > line && status == STATUS_END_OF_FILE)
            status = STATUS_SUCCESS;

        // if we are about to successfully return a comment line,
        // then discard the line and restart from the top
        if (status == STATUS_SUCCESS && *line == L'#')
            continue;

        break;
    }

    return status;
}


//---------------------------------------------------------------------------
// Conf_Get_Section
//---------------------------------------------------------------------------


_FX CONF_SECTION* Conf_Get_Section(
    CONF_DATA* data, const WCHAR* section_name)
{
    //
    // lookup the template section in the hash map
    //

    return map_get(&data->sections_map, section_name);
}


//---------------------------------------------------------------------------
// Conf_Import_Includes
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Import_Includes(CONF_DATA *data, ULONG session_id, const WCHAR* include_path)
{
    NTSTATUS status;
    ULONG path_len = 0;
    const WCHAR *path = NULL;
    ULONG path_offset = 0;
    UNICODE_STRING DirectoryPath;
    OBJECT_ATTRIBUTES ObjectAttributes;
    HANDLE DirectoryHandle = NULL;
    IO_STATUS_BLOCK IoStatusBlock;
    ULONG BufferSize = 1024;
    PVOID Buffer = NULL;
	
	path_len = (wcslen(include_path) + 6 + BOXNAME_COUNT + 4) * sizeof(WCHAR); // \??\C:\...\RootPath\BoxName.ini
    path = Mem_Alloc(data->pool, path_len);
    if (!path) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto finish;
    }

    if (*include_path == L'\\')
        wcscpy((WCHAR*)path, include_path);
    else {
        wcscpy((WCHAR*)path, L"\\??\\");
        wcscat((WCHAR*)path, include_path);
        path_offset = 4;
    }
 
	DirectoryPath.Buffer = (WCHAR*)path;
	DirectoryPath.Length = (USHORT)wcslen((WCHAR*)path) * sizeof(WCHAR);
	DirectoryPath.MaximumLength = (USHORT)path_len;
	while (DirectoryPath.Length > (8*sizeof(WCHAR)) && (DirectoryPath.Buffer[DirectoryPath.Length / sizeof(WCHAR) - 1] == L'\\' 
                                                     || DirectoryPath.Buffer[DirectoryPath.Length / sizeof(WCHAR) - 1] == L'*'))
		DirectoryPath.Length -= sizeof(WCHAR); // remove trailing backslashes and wildcards
    InitializeObjectAttributes(&ObjectAttributes, &DirectoryPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&DirectoryHandle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &ObjectAttributes, &IoStatusBlock,
        NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

    if (!NT_SUCCESS(status))
        goto finish;

	Buffer = Mem_Alloc(data->pool, BufferSize);
    if (!Buffer) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto finish;
    }

    for(;;) {

        status = ZwQueryDirectoryFile(DirectoryHandle, NULL, NULL, NULL, &IoStatusBlock,
            Buffer, BufferSize, FileDirectoryInformation, FALSE, NULL, FALSE );
        if(!NT_SUCCESS(status))
            break;

        PFILE_DIRECTORY_INFORMATION FileInfo = (PFILE_DIRECTORY_INFORMATION)Buffer;
        for(;;) {

            if(FileInfo->FileNameLength/sizeof(WCHAR) > BOXNAME_COUNT + 4 || FileInfo->FileNameLength/sizeof(WCHAR) < 5)
                goto next; // the filename is to long or to short, skip this file

			DirectoryPath.Buffer[DirectoryPath.Length / sizeof(WCHAR)] = L'\\';
			memcpy(&DirectoryPath.Buffer[DirectoryPath.Length / sizeof(WCHAR) + 1], FileInfo->FileName, FileInfo->FileNameLength);
			DirectoryPath.Buffer[(DirectoryPath.Length + sizeof(WCHAR) + FileInfo->FileNameLength) / sizeof(WCHAR)] = 0;

            //DbgPrint("File: %.*S\n", FileInfo->FileNameLength/sizeof(WCHAR), FileInfo->FileName);
            //DbgPrint("File: %S\n", DirectoryPath.Buffer + path_offset);
            Conf_Import_Include(data, session_id, DirectoryPath.Buffer + path_offset, TRUE);

        next:
            if(!FileInfo->NextEntryOffset)
                break;
            FileInfo = (PFILE_DIRECTORY_INFORMATION)((PUCHAR)FileInfo + FileInfo->NextEntryOffset);
        }
    }

    if (status == STATUS_NO_MORE_FILES)
        status = STATUS_SUCCESS;

finish:

    if (path && path_len)
        Mem_Free((WCHAR*)path, path_len);

    if(DirectoryHandle)
        ZwClose(DirectoryHandle);

    if(Buffer)
        Mem_Free((WCHAR*)Buffer, BufferSize);

    if (!NT_SUCCESS(status))
        Log_Status_Ex_Session(MSG_1413, 0, status, include_path, session_id);

    return status;
}


//---------------------------------------------------------------------------
// Conf_Import_Include
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Import_Include(CONF_DATA *data, ULONG session_id, const WCHAR* include_path, BOOLEAN fromWildCard)
{
    const int line_len = (CONF_LINE_LEN + 2) * sizeof(WCHAR);
    NTSTATUS status;
    int msg = MSG_1414;
    WCHAR *line;
    ULONG path_len = 0;
    const WCHAR *path = NULL;
    STREAM *stream = NULL;
    int linenum = 0;
    CONF_SECTION *section = NULL;
    WCHAR* name = NULL;
    CONF_SETTING *setting;

    if(*include_path == L'\\')
        path = include_path;
    else {
		path_len = (wcslen(include_path) + 5) * sizeof(WCHAR);
        path = Mem_Alloc(data->pool, path_len);
        if (!path) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto finish;
        }

        wcscpy((WCHAR*)path, L"\\??\\");
        wcscat((WCHAR*)path, include_path);
    }

	//DbgPrint("Conf_Import_Include: %S\n", path);
	WCHAR* file_name = wcsrchr(path, L'\\');
    if (!file_name) { // must be a full path
        status = STATUS_OBJECT_NAME_INVALID;
		goto finish;
    }
	WCHAR* dot = wcschr(++file_name, L'.'); // ++ skip L'\\'
    if (!dot) { // an extension must be present, no matter what but something must be there
        if(fromWildCard) status = STATUS_SUCCESS; // fail silently for folders
        else status = STATUS_OBJECT_NAME_INVALID;
        goto finish;
    }
    if (_wcsicmp(dot, L".ini") != 0) {
        if(fromWildCard) status = STATUS_SUCCESS; // not an ini fail silen
        else status = STATUS_OBJECT_NAME_INVALID;
        goto finish;
    }
	SIZE_T file_name_len = dot - file_name;
	//DbgPrint("Conf_Import_Include: %.*S\n", file_name_len, file_name);

    status = Stream_Open(
        &stream, path,
        FILE_GENERIC_READ, 0, FILE_SHARE_READ, FILE_OPEN, 0);

    if (!NT_SUCCESS(status))
        goto finish;
        
    line = Mem_Alloc(data->pool, line_len);
    if (! line)
        status = STATUS_INSUFFICIENT_RESOURCES;

    if (NT_SUCCESS(status))
        status = Stream_Read_BOM(stream, NULL);

    if (NT_SUCCESS(status))
        status = Conf_Read_Line(stream, line, &linenum);

    if (NT_SUCCESS(status)) 
        status = Conf_Read_Header(stream, data, line, &name);
        
    //
	// An imported box must contain one section with the same name as the file
    //

    if (NT_SUCCESS(status)) {
        if (_wcsnicmp(name, file_name, file_name_len) != 0 || name[file_name_len] != 0)
        {
            msg = MSG_1415;
            status = STATUS_OBJECT_NAME_INVALID;
        }
    }

    if (NT_SUCCESS(status)) {

        section = Conf_Find_Sections(data, name);

        if (section) {
            msg = MSG_1416;
            status = STATUS_OBJECT_NAME_COLLISION;
        }
        else {

            section = Conf_Add_Sections(data, name, FALSE);
            if (!section)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }
    }
        
    if (NT_SUCCESS(status)) {

		section->include_path =  Mem_AllocString(data->pool, include_path);

        status = section->include_path ? Conf_Read_Settings(stream, data, section, line, &linenum)
                                       : STATUS_INSUFFICIENT_RESOURCES;

        //
        // An include must contain exactly one section, those Conf_Read_Settings must end on STATUS_END_OF_FILE
        //

        if (status == STATUS_END_OF_FILE)
            status = STATUS_SUCCESS;
        else if(NT_SUCCESS(status))
            status = STATUS_TOO_MANY_SESSIONS;

        //
        // An imported box has its FileRootPath set to the path of the include file
        //

        if (NT_SUCCESS(status) || status == STATUS_TOO_MANY_SESSIONS) {
            *dot = 0;
            setting = Conf_Add_Setting(data, section, L"FileRootPath", path, TRUE, NULL, NULL);
            *dot = L'.';
            if(!setting)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }

        //
        // Drop the section if something went wrong, except if there were additional sections,
		// for future extensibility and forwards compatibility we tolerate that case.
        //

        if (!NT_SUCCESS(status) && status != STATUS_TOO_MANY_SESSIONS)
            Conf_Drop_Section(data, section);
    }

    if (line) Mem_Free(line, line_len);

    Stream_Close(stream);

finish:

    if (path && path_len)
        Mem_Free((WCHAR*)path, path_len);

    if (!NT_SUCCESS(status))
        Log_Status_Ex_Session(msg, 0, status, include_path, session_id);

    return status;
}


//---------------------------------------------------------------------------
// Conf_Import_AllIncludes
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Import_AllIncludes(CONF_DATA *data, ULONG session_id)
{
    CONF_SETTING *setting;

    CONF_SECTION* section = Conf_Get_Section(data, Conf_GlobalSettings);
	if (!section)
		return STATUS_OBJECT_NAME_NOT_FOUND;

    CONF_SETTING_GROUP* group = map_get(&section->settings_map, Conf_ImportBox);
    for (ULONG i = 0; group && i < group->count; ++i) {
        setting = Conf_GroupAt(group, i);

        //
		// import include, don't break on error, continue with next include
        //

		SIZE_T len = wcslen(setting->value);
		if (len > 2 && (setting->value[len - 1] == L'\\' || setting->value[len - 1] == L'*')) {
		
            Conf_Import_Includes(data, session_id, setting->value);
		}
        else {

            Conf_Import_Include(data, session_id, setting->value, FALSE);
        }
    }

    return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// Conf_Merge_AllTemplates
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Merge_AllTemplates(CONF_DATA *data, ULONG session_id)
{
    NTSTATUS status;
    CONF_SECTION *sandbox;

    CONF_SECTION* global = Conf_Get_Section(data, Conf_GlobalSettings);
    if (global) {
        status = Conf_Merge_Templates(data, session_id, global, global, Conf_GlobalSettings);
        if (!NT_SUCCESS(status))
            return status;

        CONF_SECTION* common = Conf_Get_Section(data, Conf_DefaultTemplates);
        if (common) {
            status = Conf_Merge_Templates(data, session_id, global, common, Conf_DefaultTemplates);
            if (!NT_SUCCESS(status))
                return status;
        }
    }

    //
    // scan sections to find a sandbox section
    //

    sandbox = List_Head(&data->sections);
    while (sandbox) {

        CONF_SECTION *next_sandbox = List_Next(sandbox);

        //
        // break once the template section starts
        //

        if (sandbox->from_template) {
            // we can break because template sections come after
            // all non-template sections
            break;
        }

        //
        // skip the global section, skip any local template sections and user settings sections
        //

        if (_wcsicmp(sandbox->name, Conf_GlobalSettings)     == 0 ||
            _wcsnicmp(sandbox->name, Conf_Template_, 9)      == 0 || // Template_ or Template_Local_
            _wcsnicmp(sandbox->name, Conf_UserSettings_, 13) == 0) {

            sandbox = next_sandbox;
            continue;
        }

        //
        // scan the section for a Template=Xxx setting
        //

        status = Conf_Merge_Templates(data, session_id, sandbox, sandbox, sandbox->name);

        if (! NT_SUCCESS(status))
            return status;

        //
        // advance to next sandbox section
        //

        sandbox = next_sandbox;
    }

    return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// Conf_Merge_Templates
//---------------------------------------------------------------------------


typedef struct _CONF_TEMPLATE_REF {
    LIST_ELEM list_elem;
    struct _CONF_TEMPLATE_REF* parent;
    const WCHAR* name;
    CONF_SECTION* source;
} CONF_TEMPLATE_REF;


_FX BOOLEAN Conf_QueueTemplate(CONF_DATA* data, LIST* pending,
    CONF_TEMPLATE_REF* parent, const WCHAR* name)
{
    CONF_TEMPLATE_REF* ref = Mem_Alloc(data->pool, sizeof(CONF_TEMPLATE_REF));
    if (!ref)
        return FALSE;
    ref->parent = parent;
    ref->name = name;
    ref->source = NULL;
    List_Insert_After(pending, NULL, ref);
    return TRUE;
}


_FX NTSTATUS Conf_Merge_Templates(
    CONF_DATA *data, ULONG session_id, CONF_SECTION* sandbox,
    CONF_SECTION* section, const WCHAR* name)
{
    LIST pending;
    List_Init(&pending);
    NTSTATUS status = STATUS_SUCCESS;
    // This merge only appends to one destination. Map resizes relink nodes
    // without moving their groups, and source names live through the merge.
    CONF_MERGE_CACHE cache = { 0 };
    CONF_SETTING_GROUP* group = map_get(&section->settings_map, Conf_Template);
    for (ULONG i = 0; group && i < group->count; ++i) {
        CONF_SETTING* setting = Conf_GroupAt(group, i);
        if (!Conf_QueueTemplate(data, &pending, NULL, setting->value)) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
    }

    // Keep the original breadth-first order. Only a repeat on this path
    // is a cycle, independent branches may intentionally use the same template.
    CONF_TEMPLATE_REF* ref;
    for (ref = List_Head(&pending); NT_SUCCESS(status) && ref; ref = List_Next(ref)) {
        WCHAR section_name[130];
        if (wcslen(ref->name) < 119) {
            wcscpy(section_name, Conf_Template_);
            wcscat(section_name, ref->name);
            ref->source = Conf_Get_Section(data, section_name);
        }
        if (!ref->source) {
            Log_Msg_Session(MSG_CONF_MISSING_TMPL, name, ref->name, session_id);
            continue;
        }
        CONF_TEMPLATE_REF* ancestor = ref->parent;
        while (ancestor && ancestor->source != ref->source)
            ancestor = ancestor->parent;
        if (ancestor || ref->source->name == sandbox->name) {
            Log_Msg_Session(MSG_1417, name, ref->name, session_id);
            continue;
        }

        for (CONF_SETTING* item = List_Head(&ref->source->settings); item; item = List_Next(item)) {
            // A virtual definition may already have expanded its nested references.
            if (item->owner || _wcsnicmp(item->name, Conf_Tmpl, 5) == 0)
                continue;
            CONF_SETTING* copy = Conf_Add_Setting(data, sandbox, NULL, NULL, FALSE, item, &cache);
            if (!copy) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            // DefaultTemplates is a separate source. Its copies never extend that source.
            if (section == sandbox && group && cache.group == group &&
                    !Conf_QueueTemplate(data, &pending, ref, copy->value)) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
        }
    }

    while ((ref = List_Head(&pending)) != NULL) {
        List_Remove(&pending, ref);
        Mem_Free(ref, sizeof(CONF_TEMPLATE_REF));
    }
    return status;
}


//---------------------------------------------------------------------------
// Conf_Get_Helper
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_Get_Helper(
    const WCHAR *section_name, const WCHAR *setting_name,
    ULONG *index, BOOLEAN skip_tmpl)
{
    *index &= CONF_INDEX_MASK;
    CONF_SECTION* section = Conf_Find_Sections(&Conf_Data, section_name);
    if (!section || (skip_tmpl && section->from_template))
        return NULL;
    CONF_SETTING_GROUP* group = map_get(&section->settings_map, setting_name);
    if (!group)
        return NULL;

    ULONG count = skip_tmpl ? group->local_count : group->count;
    if (*index >= count) {
        // Conf_GetEx continues at this ordinal in GlobalSettings.
        *index -= count;
        return NULL;
    }
    CONF_SETTING* setting = Conf_GroupAt(group, *index);
    *index = setting->owner ? CONF_GET_NO_TEMPLS : 0;
    return setting->value;
}


//---------------------------------------------------------------------------
// Conf_Get_Section_Name
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_Get_Section_Name(ULONG index, BOOLEAN skip_tmpl)
{
    WCHAR *value;
    CONF_SECTION *section;

    value = NULL;

    section = List_Head(&Conf_Data.sections);
    while (section) {
        CONF_SECTION *next_section = List_Next(section);

		//DbgPrint("Examining section at %X name %S\n", section, section->name);
        if (_wcsicmp(section->name, Conf_GlobalSettings) == 0) {
            section = next_section;
            continue;
        }
        if (skip_tmpl && section->from_template) {
            // we can break because template sections come after
            // all non-template sections
            break;
        }
        if (index == 0) {
            value = section->name;
            break;
        }

        --index;
        section = next_section;
    }

    return value;
}


//---------------------------------------------------------------------------
// Conf_Get_Setting_Name
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_Get_Setting_Name(
    const WCHAR *section_name, ULONG index, BOOLEAN skip_tmpl)
{
    WCHAR *value;
    CONF_SECTION *section;
    CONF_SETTING *setting, *setting2;
    BOOLEAN dup;

    value = NULL;

    //
    // lookup the section in the hash map
    //

    section = map_get(&Conf_Data.sections_map, section_name);
    if (skip_tmpl && section && section->from_template)
        section = NULL;

    if (section) {
        setting = List_Head(&section->settings);
        while (setting) {

            if (skip_tmpl && setting->owner) {
                // we can break because template settings come after
                // all non-template settings
                break;
            }

            //
            // check if we already processed this name
            //

            dup = FALSE;
            setting2 = List_Head(&section->settings);
            while (setting2 && setting2 != setting) {
                if (_wcsicmp(setting2->name, setting->name) == 0) {
                    dup = TRUE;
                    break;
                } else
                    setting2 = List_Next(setting2);
            }

            if (! dup) {
                if (index == 0) {
                    value = setting->name;
                    break;
                } else
                    --index;
            }

            setting = List_Next(setting);
        }
    }

    return value;
}


//---------------------------------------------------------------------------
// Conf_Get_Helper
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_Get_Prop(
    const WCHAR *section_name, const WCHAR *setting_name)
{
    const WCHAR *value;
    CONF_SECTION *section;
    CONF_SETTING *setting;

    value = NULL;

    //
    // lookup the section in the hash map
    //

    section = map_get(&Conf_Data.sections_map, section_name);

    if (!section)
        return NULL;
    
    if (_wcsicmp(setting_name, Conf_IsVirtual) == 0) {

		value = section->is_virtual ? Conf_Y : Conf_N;

    } else if (_wcsicmp(setting_name, Conf_IniLocation) == 0) {

        value = section->include_path;
    }

    return value;
}


//---------------------------------------------------------------------------
// Conf_GetEx
// Borrowed results follow the Conf_Get pin-through-final-use contract,
// including names and properties returned without copying.
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_GetEx(
    const WCHAR *section, const WCHAR *setting, ULONG* index)
{
    const WCHAR *value;
    BOOLEAN have_section;
    ULONG section_length;
    BOOLEAN have_setting;
    BOOLEAN check_global;
    BOOLEAN skip_tmpl;
    KIRQL irql;

    value = NULL;
    have_section = (section && section[0]);
    have_setting = (setting && setting[0]);
    skip_tmpl = ((*index & CONF_GET_NO_TEMPLS) != 0);

    KeRaiseIrql(APC_LEVEL, &irql);
    ExAcquireResourceSharedLite(Conf_Lock, TRUE);

    if ((! have_section) && have_setting &&
            _wcsicmp(setting, Conf_IniLocation) == 0) {

        // return "H" if configuration file was found in the Sandboxie
        // home directory, or "W" if it was found in Windows directory

        if (Conf_Data.path) value = Conf_Data.path; // special case when custom path set in registry
        else value = (Conf_Data.home) ? Conf_H : Conf_W; // regular case

    } else if ((*index & CONF_GET_PROPERTY) != 0) { // Get Property

        if ((*index & CONF_INDEX_MASK) == 0) // properties are never lists
            value = Conf_Get_Prop(section, setting);

    } else if (have_setting) {

        check_global = ((*index & CONF_GET_NO_GLOBAL) == 0);

        if (section)
            value = Conf_Get_Helper(section, setting, index, skip_tmpl);

        //
        // when no value has been found for the given section
        // try getting it from the global section
        //

        if ((! value) && check_global && (!section || _wcsicmp(section, Conf_GlobalSettings) != 0)) {
            value = Conf_Get_Helper(Conf_GlobalSettings, setting, index, skip_tmpl);
			if (value) *index |= CONF_GET_NO_GLOBAL;
        }

    } else if (have_section && (! have_setting)) { // Enum Settings

        value = Conf_Get_Setting_Name(section, *index & CONF_INDEX_MASK, skip_tmpl);

    } else if ((! have_section) && (! have_setting)) { // Enum Sections

        value = Conf_Get_Section_Name(*index & CONF_INDEX_MASK, skip_tmpl);
    }

    ExReleaseResourceLite(Conf_Lock);
    KeLowerIrql(irql);

    return value;
}


//---------------------------------------------------------------------------
// Conf_Get
//---------------------------------------------------------------------------


_FX const WCHAR *Conf_Get(
    const WCHAR *section, const WCHAR *setting, ULONG index)
{
    return Conf_GetEx(section, setting, &index);
}


//---------------------------------------------------------------------------
// Conf_Get_Boolean
//---------------------------------------------------------------------------


_FX BOOLEAN Conf_Get_Boolean(
    const WCHAR *section, const WCHAR *setting, ULONG index, BOOLEAN def)
{
    const WCHAR *value;
    BOOLEAN retval;

    Conf_AdjustUseCount(TRUE);

    value = Conf_Get(section, setting, index);

    retval = def;
    if (value) {
        if (*value == 'y' || *value == 'Y')
            retval = TRUE;
        else if (*value == 'n' || *value == 'N')
            retval = FALSE;
    }

    Conf_AdjustUseCount(FALSE);

    return retval;
}


//---------------------------------------------------------------------------
// Conf_Get_Number
//---------------------------------------------------------------------------


_FX ULONG Conf_Get_Number(
    const WCHAR *section, const WCHAR *setting, ULONG index, ULONG def)
{
    const WCHAR *value;
    ULONG retval;

    Conf_AdjustUseCount(TRUE);

    value = Conf_Get(section, setting, index);

    retval = def;
    if (value) {

        NTSTATUS status;
        UNICODE_STRING uni;
        RtlInitUnicodeString(&uni, value);
        status = RtlUnicodeStringToInteger(&uni, 10, &retval);
        if (! NT_SUCCESS(status))
            retval = def;
    }

    Conf_AdjustUseCount(FALSE);

    return retval;
}


//---------------------------------------------------------------------------
// Conf_IsValidBox
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_IsValidBox(const WCHAR *section_name)
{
    CONF_SECTION *section;
    NTSTATUS status;
    KIRQL irql;

    if (     _wcsicmp(section_name, Conf_GlobalSettings)    == 0
        ||   _wcsicmp(section_name, Conf_TemplateSettings)  == 0
        ||  _wcsnicmp(section_name, Conf_Template_, 9)      == 0
        ||  _wcsnicmp(section_name, Conf_UserSettings_, 13) == 0) {

        status = STATUS_OBJECT_TYPE_MISMATCH;

    } else {

        KeRaiseIrql(APC_LEVEL, &irql);
        ExAcquireResourceSharedLite(Conf_Lock, TRUE);

        section = List_Head(&Conf_Data.sections);
        while (section) {
            if (_wcsicmp(section->name, section_name) == 0)
                break;
            section = List_Next(section);
        }

        if (! section)
            status = STATUS_OBJECT_NAME_NOT_FOUND;

        else if (section->from_template)
            status = STATUS_OBJECT_TYPE_MISMATCH;

        else
            status = STATUS_SUCCESS;

        ExReleaseResourceLite(Conf_Lock);
        KeLowerIrql(irql);
    }

    return status;
}


//---------------------------------------------------------------------------
// Conf_Api_Reload
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Api_Reload(PROCESS *proc, ULONG64 *parms)
{
    NTSTATUS status;
    ULONG flags;

    if (proc)
        return STATUS_NOT_IMPLEMENTED;

    flags = (ULONG)parms[2];

    if (flags & SBIE_CONF_FLAG_RELOAD_CERT) {
        status = MyValidateCertificate();
        goto finish;
    }

    //DbgPrint("Conf_Api_Reload\n");

    // Conf_Read already handles a missing Sandboxie.ini. A failed read
    // (including missing Templates.ini) must leave the active generation intact.
    status = Conf_Read((ULONG)parms[1]);
    if (!NT_SUCCESS(status))
        goto finish;

    //
    // Check the reconfigure drier flag and if its set, load/unload the components accordingly
    //

    if (flags & SBIE_CONF_FLAG_RECONFIGURE) {

        static volatile ULONG reconf_lock = 0;
        if (InterlockedCompareExchange(&reconf_lock, 1, 0) != 0) {
            status = STATUS_OPERATION_IN_PROGRESS;
            goto finish; // don't do anything is a reconfiguration is already in progress
        }

        BOOLEAN wpf_enabled = Conf_Get_Boolean(NULL, L"NetworkEnableWFP", 0, FALSE);
        extern BOOLEAN WFP_Enabled;
        if (WFP_Enabled != wpf_enabled) {
            if (wpf_enabled) {
                extern BOOLEAN WFP_Load(void);
                WFP_Load();
            }
            else {
                extern void WFP_Unload(void);
                WFP_Unload();
            }
        }

        BOOLEAN obj_filter_enabled = Conf_Get_Boolean(NULL, L"EnableObjectFiltering", 0, TRUE);
        if (Obj_CallbackInstalled != obj_filter_enabled && Driver_OsVersion > DRIVER_WINDOWS_VISTA) {
            if (obj_filter_enabled) {
                Obj_Load_Filter();
            }
            else {
                Obj_Unload_Filter();
            }
        }

        void Syscall_Update_Config();
        Syscall_Update_Config();

        /*
#ifdef HOOK_WIN32K
        // must be windows 10 or later
        if (Driver_OsBuild >= 14393) {
            extern ULONG Syscall_MaxIndex32;
            if (Conf_Get_Boolean(NULL, L"EnableWin32kHooks", 0, FALSE) && Syscall_MaxIndex32 == 0) {
                if(Syscall_Init_List32()){
                    Syscall_Init_Table32();
                }
            }
        }
#endif
        */

        InterlockedExchange(&reconf_lock, 0);
    }

    //
    // notify service about setting change
    //

    ULONG process_id = (ULONG)PsGetCurrentProcessId();

    Api_SendServiceMessage(SVC_CONFIG_UPDATED, sizeof(process_id), &process_id);

finish:
    return status;
}


//---------------------------------------------------------------------------
// Conf_Api_Query
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Api_Query(PROCESS *proc, ULONG64 *parms)
{
    NTSTATUS status;
    WCHAR *parm;
    ULONG *parm2;
    WCHAR section_name[70];
    WCHAR setting_name[70];
    ULONG index;
	BOOLEAN no_expand;
    const WCHAR *value1;
    WCHAR *value2;

    //
    // prepare parameters
    // 

    // parms[1] --> WCHAR [66] SectionName

    memzero(section_name, sizeof(section_name));
    parm = (WCHAR *)parms[1];
    if (parm) {
        ProbeForRead(parm, sizeof(WCHAR) * 64, sizeof(WCHAR));
        if (parm[0])
            wcsncpy(section_name, parm, 64);
        else
            parm = NULL;
    }
    if (!parm && proc)
        wcscpy(section_name, proc->box->name);

    // parms[2] --> WCHAR [66] SettingName

    memzero(setting_name, sizeof(setting_name));
    parm = (WCHAR *)parms[2];
    if (parm) {
        ProbeForRead(parm, sizeof(WCHAR) * 64, sizeof(WCHAR));
        if (parm[0])
            wcsncpy(setting_name, parm, 64);
    }

    // parms[3] --> ULONG SettingIndex

    index = 0;
    parm2 = (ULONG *)parms[3];
    if (parm2) {
        ProbeForRead(parm2, sizeof(ULONG), sizeof(ULONG));
        index = *parm2;
        if ((index & CONF_INDEX_MASK) > CONF_MAX_LINES)
            return STATUS_INVALID_PARAMETER;
    } else
        return STATUS_INVALID_PARAMETER;

    no_expand = (index & CONF_GET_NO_EXPAND) != 0;

    //
    // get value
    //

    Conf_AdjustUseCount(TRUE);

    //if(index & CONF_FLAG_DEBUG)
	//    DbgPrint("Conf_Api_Query: %S %S 0x%08X\n", section_name, setting_name, index);
    if (/*(setting_name && setting_name[0] == L'%') ||*/ (index & CONF_JUST_EXPAND))
        value1 = setting_name; // shortcut to expand a variable
    else
        value1 = Conf_GetEx(section_name, setting_name, &index);
    if (! value1) {
        status = STATUS_RESOURCE_NAME_NOT_FOUND;
        goto release_and_return;
    }

    if (no_expand)
        value2 = (WCHAR *)value1;
    else {

        // expand value.  if caller is sandboxed, use its BOX (with its
        // expand_args) for that.  otherwise, create a temporary BOX

        if (proc)
            value2 = Conf_Expand(proc->box->expand_args, value1, setting_name);
        else {

            CONF_EXPAND_ARGS *expand_args = Mem_Alloc(Driver_Pool, sizeof(CONF_EXPAND_ARGS));
            if (! expand_args) {
                status = STATUS_UNSUCCESSFUL;
                goto release_and_return;
            }

            expand_args->pool = Driver_Pool;
            expand_args->sandbox = section_name;

            UNICODE_STRING SidString;
            ULONG SessionId;
            status = Process_GetSidStringAndSessionId(NtCurrentProcess(), NULL, &SidString, &SessionId);
            if (!NT_SUCCESS(status)) {
                Mem_Free(expand_args, sizeof(CONF_EXPAND_ARGS));
                status = STATUS_UNSUCCESSFUL;
                goto release_and_return;
            }

            expand_args->sid = SidString.Buffer;
            expand_args->session = &SessionId;

            value2 = Conf_Expand(expand_args, value1, setting_name);

            RtlFreeUnicodeString(&SidString);

            Mem_Free(expand_args, sizeof(CONF_EXPAND_ARGS));
        }

        if (! value2) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto release_and_return;
        }
    }

    // write value into user buffer Output
    // parms[4] --> user buffer Output

    __try {

        UNICODE_STRING64 *user_uni = (UNICODE_STRING64 *)parms[4];
        ULONG len = (wcslen(value2) + 1) * sizeof(WCHAR);
        Api_CopyStringToUser(user_uni, value2, len);

        status = STATUS_SUCCESS;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    if (value2 != value1)
        Mem_FreeString(value2);

release_and_return:

    Conf_AdjustUseCount(FALSE);

    parm2 = (ULONG *)parms[5];
    if (parm2) {
        ProbeForWrite(parm2, sizeof(ULONG), sizeof(ULONG));
        *parm2 = (index & CONF_FLAG_MASK);
    }

    return status;
}


//---------------------------------------------------------------------------
// Setting and section cleanup
//---------------------------------------------------------------------------


_FX void Conf_FreeSetting(CONF_SETTING* setting)
{
    // Writers either own the unpublished pool or hold Conf_Lock exclusively
    // with no readers. Index entries borrow records and never release them.
    CONF_SETTING* owner = setting->owner;
    CONF_SETTING* source = owner ? owner : setting;
    if (!source->ref_count) {
        ASSERT(FALSE);
        return;
    }
    --source->ref_count;
    if (owner)
        Mem_Free(setting, setting->allocation_size);
    if (!source->ref_count)
        Mem_Free(source, source->allocation_size);
}


_FX void Conf_RemoveLocal(CONF_SECTION* section, const WCHAR* name,
    const WCHAR* value, CONF_SETTING* keep)
{
    CONF_SETTING_GROUP* group = map_get(&section->settings_map, name);
    if (!group)
        return;

    ULONG out = 0;
    for (ULONG i = 0; i < group->count; ++i) {
        CONF_SETTING* item = Conf_GroupAt(group, i);
        if (i < group->local_count && item != keep && (!value || !_wcsicmp(item->value, value))) {
            List_Remove(&section->settings, item);
            Conf_FreeSetting(item);
        } else {
            if (out != i)
                group->entries[out] = item;
            ++out;
        }
    }
    if (!out) {
        Conf_FreeEntries(group);
        map_remove(&section->settings_map, name);
    } else {
        group->local_count -= group->count - out;
        group->count = out;
    }
}


_FX void Conf_ClearSettings(CONF_SECTION* section)
{
    Conf_ClearIndex(section);
    CONF_SETTING* setting;
    while ((setting = List_Head(&section->settings)) != NULL) {
        List_Remove(&section->settings, setting);
        Conf_FreeSetting(setting);
    }
}


_FX NTSTATUS Conf_Drop_Section(CONF_DATA *data, CONF_SECTION *section)
{
    List_Remove(&data->sections, section);
    map_remove(&data->sections_map, section->name);
    Conf_ClearSettings(section);
    if (section->include_path)
        Mem_FreeString(section->include_path);
    Mem_FreeString(section->name);
    Mem_Free(section, sizeof(CONF_SECTION));
    return STATUS_SUCCESS;
}


//---------------------------------------------------------------------------
// Conf_UpdateTemplates
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_UpdateTemplates(CONF_DATA* data, CONF_SECTION* section,
    const WCHAR* setting_name, const WCHAR* value, ULONG mode)
{
    // Build a replacement index over borrowed locals. Only new items belong
    // to the staged list until the entire expansion has succeeded.
    CONF_SECTION staged = { 0 };
    staged.name = section->name;
    Conf_InitSettings(data, &staged);
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    CONF_SETTING_GROUP* target = (mode == CONF_UPDATE_VALUE || mode == CONF_REMOVE_VALUE)
        ? map_get(&section->settings_map, setting_name) : NULL;
    const WCHAR* remove_value = mode == CONF_REMOVE_VALUE ? value : NULL;
    map_iter_t iter = map_iter();
    while (map_next(&section->settings_map, &iter)) {
        CONF_SETTING_GROUP* group = iter.value;
        for (ULONG i = 0; i < group->local_count; ++i) {
            CONF_SETTING* item = Conf_GroupAt(group, i);
            if (group == target && (!remove_value || !_wcsicmp(item->value, remove_value)))
                continue;
            if (!Conf_IndexSetting(data, &staged, item, NULL))
                goto failed;
        }
    }

    CONF_SETTING* added = NULL;
    if ((mode == CONF_APPEND_VALUE || mode == CONF_UPDATE_VALUE) && value) {
        added = Conf_Add_Setting(data, &staged, setting_name, value, TRUE, NULL, NULL);
        if (!added)
            goto failed;
    }

    ULONG session_id = 0;
    MyGetSessionId(&session_id);
    status = Conf_Merge_Templates(data, session_id, &staged, &staged, section->name);
    if (!NT_SUCCESS(status))
        goto failed;
    if (section == Conf_Find_Sections(data, Conf_GlobalSettings)) {
        CONF_SECTION* common = Conf_Find_Sections(data, Conf_DefaultTemplates);
        if (common) {
            status = Conf_Merge_Templates(data, session_id, &staged, common, Conf_DefaultTemplates);
            if (!NT_SUCCESS(status))
                goto failed;
        }
    }

    // The original list retains its local enumeration order, including
    // synthetic imported roots whose list and lookup positions differ.
    CONF_SETTING* item = List_Head(&section->settings);
    while (item) {
        CONF_SETTING* next = List_Next(item);
        if (item->owner || (target && map_get(&section->settings_map, item->name) == target &&
                (!remove_value || !_wcsicmp(item->value, remove_value)))) {
            List_Remove(&section->settings, item);
            Conf_FreeSetting(item);
        }
        item = next;
    }
    Conf_ClearIndex(section);
    section->settings_map = staged.settings_map;
    while ((item = List_Head(&staged.settings)) != NULL) {
        List_Remove(&staged.settings, item);
        if (item == added)
            List_Insert_Before(&section->settings, NULL, item);
        else
            List_Insert_After(&section->settings, NULL, item);
    }
    return STATUS_SUCCESS;

failed:
    Conf_ClearSettings(&staged);
    return status;
}


//---------------------------------------------------------------------------
// Conf_Update
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Update(
    CONF_DATA *data, const WCHAR* section_name,
    const WCHAR* setting_name, const WCHAR* value_ptr, ULONG uMode)
{
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN created = FALSE;
    CONF_SECTION* section = Conf_Find_Sections(data, section_name);
    if (!section) {
        if (uMode == CONF_REMOVE_VALUE || uMode == CONF_REMOVE_SECTION)
            return STATUS_SUCCESS;
        if (!data->pool)
            return STATUS_DEVICE_NOT_READY;
        section = Conf_Add_Sections(data, section_name, TRUE);
        if (!section)
            return STATUS_INSUFFICIENT_RESOURCES;
        section->is_virtual = TRUE;
        created = TRUE;
    }
    if (uMode == CONF_REMOVE_SECTION)
        return Conf_Drop_Section(data, section);

    if (uMode == CONF_UPDATE_TEMPLATES || !_wcsicmp(setting_name, Conf_Template)) {
        status = Conf_UpdateTemplates(data, section, setting_name, value_ptr, uMode);
    } else {
        // Reserve and insert before discarding any previous values.
        CONF_SETTING* added = NULL;
        if (uMode != CONF_REMOVE_VALUE && value_ptr) {
            added = Conf_Add_Setting(data, section, setting_name, value_ptr, TRUE, NULL, NULL);
            if (!added)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }
        if (NT_SUCCESS(status) && uMode != CONF_APPEND_VALUE)
            Conf_RemoveLocal(section, setting_name, uMode == CONF_REMOVE_VALUE ? value_ptr : NULL, added);
    }
    if (created && !NT_SUCCESS(status))
        Conf_Drop_Section(data, section);
    return status;
}


//---------------------------------------------------------------------------
// Conf_Api_Update
//---------------------------------------------------------------------------


_FX NTSTATUS Conf_Api_Update(PROCESS *proc, ULONG64 *parms)
{
    NTSTATUS status;
    WCHAR *parm;
	ULONG *parm2;
    WCHAR section_name[70];
    WCHAR setting_name[70];
    size_t value_len;
    WCHAR *value_ptr;
    ULONG uMode;

    if (proc)
        return STATUS_ACCESS_DENIED;

    if (PsGetCurrentProcessId() != Api_ServiceProcessId) {
        if (Session_GetLeadSession(PsGetCurrentProcessId()) == 0)
            return STATUS_ACCESS_DENIED;
    }

    //
    // prepare parameters
    // 

    // parms[1] --> ULONG uMode

    uMode = (ULONG)parms[1];
    if (uMode != CONF_UPDATE_VALUE && uMode != CONF_APPEND_VALUE /*&& uMode != CONF_INSERT_VALUE*/ && uMode != CONF_REMOVE_VALUE 
     && uMode != CONF_REMOVE_SECTION && uMode != CONF_UPDATE_TEMPLATES)
		return STATUS_INVALID_PARAMETER_1;

    // parms[2] --> WCHAR [66] SectionName

    memzero(section_name, sizeof(section_name));
    parm = (WCHAR *)parms[2];
    if (parm) {
        ProbeForRead(parm, sizeof(WCHAR) * 64, sizeof(WCHAR));
        if (parm[0])
            wcsncpy(section_name, parm, 64);
    }
    if(!*section_name)
        return STATUS_INVALID_PARAMETER_2;

    // parms[3] --> WCHAR [66] SettingName

    memzero(setting_name, sizeof(setting_name));
    parm = (WCHAR *)parms[3];
    if (parm) {
        ProbeForRead(parm, sizeof(WCHAR) * 64, sizeof(WCHAR));
        if (parm[0])
            wcsncpy(setting_name, parm, 64);
    }

    // parms[4] --> UNICODE_STRING64 SettingValue

    value_len = 0;
    value_ptr = NULL;
    if (parms[4]) {
        __try {

            status = Api_CopyStringFromUser(&value_ptr, &value_len, (UNICODE_STRING64*)parms[4]);

        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
            if (value_ptr)
                Mem_Free(value_ptr, value_len);
        }
        if (!NT_SUCCESS(status))
            return status;
    }

    KIRQL irql;
    // Keep the lock after observing zero readers through the entire mutation.
    while (TRUE) {
        KeRaiseIrql(APC_LEVEL, &irql);
        ExAcquireResourceExclusiveLite(Conf_Lock, TRUE);
        if (Conf_Data.use_count == 0)
            break;

        ExReleaseResourceLite(Conf_Lock);
        KeLowerIrql(irql);
        ZwYieldExecution();
    }

    // Failed updates may already have removed values or rebuilt part of a section.
    Conf_InvalidateVirtualSnapshots();
	status = Conf_Update(&Conf_Data, section_name, setting_name, value_ptr, uMode);

    ExReleaseResourceLite(Conf_Lock);
    KeLowerIrql(irql);

    if(value_ptr)
        Mem_Free(value_ptr, value_len);

    return status;
}


//---------------------------------------------------------------------------
// Conf_Init
//---------------------------------------------------------------------------


_FX BOOLEAN Conf_Init(void)
{
    List_Init(&Conf_VirtualSnapshots);
    Conf_Data.pool = NULL; //= Pool_Create();
    List_Init(&Conf_Data.sections);
    map_init(&Conf_Data.sections_map, NULL);
    Conf_Data.sections_map.func_key_size = NULL;
	Conf_Data.sections_map.func_match_key = &str_map_match;
	Conf_Data.sections_map.func_hash_key = &str_map_hash;

    Conf_Data.home = FALSE;
    Conf_Data.path = NULL;
    Conf_Data.encoding = 0;

    if (! Mem_GetLockResource(&Conf_Lock, TRUE))
        return FALSE;

    if (! Conf_Init_User())
        return FALSE;

    Conf_Read(-1);

    //
    // set API functions
    //

    Api_SetFunction(API_RELOAD_CONF,        Conf_Api_Reload);
    Api_SetFunction(API_QUERY_CONF,         Conf_Api_Query);
    Api_SetFunction(API_UPDATE_CONF,        Conf_Api_Update);

    return TRUE;
}


//---------------------------------------------------------------------------
// Conf_Unload
//---------------------------------------------------------------------------


_FX void Conf_Unload(void)
{
    Conf_Unload_User();

    if (Conf_Data.pool) {
        Pool_Delete(Conf_Data.pool);
        Conf_Data.pool = NULL;
    }

    Mem_FreeLockResource(&Conf_Lock);
}
