/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC
 * Copyright 2020 David Xanatos, xanasoft.com
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef _MY_HIVE_MESSAGES_H
#define _MY_HIVE_MESSAGES_H

#include "defines.h"

typedef struct _SVC_REGHIVE_MSG {

    ULONG process_id;
    ULONG session_id;
    WCHAR boxname[BOXNAME_COUNT];

} SVC_REGHIVE_MSG;

#endif // _MY_HIVE_MESSAGES_H
