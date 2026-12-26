/*
 * Copyright 2025-2026 David Xanatos, xanasoft.com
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

#define NOGDI
#include "dll.h"

#include "dns_wire.h"

int DNS_WireEncodeName(const WCHAR* name, BYTE* output, int output_size)
{
    const WCHAR* label;
    const WCHAR* ptr;
    int offset = 0;

    if (!name || !output || output_size <= 0)
        return -1;

    label = name;
    ptr = name;
    for (;;) {
        WCHAR ch = *ptr;
        if (ch == L'.' || ch == L'\0') {
            int label_len = (int)(ptr - label);
            if (label_len == 0) {
                if (ch == L'\0' && (ptr == name || ptr[-1] == L'.'))
                    break;
                return -1;
            }
            if (label_len > 63 || offset + 1 + label_len >= output_size)
                return -1;
            if (offset + 1 + label_len >= 255)
                return -1;

            output[offset++] = (BYTE)label_len;
            while (label < ptr) {
                if (*label > 0x7F)
                    return -1;
                output[offset++] = (BYTE)*label++;
            }

            if (ch == L'\0')
                break;
            label = ptr + 1;
        }
        ptr++;
    }

    if (offset >= output_size || offset >= 255)
        return -1;
    output[offset++] = 0;
    return offset;
}

int DNS_WireDecodeName(
    const BYTE* packet,
    int packet_len,
    int offset,
    WCHAR* output,
    int output_size)
{
    int original_offset = offset;
    int saved_offset = -1;
    int output_pos = 0;
    int jump_count = 0;
    BOOLEAN first_label = TRUE;
    BOOLEAN terminated = FALSE;

    if (!packet || packet_len <= 0 || !output || output_size < 1)
        return -1;
    if (offset < 0 || offset >= packet_len)
        return -1;

    while (offset < packet_len) {
        BYTE label_len = packet[offset];

        if (label_len == 0) {
            offset++;
            terminated = TRUE;
            break;
        }

        if (DNS_IS_COMPRESSION_PTR(label_len)) {
            int pointer_offset = DNS_GetCompressionOffsetSafe(packet, packet_len, offset);
            if (pointer_offset < 0 || pointer_offset >= offset)
                return -1;
            if (++jump_count > 10)
                return -1;
            if (saved_offset < 0)
                saved_offset = offset + 2;
            offset = pointer_offset;
            continue;
        }

        if ((label_len & DNS_COMPRESSION_MASK) != 0 || label_len > 63 ||
            offset + 1 + label_len > packet_len)
            return -1;
        if (output_pos + (first_label ? 0 : 1) + label_len > 253)
            return -1;

        if (!first_label) {
            if (output_pos + 1 >= output_size)
                return -1;
            output[output_pos++] = L'.';
        }
        first_label = FALSE;
        offset++;

        for (int label_index = 0; label_index < label_len; label_index++) {
            if (output_pos + 1 >= output_size)
                return -1;
            output[output_pos++] = (WCHAR)packet[offset++];
        }
    }

    if (!terminated)
        return -1;
    output[output_pos] = L'\0';
    return (saved_offset >= 0 ? saved_offset : offset) - original_offset;
}

BOOLEAN DNS_WireSkipName(const BYTE* packet, int packet_len, int* offset)
{
    int current;

    if (!packet || packet_len <= 0 || !offset)
        return FALSE;
    current = *offset;
    if (current < 0 || current >= packet_len)
        return FALSE;

    while (current < packet_len) {
        BYTE label_len = packet[current];
        if (label_len == 0) {
            *offset = current + 1;
            return TRUE;
        }
        if (DNS_IS_COMPRESSION_PTR(label_len)) {
            int pointer_offset = DNS_GetCompressionOffsetSafe(packet, packet_len, current);
            if (pointer_offset < 0 || pointer_offset >= current)
                return FALSE;
            *offset = current + 2;
            return TRUE;
        }
        if ((label_len & DNS_COMPRESSION_MASK) != 0 || label_len > 63 ||
            current + 1 + label_len > packet_len)
            return FALSE;
        current += 1 + label_len;
    }

    return FALSE;
}

BOOLEAN DNS_WireReadU16(const BYTE* packet, int packet_len, int offset, USHORT* value)
{
    USHORT encoded;
    if (!packet || !value || packet_len < (int)sizeof(encoded) ||
        offset < 0 || offset > packet_len - (int)sizeof(encoded))
        return FALSE;
    memcpy(&encoded, packet + offset, sizeof(encoded));
    *value = _ntohs(encoded);
    return TRUE;
}

BOOLEAN DNS_WireReadU32(const BYTE* packet, int packet_len, int offset, ULONG* value)
{
    ULONG encoded;
    if (!packet || !value || packet_len < (int)sizeof(encoded) ||
        offset < 0 || offset > packet_len - (int)sizeof(encoded))
        return FALSE;
    memcpy(&encoded, packet + offset, sizeof(encoded));
    *value = _ntohl(encoded);
    return TRUE;
}

BOOLEAN DNS_WireWriteU16(BYTE* packet, int packet_len, int offset, USHORT value)
{
    USHORT encoded;
    if (!packet || packet_len < (int)sizeof(encoded) ||
        offset < 0 || offset > packet_len - (int)sizeof(encoded))
        return FALSE;
    encoded = _htons(value);
    memcpy(packet + offset, &encoded, sizeof(encoded));
    return TRUE;
}

int DNS_WireBuildQuery(
    const WCHAR* name,
    USHORT qtype,
    USHORT transaction_id,
    USHORT flags,
    BOOLEAN include_edns,
    USHORT edns_payload,
    USHORT edns_flags,
    BOOLEAN include_length_prefix,
    BYTE* output,
    int output_size)
{
    DNS_WIRE_HEADER header;
    BYTE* ptr;
    int prefix_size = include_length_prefix ? 2 : 0;
    int reserved = 4 + (include_edns ? DNS_OPT_RECORD_HEADER_SIZE : 0);
    int name_len;
    int message_len;

    if (!name || !output || output_size < prefix_size + (int)sizeof(header) + 1 + reserved)
        return 0;

    memset(&header, 0, sizeof(header));
    header.TransactionID = _htons(transaction_id);
    header.Flags = _htons(flags);
    header.Questions = _htons(1);
    header.AdditionalRRs = _htons((USHORT)(include_edns ? 1 : 0));

    ptr = output + prefix_size;
    memcpy(ptr, &header, sizeof(header));
    ptr += sizeof(header);

    name_len = DNS_WireEncodeName(
        name,
        ptr,
        output_size - (int)(ptr - output) - reserved);
    if (name_len <= 0)
        return 0;
    ptr += name_len;

    {
        USHORT value = _htons(qtype);
        memcpy(ptr, &value, sizeof(value));
        ptr += sizeof(value);
        value = _htons(DNS_CLASS_IN);
        memcpy(ptr, &value, sizeof(value));
        ptr += sizeof(value);
    }

    if (include_edns) {
        ULONG extended_flags = _htonl((ULONG)edns_flags);
        USHORT payload = edns_payload ? edns_payload : (USHORT)DNS_MAX_EDNS0_PAYLOAD;
        USHORT value;

        *ptr++ = 0;
        value = _htons(DNS_TYPE_OPT);
        memcpy(ptr, &value, sizeof(value));
        ptr += sizeof(value);
        value = _htons(payload);
        memcpy(ptr, &value, sizeof(value));
        ptr += sizeof(value);
        memcpy(ptr, &extended_flags, sizeof(extended_flags));
        ptr += sizeof(extended_flags);
        value = 0;
        memcpy(ptr, &value, sizeof(value));
        ptr += sizeof(value);
    }

    message_len = (int)(ptr - (output + prefix_size));
    if (include_length_prefix) {
        if (message_len > 0xFFFF)
            return 0;
        output[0] = (BYTE)(message_len >> 8);
        output[1] = (BYTE)message_len;
    }

    return prefix_size + message_len;
}
