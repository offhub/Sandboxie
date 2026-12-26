#ifndef __MY_NETFW_H
#define __MY_NETFW_H


#include "common/pool.h"

typedef struct _NETFW_RULE NETFW_RULE;


typedef struct _IP_ADDRESS
{
	//UCHAR Type;
	union {
		UCHAR Data[16];
		ULONG Data32[4];
	};
} IP_ADDRESS;

typedef struct _IP_MATCH_SPEC
{
	USHORT Type;
	UCHAR PrefixLen;
	BOOLEAN IsRange;
	IP_ADDRESS Begin;
	IP_ADDRESS End;
} IP_MATCH_SPEC;


NETFW_RULE* NetFw_AllocRule(POOL* pool, int MatchLevel);

void NetFw_AddRule(LIST* list, NETFW_RULE* rule);

BOOLEAN NetFw_BlockTraffic(LIST* list, IP_ADDRESS* Ip, USHORT Port, int Protocol);

BOOLEAN NetFw_ParseRule(NETFW_RULE* rule, const WCHAR* RuleStr);

void NetFw_FreeRule(NETFW_RULE* rule);


int _wntoi(const WCHAR* str, ULONG max);
// dst must reference 16 bytes for both families; IPv4 is stored as ::ffff:a.b.c.d.
int _inet_pton(int af, const wchar_t* src, void* dst);
int _inet_aton(const wchar_t* from, struct in_addr* in);
int _inet_xton(const WCHAR* src, ULONG max, IP_ADDRESS* dst, USHORT* type);
BOOLEAN NetFw_ParseIpLiteral(const WCHAR* text, IP_ADDRESS* ip, USHORT* type);
BOOLEAN NetFw_ParseIpLiteralN(const WCHAR* text, ULONG text_len, IP_ADDRESS* ip, USHORT* type);
BOOLEAN NetFw_ParseIpSpec(const WCHAR* text, IP_MATCH_SPEC* spec);
BOOLEAN NetFw_MatchIpSpec(const IP_MATCH_SPEC* spec, const IP_ADDRESS* ip, USHORT type);
BOOLEAN NetFw_IsIpv4MappedAddress(const IP_ADDRESS* ip);
BOOLEAN is_localhost(const struct sockaddr* name);
BOOLEAN is_inet(const struct sockaddr* name);

#endif
