/* SPDX-License-Identifier: MIT */

#include "system_dns.h"

#include <arpa/inet.h>
#include <resolv.h>
#include <string.h>

int wg_system_dns_servers(char *servers, int capacity)
{
    if (servers == NULL || capacity <= 0)
        return 0;

    struct __res_state state;
    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0)
        return 0;

    union res_sockaddr_union addresses[MAXNS];
    int available = res_getservers(&state, addresses, MAXNS);
    int count = 0;
    for (int index = 0; index < available && count < capacity; index++) {
        union res_sockaddr_union *server = &addresses[index];
        const void *address = NULL;
        int family;
        if (server->sin.sin_family == AF_INET) {
            family = AF_INET;
            address = &server->sin.sin_addr;
        } else if (server->sin6.sin6_family == AF_INET6) {
            family = AF_INET6;
            address = &server->sin6.sin6_addr;
        } else {
            continue;
        }
        char *output = servers + count * INET6_ADDRSTRLEN;
        if (inet_ntop(family, address, output, INET6_ADDRSTRLEN) != NULL)
            count++;
    }
    res_nclose(&state);
    return count;
}
