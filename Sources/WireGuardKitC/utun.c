/* SPDX-License-Identifier: MIT */

#include "utun.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>
#include <string.h>

int wg_utun_open(char *name, size_t name_capacity)
{
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0)
        return -errno;

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    strcpy(info.ctl_name, "com.apple.net.utun_control");
    if (ioctl(fd, CTLIOCGINFO, &info) != 0) {
        int error = errno;
        close(fd);
        return -error;
    }

    struct sockaddr_ctl address;
    memset(&address, 0, sizeof(address));
    address.sc_len = sizeof(address);
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    address.sc_id = info.ctl_id;
    address.sc_unit = 0;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        int error = errno;
        close(fd);
        return -error;
    }

    if (name != NULL && name_capacity > 0) {
        socklen_t length = (socklen_t)name_capacity;
        if (getsockopt(fd, SYSPROTO_CONTROL, 2, name, &length) != 0) {
            int error = errno;
            close(fd);
            return -error;
        }
        name[name_capacity - 1] = '\0';
    }

    int nonblocking = 1;
    if (ioctl(fd, FIONBIO, &nonblocking) != 0) {
        int error = errno;
        close(fd);
        return -error;
    }
    return fd;
}
