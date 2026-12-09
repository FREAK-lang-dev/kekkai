/* LD_PRELOAD shim for qual/run_qual.py: getrandom() is missing (ENOSYS),
   which sends the runtime to /dev/urandom, and opening /dev/urandom is
   refused too. Both sources gone: the program must stop. Linux only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
    (void)buf; (void)len; (void)flags;
    fputs("kekkai-entropy-shim: getrandom missing (ENOSYS)\n", stderr);
    errno = ENOSYS;
    return -1;
}

static int refuse(const char *path) {
    if (path && strcmp(path, "/dev/urandom") == 0) {
        fputs("kekkai-entropy-shim: /dev/urandom refused (EACCES)\n", stderr);
        errno = EACCES;
        return 1;
    }
    return 0;
}

#define FORWARD_OPEN(name)                                              \
    int name(const char *path, int flags, ...) {                        \
        static int (*real)(const char *, int, ...) = NULL;              \
        mode_t mode = 0;                                                \
        if (flags & O_CREAT) {                                          \
            va_list ap; va_start(ap, flags);                            \
            mode = (mode_t)va_arg(ap, int); va_end(ap);                 \
        }                                                               \
        if (refuse(path)) return -1;                                    \
        if (!real) real = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, #name); \
        return real(path, flags, mode);                                 \
    }

FORWARD_OPEN(open)
FORWARD_OPEN(open64)
