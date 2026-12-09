/* LD_PRELOAD shim for qual/run_qual.py: every getrandom() call fails with
   EIO, as a broken or sandboxed kernel source would. The marker line on
   stderr proves the shim was really in the path (a run that never prints
   it is reported as "not testable", never as a pass). Linux only. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/types.h>

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
    (void)buf; (void)len; (void)flags;
    fputs("kekkai-entropy-shim: getrandom refused (EIO)\n", stderr);
    errno = EIO;
    return -1;
}
