#include <fcntl.h>
#include <unistd.h>

#define PERL_NO_GET_CONTEXT
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

static SV* S_io_fdopen(pTHX_ int fd, bool write) {
	PerlIO* pio = PerlIO_fdopen(fd, "r");
	GV* gv = newGVgen("Symbol");
	SV* ret = newRV_noinc((SV*)gv);
	IO* io = GvIOn(gv);
	IoTYPE(io) = write ? '>' : '<';
	IoIFP(io) = pio;
	IoOFP(io) = pio;
	return ret;
}
#define io_fdopen(fd, write) S_io_fdopen(aTHX_ fd, write)

/*
 * faccessat, fchmodat, fchownat, fstatat, linkat, mkdirat, mknodat, readlinkat, renameat, symlinkat, unlinkat, utimensat, mkfifoat
 */

typedef int Dirfd;
typedef int SysRet;

#define constant(value) newCONSTSUB(stash, #value, newSVuv(value))

MODULE = File::At				PACKAGE = File::At

TYPEMAP: <<END
        Dirfd T_DIR_DESCRIPTOR
INPUT
T_DIR_DESCRIPTOR
	if (SvOK($arg)) {
		IO* ${var}_io = sv_2io($arg);
		if (IoDIRP(${var}_io)) {
			$var = dirfd(IoDIRP(${var}_io));
		} else {
			errno = EINVAL;
			XSRETURN_UNDEF;
		}
	} else
		$var = AT_FDCWD;
END


BOOT:
	HV* stash = get_hv("File::At::", FALSE);
	constant(AT_SYMLINK_NOFOLLOW);
#ifdef AT_SYMLINK_FOLLOW
	constant(AT_SYMLINK_FOLLOW);
#endif
	constant(AT_EACCESS);
#ifdef AT_NO_AUTOMOUNT
	constant(AT_NO_AUTOMOUNT);
#endif
	constant(AT_REMOVEDIR);

SV* openat(Dirfd dir_fd, const char* pathname, int flags, int mode = 0600)
	CODE:
	int ret = openat(dir_fd, pathname, flags, mode);
	if (ret == -1)
		XSRETURN_EMPTY;
	RETVAL = io_fdopen(ret, flags & (O_WRONLY | O_RDWR));
	OUTPUT:
		RETVAL

const char* readlinkat(Dirfd dir_fd, const char* pathname)
	CODE:
	char destination[PATH_MAX];
	int ret = readlinkat(dir_fd, pathname, destination, sizeof destination);
	if (ret == -1)
		XSRETURN_EMPTY;
	RETVAL = destination;
	OUTPUT:
		RETVAL	

int faccessat(Dirfd dir_fd, const char* pathname, int mode, int flags = 0)
	CODE:
	RETVAL = faccessat(dir_fd, pathname, mode, flags);
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

int unlinkat(Dirfd dir_fd, const char* pathname, int flags = 0)
	CODE:
	RETVAL = unlinkat(dir_fd, pathname, flags);
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

int fchmodat(Dirfd dir_fd, const char* pathname, int mode, int flags = 0)
	CODE:
	RETVAL = fchmodat(dir_fd, pathname, mode, flags);
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

int fchownat(Dirfd dir_fd, const char* pathname, int uid, int gid, int flags = 0)
	CODE:
	RETVAL = fchownat(dir_fd, pathname, uid, gid, flags);
	OUTPUT:
		RETVAL

SysRet mkdirat(Dirfd dir_fd, const char* pathname, int flags = 0)
	CODE:
	RETVAL = mkdirat(dir_fd, pathname, flags);
	OUTPUT:
		RETVAL

int linkat(Dirfd dir_fd_from, const char* pathname_from, Dirfd dir_fd_to, const char* pathname_to, int flags = 0)
	CODE:
	RETVAL = linkat(dir_fd_from, pathname_from, dir_fd_to, pathname_to, flags);
	OUTPUT:
		RETVAL

int symlinkat(const char* pathname_from, Dirfd dir_fd_to, const char* pathname_to)
	CODE:
	RETVAL = symlinkat(pathname_from, dir_fd_to, pathname_to);
	OUTPUT:
		RETVAL

int renameat(Dirfd dir_fd_from, const char* pathname_from, Dirfd dir_fd_to, const char* pathname_to)
	CODE:
	RETVAL = renameat(dir_fd_from, pathname_from, dir_fd_to, pathname_to);
	OUTPUT:
		RETVAL

int mknodat(Dirfd dir_fd, const char* pathname, int mode, int dev)
	CODE:
	RETVAL = mknodat(dir_fd, pathname, mode, dev);
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

int mkfifoat(Dirfd dir_fd, const char* pathname, int mode)
	CODE:
	RETVAL = mkfifoat(dir_fd, pathname, mode);
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

int utimensat(Dirfd dir_fd, const char* pathname, struct timespec atime, struct timespec mtime, int flags = 0)
	CODE:
	struct timespec time_spec[2] = { atime, mtime };
	RETVAL = utimensat(dir_fd, pathname, time_spec, flags);
	
	if (RETVAL == -1)
		XSRETURN_EMPTY;
	OUTPUT:
		RETVAL

