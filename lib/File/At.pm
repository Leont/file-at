package File::At;

use strict;
use warnings;

use XSLoader;
XSLoader::load(__PACKAGE__, __PACKAGE__->VERSION);

use Exporter 5.57 'import';
our @EXPORT_OK = qw/
	openat opendirat faccessat fchmodat linkat mkdirat mkfifoat mknodat readlinkat renameat symlinkat unlinkat utimensat
	AT_EACCESS AT_SYMLINK_FOLLOW AT_SYMLINK_NOFOLLOW AT_REMOVEDIR
	/;

1;

# ABSTRACT: POSIX relative file handling
