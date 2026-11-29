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

=head1 SYNOPSIS

 use Fcntl 'O_RDONLY';
 use File::At 'openat';
 my $fh = openat($dir, $path, O_RDONLY) or die "Could not open $path: $!";

=head1 DESCRIPTION

This module provides a series of filesystem functions with one or two extra dirhandle arguments. These will be used instead of the current directory for resolving relative paths. If C<undef> is passed as a dirhandle, the current directory will be used instead.

Most functions return true on success, and undef on failure (setting C<$!> in the process), unless specified otherwise.

=func openat

 openat($dirhandle, $path, $flags, $mode = 0666)

Open a file C<$path> under C<$dirhandle>. This returns a filehandle on success.

=func opendirat

 opendirat($dirhandle, $path, $flags = O_RDONLY, $mode = 0666)

This opens a directory at C<$path> under C<$dirhandle>. This returns a filehandle on success.

=func faccessat

 faccessat($dirhandle, $path, $mode, $flags = 0)

This checks the accessibility of file C<$path> under C<$dirhandle>.

=func fchmodat

 fchmodat($dirhandle, $path, $mode, $flags = 0)

This changes the mode of the file C<$path> under C<$dirhandle>.

=func fchownat

 fchownat($dirhandle, $path, $uid, $gid, $flags = 0)

This changes the ownership of the file C<$path> under C<$dirhandle>.

=func linkat

 linkat($old_dirhandle, $old_path, $new_dirhandle, $new_path, $flags = 0)

This creates a link at <$new_path> under C<new_dirhandle> that links to the same file as C<$old_path> under C<$old_dirhandle>.

=func mkdirat

 mkdirat($dirhandle, $path, $flags = 0)

This makes a new directory C<$path> under C<$dirhandle>.

=func mkfifoat

 mkfifoat($dirhandle, $path, $mode)

This creates a fifo at C<$path> under C<$dirhandle>.

=func mknodat

 mknodat($dirhandle, $path, $mode, $dev)

This creates a device at C<$path> under C<$dirhandle>

=func readlinkat

 readlinkat($dirhandle, $path)

This creates a device at C<$path> under C<$dirhandle>.

=func renameat

 renameat($from_dirhandle, $from_path, $to_dirhandle, $to_path)

=func symlinkat

 symlinkat($old_path, $dirhandle, $new_path)

This creates a symlink at <$new_path> under C<dirhandle> that links to C<$old_path>.

=func unlinkat

 unlinkat($dirhandle, $path, $flags = 0)

This removes a file or directory C<$path> under C<$dirhandle>.

=func utimensat

 utimensat($dirhandle, $path, $atime, $mtime)

This updates the times of C<$path> under C<$dirhandle>.

=head1 CONSTANTS

Various constants are defined to pass as C<flags> parameter to some of these functions:

=head2 AT_EACCESS

Flag for faccessat, if enabled it will use the effective user and group IDs instead of the real ones.

=head2 AT_REMOVEDIR

Flag for unlink, if specified it performs the equivalent of rmdir on the path.

=head2 AT_SYMLINK_FOLLOW

Flag for C<link>. Linkat() does not dereference oldpath if it is a symbolic link unless this flag is given.

=head2 AT_SYMLINK_NOFOLLOW

A flag for C<faccessat>, C<fchmodat>, C<fchownat>, C<utimensat> to stop them from following a symlink.

=head1 SEE ALSO

=over 4

=item * L<File::StatX>

=back
