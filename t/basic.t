#! perl

use strict;
use warnings;

use Test::More;

use Fcntl 'O_RDONLY';
use File::At qw/openat opendirat/;

my $dir1 = opendirat(undef, 't');
ok $dir1;
ok readdir $dir1;
my $fh1 = openat($dir1, 'basic.t', O_RDONLY);
ok $fh1 or diag "Could not open: $!";

done_testing;
