use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Time::Piece ();

ok( do './foostats.pl', 'loaded foostats.pl' );

my $dir = tempdir( CLEANUP => 1 );
open my $kf, '>', "$dir/key" or die $!;
print $kf 'a1' x 32;
close $kf;
chmod 0600, "$dir/key";
Foostats::Privacy::load_key("$dir/key");

# Logs one vger/relayd pair per given day and returns the dates of the parsed
# events. Syslog lines carry no year, so the parser takes it from the file's
# mtime, set here to mid-year to be safe in any time zone. Each pair gets its own
# hour, because the parser matches vger and relayd lines by time of day only.
sub gemini_dates {
    my ( $last_processed_date, $year, @days ) = @_;
    my $log  = "$dir/daemon";
    my $hour = 10;

    open my $fh, '>', $log or die $!;
    for my $day (@days) {
        my $prefix = "$day " . $hour++ . ':00:00 host';
        print $fh qq{$prefix vger: "gemini://example.org/" 20\n};
        print $fh qq{$prefix relayd[1]: relay gemini, session 1 (1 active), 0, 192.0.2.1 -> :1965, done\n};
    }
    close $fh;
    my $mtime = Time::Piece->strptime( "$year-07-01", '%Y-%m-%d' )->epoch;
    utime $mtime, $mtime, $log or die $!;

    local $ENV{FOOSTATS_GEMINI_LOGS_GLOB} = $log;
    my @dates;
    Foostats::Logreader::parse_gemini_logs( $last_processed_date, sub { push @dates, $_[0]{date} } );
    return \@dates;
}

is_deeply( gemini_dates( 0, 2024, 'Feb 29', 'Mar  1' ),
    [ 20240229, 20240301 ], 'leap day and March 1 stay on distinct days' );

# Negative cases: the leap day must not pass for March 1 in the lower bound check,
# and a year without a leap day must keep its dates.
is_deeply( gemini_dates( 20240301, 2024, 'Feb 29', 'Mar  1' ),
    [20240301], 'leap day is older than a March 1 lower bound' );
is_deeply( gemini_dates( 0, 2023, 'Feb 28', 'Mar  1' ),
    [ 20230228, 20230301 ], 'non-leap year keeps its dates' );

done_testing;
