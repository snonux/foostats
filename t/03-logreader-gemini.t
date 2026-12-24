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
# events. Syslog lines carry no year, so the parser derives it from the file's
# mtime. That's noon UTC of $last_written, so that it's never still the day before
# in the local time zone. Each pair gets its own hour, because the parser matches
# vger and relayd lines by time of day only.
sub gemini_dates {
    my ( $last_processed_date, $last_written, @days ) = @_;
    my $log  = "$dir/daemon";
    my $hour = 10;

    open my $fh, '>', $log or die $!;
    for my $day (@days) {
        my $prefix = "$day " . $hour++ . ':00:00 host';
        print $fh qq{$prefix vger: "gemini://example.org/" 20\n};
        print $fh qq{$prefix relayd[1]: relay gemini, session 1 (1 active), 0, 192.0.2.1 -> :1965, done\n};
    }
    close $fh;
    my $mtime = Time::Piece->strptime( "$last_written 12", '%Y-%m-%d %H' )->epoch;
    utime $mtime, $mtime, $log or die $!;

    local $ENV{FOOSTATS_GEMINI_LOGS_GLOB} = $log;
    my @dates;
    Foostats::Logreader::parse_gemini_logs( $last_processed_date, sub { push @dates, $_[0]{date} } );
    return \@dates;
}

is_deeply( gemini_dates( 0, '2024-07-01', 'Feb 29', 'Mar  1' ),
    [ 20240229, 20240301 ], 'leap day and March 1 stay on distinct days' );

# Negative cases: the leap day must not pass for March 1 in the lower bound check,
# and a year without a leap day must keep its dates.
is_deeply( gemini_dates( 20240301, '2024-07-01', 'Feb 29', 'Mar  1' ),
    [20240301], 'leap day is older than a March 1 lower bound' );
is_deeply( gemini_dates( 0, '2023-07-01', 'Feb 28', 'Mar  1' ),
    [ 20230228, 20230301 ], 'non-leap year keeps its dates' );

# A log spanning New Year has a January mtime, but its December lines belong to
# the old year.
is_deeply( gemini_dates( 0, '2026-01-01', 'Dec 31', 'Jan  1' ),
    [ 20251231, 20260101 ], 'December lines of a log written on into January stay in the old year' );
is_deeply( gemini_dates( 20260101, '2026-01-01', 'Dec 31', 'Jan  1' ),
    [20260101], 'old December is older than a January 1 lower bound' );

# Negative cases: December isn't always the old year, and a line appended after
# midnight, while the log is already being read, isn't a year old.
is_deeply( gemini_dates( 0, '2025-12-31', 'Dec 30', 'Dec 31' ),
    [ 20251230, 20251231 ], 'December log written in December keeps its year' );
is_deeply( gemini_dates( 0, '2025-12-31', 'Dec 31', 'Jan  1' ),
    [ 20251231, 20260101 ], 'line appended after midnight belongs to the new day' );

done_testing;
