use strict;
use warnings;
use Test::More;

ok( do './foostats.pl', 'loaded foostats.pl' );

# Ensure odds file exists
open my $odd, '>', 't/tmp_odds.txt' or die $!;
print $odd "\n"; close $odd;

my $agg = Foostats::Aggregator->new('t/tmp_odds.txt', 't/tmp_filter_log');

my $date = 20250102;

my $e1 = { proto => 'web', host => 'example.org', ip_hash => 'same', ip_proto => 'IPv4', date => $date, time => '121212', uri_path => '/index.html', status => 200 };
my $e2 = { %$e1 }; # same ip and same second triggers excessive filter

$agg->add($e1);
$agg->add($e2);

my $stats = $agg->{stats}{"web_" . $date};
is( $stats->{count}{filtered} // 0, 1, 'one filtered request due to excessive rate');

# Adds one event per given time and returns how many of them were filtered.
# Each case needs its own IP, because the blocklist lasts for the whole process.
sub filtered_at {
    my ( $ip, @times ) = @_;
    my $before = $stats->{count}{filtered};
    $agg->add( { %$e1, ip_hash => $ip, time => $_ } ) for @times;
    return $stats->{count}{filtered} - $before;
}

# The request that starts a new second resets the counter and must itself count.
is( filtered_at( 'repeats', qw(100000 100001 100001) ), 1, 'duplicate in a new second is filtered' );
is( filtered_at( 'paced', qw(100002 100003 100004) ), 0, 'one request per second is not filtered' );

done_testing;
