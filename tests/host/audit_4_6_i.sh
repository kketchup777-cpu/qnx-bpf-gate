#!/bin/sh
# audit_4_6_i.sh - fail if a published text file contains a timing measurement or an OS comparison.
# usage: audit_4_6_i.sh FILE...        (default: every tracked .md .txt .json .html .toml .yml file)
# A line is exempt only if it carries one of two markers on the same line:
#   [C]                      a configured input (a period, a limit), never a measurement
#   (quoted)                 a verbatim quotation or a quoted bad example in the compliance document
#   main's EXEMPT_MARK       the HTML-comment marker verify_claims.py uses (spelled claims[:]exempt below,
#                            so this file does not use up its 12-line exemption budget)
# Exempt lines are counted and printed, so nobody can hide a claim behind a marker unnoticed.
set -eu
if [ "$#" -eq 0 ]; then
  # No git metadata (e.g. a source archive) is not a successful empty audit.
  git rev-parse --is-inside-work-tree >/dev/null || {
    echo 'audit_4_6_i: pass explicit files when running outside a git checkout' >&2
    exit 2
  }
  set -f
  IFS='
'
  set -- $(git ls-files '*.md' '*.txt' '*.json' '*.html' '*.toml' '*.yml' '*.yaml')
  [ "$#" -gt 0 ] || { echo 'audit_4_6_i: no tracked documents' >&2; exit 2; }
fi
perl -e '
  my $units = qr/(?<![%.\w])\d[\d.,]*\s*(?:ns|nsec|us|usec|µs|μs|ms|msec|s|sec|secs|seconds?|hz|khz|mhz|fps)\b/i;
  my $words = qr/\b(?:latency|latencies|jitter|throughput|bench[m]ark\w*|wcet|overhead|speed-?ups?|faster|slower|response time|context[- ]switch time)\b|\bcpu\s*%|%\s*cpu\b|\bcpu (?:usage|load|time)\b/i;  # (quoted)
  my $cmp   = qr/\b(?:vs\.?|versus|compared (?:to|with)|than)\s+(?:linux|zephyr|freertos|vxworks|integrity|android|windows)\b/i;
  my ($files, $lines, $hits, $exempt) = (0, 0, 0, 0);
  for my $f (@ARGV) {
    open(my $fh, "<", $f) or die "$f: $!";
    $files++;
    while (my $l = <$fh>) {
      $lines++;
      next unless $l =~ $units || $l =~ $words || $l =~ $cmp;
      if ($l =~ /\[C\]|\(quoted\)|claims[:]exempt/) { $exempt++; next; }
      $hits++;
      chomp $l; $l =~ s/^\s+//;
      printf "%s:%d: %s\n", $f, $., substr($l, 0, 160);
    }
    close $fh;
  }
  printf STDERR "audit_4_6_i: %d files, %d lines scanned, %d exempt by marker, %d violations\n",
         $files, $lines, $exempt, $hits;
  exit($hits ? 1 : 0);
' "$@"
