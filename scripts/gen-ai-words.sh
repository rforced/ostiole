#!/bin/sh
#   scripts/gen-ai-words.sh /var/tmp/scowl/scowl-2020.12.07
# Builds internal/ai/pseudo/wordlist/english.txt from an unpacked SCOWL v1
# release 2020.12.07 (see third_party/scowl/VERSION). It reads plain text files
# only and fetches nothing.
set -eu

src=${1:?usage: scripts/gen-ai-words.sh <path to the unpacked scowl-2020.12.07>}
f=$src/final
dir=$(dirname "$0")/../internal/ai/pseudo/wordlist
deny=$dir/deny.txt
keep=$dir/keep.txt
out=$dir/english.txt
base_want=4013

for x in "$f/english-words.10" "$deny" "$keep"; do
	[ -r "$x" ] || { echo "cannot read $x" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

words() {
	cat "$@" | iconv -f ISO-8859-1 -t UTF-8 | LC_ALL=C grep -E '^[a-z]{2,}$' | LC_ALL=C sort -u
}

words "$f/english-words.10" "$f/american-words.10" "$f/british-words.10" >"$work/base"
words "$f/english-words.20" "$f/american-words.20" "$f/british-words.20" \
	"$f/english-words.35" "$f/american-words.35" "$f/british-words.35" >"$work/cand"

base=$(wc -l <"$work/base")
if [ "$base" -ne "$base_want" ]; then
	echo "base: $base words, want $base_want" >&2
	exit 1
fi

awk 'length($0) >= 3 {
	b = $0; n = length(b); last = substr(b, n, 1)
	print b "s"; print b "es"; print b "ed"; print b "d"; print b "ing"
	print b last "ed"; print b last "ing"
	if (last == "e") { print substr(b, 1, n - 1) "ed"; print substr(b, 1, n - 1) "ing" }
	if (last == "y") { print substr(b, 1, n - 1) "ies"; print substr(b, 1, n - 1) "ied" }
}' "$work/base" | LC_ALL=C sort -u >"$work/forms"
LC_ALL=C comm -12 "$work/forms" "$work/cand" | LC_ALL=C comm -23 - "$work/base" >"$work/added"
LC_ALL=C sort -u "$work/base" "$work/added" >"$work/all"
LC_ALL=C sort -u "$deny" >"$work/deny"
LC_ALL=C comm -12 "$work/all" "$work/deny" >"$work/denied"
LC_ALL=C comm -23 "$work/all" "$work/deny" >"$out"

added=$(wc -l <"$work/added")
denied=$(wc -l <"$work/denied")
total=$(wc -l <"$out")
echo "base $base, added $added, denied $denied, written $total"

if missing=$(LC_ALL=C comm -13 "$work/all" "$work/deny") && [ -n "$missing" ]; then
	printf 'on deny.txt but not in the list:\n%s\n' "$missing" >&2
fi

for x in english-proper-names.35 english-proper-names.40 english-proper-names.50 \
	american-proper-names.50 \
	english-upper.10 english-upper.35 english-upper.40 english-upper.50 \
	american-upper.50 british-upper.35 british-upper.50; do
	iconv -f ISO-8859-1 -t UTF-8 <"$f/$x" | tr '[:upper:]' '[:lower:]'
done | LC_ALL=C sort -u >"$work/names"
LC_ALL=C sort -u "$deny" "$keep" >"$work/known"
LC_ALL=C comm -12 "$out" "$work/names" | LC_ALL=C comm -23 - "$work/known" >"$work/review"
echo "to review, also a proper name or a capitalised word ($(wc -l <"$work/review")):" >&2
tr '\n' ' ' <"$work/review" | fold -s -w 78 >&2
echo >&2
