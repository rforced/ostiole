#!/bin/sh
#   scripts/update-tailscale-key.sh
# Moves install.sh's pin of Tailscale's package signing key. It fetches the
# key from Tailscale's apt and rpm repositories and from two keyservers,
# shows the fingerprint and user id of each, and refuses unless they agree.
# Then it asks, and rewrites the block between the BEGIN and END markers.
# A key with an expiry date is shown as such: the pin is meant to hold
# until Tailscale rotates it, which a release has to follow.
set -eu

script=$(cd "$(dirname "$0")/.." && pwd)/internal/install/install.sh
site=https://pkgs.tailscale.com/stable
copies="debian/trixie.noarmor.gpg ubuntu/resolute.noarmor.gpg fedora/repo.gpg rhel/10/repo.gpg"

[ "$(grep -cx '# \(BEGIN\|END\) Tailscale signing key' "$script")" = 2 ] ||
	{ echo "install.sh has no Tailscale signing key block" >&2; exit 1; }
pinned=$(sed -n 's/^TAILSCALE_KEY_FPR=\([0-9A-F]*\).*/\1/p' "$script")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"

# primaries lists the fingerprint of every primary key in a file, armored or not.
primaries() {
	gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
		awk -F: '$1 == "pub" { want = 1; next } $1 == "fpr" && want { print $10; want = 0 }'
}

# only_key prints the fingerprint of the one primary key a file holds. A file
# with another is shown whole and stops the run: during a rotation Tailscale
# may serve two, and pinning the first would hide the other.
only_key() {
	keys=$(primaries "$1")
	count=$(printf '%s' "$keys" | grep -c . || true)
	if [ "$count" -ne 1 ]; then
		echo "$1 holds $count primary keys:" >&2
		printf '%s\n' "$keys" | sed 's/^/  /' >&2
		return 1
	fi
	printf '%s\n' "$keys"
}

# expiry and user ids of the one key in a file, with its fingerprint.
describe() {
	gpg --batch --show-keys --with-colons "$1" 2>/dev/null | awk -F: '
		$1 == "pub" && !pub { pub = 1; expires = $7 }
		$1 == "fpr" && !fpr { fpr = $10 }
		$1 == "uid" { uids = uids (uids ? " | " : "") $10 }
		END { print fpr "\t" expires "\t" uids }'
}

n=0
reference=""
for copy in $copies; do
	n=$((n + 1))
	curl -fsSL --max-time 60 -o "$work/copy$n" "$site/$copy" ||
		{ echo "could not fetch $site/$copy" >&2; exit 1; }
	[ -n "$reference" ] || reference="$work/copy$n"
	printf '%s\t%s\n' "$site/$copy" "$(describe "$work/copy$n")"
done
fingerprint=$(only_key "$reference") || exit 1
case "$fingerprint" in
*[!0-9A-F]*) echo "no fingerprint in $reference" >&2; exit 1 ;;
esac
[ "${#fingerprint}" = 40 ] || { echo "no fingerprint in $reference" >&2; exit 1; }

curl -fsSL --max-time 60 -o "$work/ubuntu.asc" \
	"https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$fingerprint" ||
	{ echo "could not fetch the key from keyserver.ubuntu.com" >&2; exit 1; }
printf '%s\t%s\n' keyserver.ubuntu.com "$(describe "$work/ubuntu.asc")"
# keys.openpgp.org drops user ids nobody has verified by mail, so it vouches
# for the fingerprint only.
curl -fsSL --max-time 60 -o "$work/openpgp.asc" \
	"https://keys.openpgp.org/vks/v1/by-fingerprint/$fingerprint" ||
	{ echo "could not fetch the key from keys.openpgp.org" >&2; exit 1; }
printf '%s\t%s\n' keys.openpgp.org "$(describe "$work/openpgp.asc")"

want_uid=$(describe "$reference" | cut -f3)
[ -n "$want_uid" ] || { echo "the key has no user id" >&2; exit 1; }
for f in "$work"/copy* "$work/ubuntu.asc" "$work/openpgp.asc"; do
	got=$(only_key "$f") || exit 1
	[ "$got" = "$fingerprint" ] || { echo "$f is another key: $got" >&2; exit 1; }
	uid=$(describe "$f" | cut -f3)
	[ -n "$uid" ] || [ "$f" = "$work/openpgp.asc" ] || { echo "$f carries no user id" >&2; exit 1; }
	[ -z "$uid" ] || [ "$uid" = "$want_uid" ] ||
		{ echo "$f carries another user id: $uid" >&2; exit 1; }
done

expires=$(describe "$reference" | cut -f2)
if [ -n "$expires" ]; then
	echo "this key expires $(date -u -d "@$expires" +%F)"
fi
echo "pinned now: ${pinned:-nothing}"
printf 'Pin %s (%s)? [y/N] ' "$fingerprint" "$want_uid"
read -r answer
[ "$answer" = y ] || exit 1

gpg --batch --import "$reference" 2>/dev/null
{
	echo "# shellcheck disable=SC2034 # read by scripts/update-tailscale-key.sh and the install test"
	echo "TAILSCALE_KEY_FPR=$fingerprint # gitleaks:allow (key fingerprint)"
	printf "TAILSCALE_KEY='"
	gpg --batch --export --export-options export-minimal --armor "$fingerprint" | sed '$ s/$/'"'"'/'
} >"$work/pin"
awk -v pin="$work/pin" '
	/^# END Tailscale signing key$/ { while ((getline l < pin) > 0) print l; skip = 0 }
	!skip { print }
	/^# BEGIN Tailscale signing key$/ { skip = 1 }
' "$script" >"$work/install.sh"

sed -n "/^TAILSCALE_KEY='/,/^-----END PGP PUBLIC KEY BLOCK-----'\$/p" "$work/install.sh" |
	sed "s/^TAILSCALE_KEY='//; s/'\$//" >"$work/written.asc"
[ "$(only_key "$work/written.asc")" = "$fingerprint" ] ||
	{ echo "the block written is not $fingerprint; install.sh is untouched" >&2; exit 1; }
cat "$work/install.sh" >"$script"
echo "pinned Tailscale's key $fingerprint"
