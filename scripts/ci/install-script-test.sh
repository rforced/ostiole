#!/bin/sh
# Exercises internal/install/install.sh inside a container of some
# distribution, against a build served over HTTP rather than a GitHub
# release.
#
# What is tested here is the script itself: that it finds the tools it
# needs and says so when they are missing, that it plans the right
# packages for this distribution, that it refuses a tarball whose
# checksum does not match and a signature that does not verify, and that
# it puts a working binary where it says it did. It ends with this
# distribution's own nft reading every golden ruleset in /testdata.
# Installing proper needs systemd and has a script of its own.
#
#   install-script-test.sh <base-url> <version>
#
# The server behind <base-url> holds the build, signed with a key the
# install.sh it serves trusts, a tampered/ tree whose tarball does not
# match its checksums, a badsig/ tree signed by the wrong key, and a
# nosig/ tree with no signature. Run as root in a throwaway container: it
# installs packages and moves commands around. The container has
# internal/nft/testdata at /testdata and NET_ADMIN, which nft -c wants.
set -eu
# shellcheck source=scripts/ci/lib.sh
. "$(dirname "$0")/lib.sh"

BASE="${1:?base url}"
VERSION="${2:?version}"
export OSTIOLE_VERSION="$VERSION"

# hide_cmd and show_cmd move a command aside rather than removing its
# package, because on some of these distributions curl is what the
# package manager fetches with.
hide_cmd() {
	for dir in /usr/bin /bin /usr/local/bin; do
		if [ -e "$dir/$1" ]; then mv "$dir/$1" "$dir/$1.hidden"; fi
	done
}
show_cmd() {
	for dir in /usr/bin /bin /usr/local/bin; do
		if [ -e "$dir/$1.hidden" ]; then mv "$dir/$1.hidden" "$dir/$1"; fi
	done
}

step "preparing $(distro)"
# What install.sh asks a router to have already, and what placing the
# binary alone needs, since that installs no packages. Only when missing:
# the images differ over which of these they arrive with, and asking for
# one that is there is its own kind of failure.
ensure_tools curl tar gzip openssl

# Fetched once and checked, rather than curled into sh at each step. In
# `curl … | sh` the exit status is the shell's, and a shell handed
# nothing to read exits 0: a test written the documented way passes
# every check the moment the server behind it stops answering.
step "fetching the install script"
curl -fsSL "$BASE/install.sh" >/tmp/install.sh
[ -s /tmp/install.sh ] || fail "$BASE/install.sh served nothing"

# has_wifi is the detection the script does, asked here so the assertion
# below knows whether this container can see a card.
has_wifi() {
	[ -z "$(ls -A /sys/class/ieee80211 2>/dev/null)" ] || return 0
	for class in /sys/bus/pci/devices/*/class; do
		[ -r "$class" ] || continue
		[ "$(cat "$class")" = "0x028000" ] && return 0
	done
	return 1
}

step "the plan names this distribution's packages"
# --dry-run is the whole per-distribution path: find the package manager,
# work out what this router needs and what it has no use for, say so.
if ! OSTIOLE_BASE_URL="$BASE" sh /tmp/install.sh --dry-run >/tmp/plan.txt 2>&1; then
	cat /tmp/plan.txt
	fail "install.sh --dry-run failed"
fi
cat /tmp/plan.txt
grep -q "nftables" /tmp/plan.txt || fail "the plan does not install nftables"
grep -Eq '^  install: .* tar gzip ' /tmp/plan.txt || fail "the plan does not install tar and gzip, which unpack the release"
grep -qi "miniupnpd\|no UPnP" /tmp/plan.txt || fail "the plan says nothing about UPnP"
[ ! -e /usr/local/bin/ostiole ] || fail "--dry-run installed a binary"
! grep -q "tailscale" /tmp/plan.txt || fail "the plan names Tailscale, which is not the installer's to install"
# A container shares the host's /sys, so a workstation with a wifi card
# finds one in here. The assertion means something only where there is none.
if ! has_wifi; then
	! grep -q "^  wireless: " /tmp/plan.txt || fail "the plan offers wireless to a router with no card"
fi

step "the removed Tailscale flag is refused before anything changes"
# Handed on to `ostiole install` it would fail there, with the packages and
# the binary already on the router.
for extra in "--dry-run" "--yes"; do
	if OSTIOLE_BASE_URL="$BASE" OSTIOLE_NO_INSTALL=1 sh /tmp/install.sh $extra --with-tailscale >/tmp/plan-ts.txt 2>&1; then
		cat /tmp/plan-ts.txt
		fail "install.sh $extra --with-tailscale was accepted"
	fi
	grep -q "^--with-tailscale is gone: " /tmp/plan-ts.txt ||
		{ cat /tmp/plan-ts.txt; fail "the refusal of $extra --with-tailscale does not name the flag"; }
	! grep -q "^Ostiole will:" /tmp/plan-ts.txt || fail "$extra --with-tailscale printed a plan before refusing"
	[ ! -e /usr/local/bin/ostiole ] || fail "$extra --with-tailscale still placed a binary"
done

step "the plan names the wireless packages when they are asked for"
if ! OSTIOLE_BASE_URL="$BASE" sh /tmp/install.sh --dry-run --with-wireless >/tmp/plan-wifi.txt 2>&1; then
	cat /tmp/plan-wifi.txt
	fail "install.sh --dry-run --with-wireless failed"
fi
grep -q "^  wireless: hostapd iw wireless-regdb" /tmp/plan-wifi.txt ||
	{ cat /tmp/plan-wifi.txt; fail "the plan does not name the wireless packages"; }

# pipe_install runs it the way the documentation says to, against the
# tree named, with any further flags after it. The pipe is the point: it
# is what leaves stdin useless for the question the installer asks.
pipe_install() {
	tree="$1"
	shift
	# shellcheck disable=SC2002 # the pipe is what is being tested
	cat /tmp/install.sh | OSTIOLE_BASE_URL="$tree" OSTIOLE_NO_INSTALL=1 sh -s -- --yes "$@"
}

step "curl | sh places the binary"
pipe_install "$BASE" >/tmp/out.txt 2>&1 || { cat /tmp/out.txt; fail "the install failed"; }
grep -q "signature verified" /tmp/out.txt ||
	{ cat /tmp/out.txt; fail "the signature was not checked"; }
[ -x /usr/local/bin/ostiole ] || fail "no binary at /usr/local/bin/ostiole"
/usr/local/bin/ostiole version | grep -q "$VERSION" ||
	fail "the binary is not $VERSION: $(/usr/local/bin/ostiole version)"

step "the binary it placed runs on $(distro)"
/usr/local/bin/ostiole render --file /testdata/full.json | grep -q '^table inet ostiole' ||
	fail "render did not produce the ostiole table"
# check wants an nft to hand the ruleset to; /bin/true stands in for one
# on an image that has no nftables, and a refusal is an answer too.
/usr/local/bin/ostiole check --file /testdata/full.json --nft /bin/true >/dev/null 2>&1 || true

# What follows must leave nothing behind, so each starts from nothing.
rm -f /usr/local/bin/ostiole

step "a tampered tarball is refused"
if pipe_install "$BASE/tampered" 2>/tmp/err.txt; then
	fail "a tarball that does not match checksums.txt was installed"
fi
grep -qi "checksum mismatch" /tmp/err.txt ||
	{ cat /tmp/err.txt; fail "the refusal does not name the checksum"; }
[ ! -e /usr/local/bin/ostiole ] || fail "a refused download still left a binary"

step "a signature that does not verify is refused"
if pipe_install "$BASE/badsig" 2>/tmp/err.txt; then
	fail "a checksums.txt signed by the wrong key was installed"
fi
grep -qi "signature check failed" /tmp/err.txt ||
	{ cat /tmp/err.txt; fail "the refusal does not name the signature"; }
[ ! -e /usr/local/bin/ostiole ] || fail "a refused download still left a binary"

step "a release with no signature is refused"
if pipe_install "$BASE/nosig" 2>/tmp/err.txt; then
	fail "a release with no signature was installed"
fi
grep -qi "no signature" /tmp/err.txt ||
	{ cat /tmp/err.txt; fail "the refusal does not name the signature"; }
[ ! -e /usr/local/bin/ostiole ] || fail "a refused download still left a binary"

step "repo-remove takes Tailscale's repository back out and says so once"
# The mode the purge runs. repo writes what install would, without the
# package, so there is something to take out; Arch has nothing to write.
ts_files="/etc/yum.repos.d/ostiole-tailscale.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale
/etc/apt/sources.list.d/ostiole-tailscale.sources /usr/share/keyrings/ostiole-tailscale.asc
/etc/apt/preferences.d/ostiole-tailscale"
ts_mode() { OSTIOLE_NO_INSTALL=1 OSTIOLE_TAILSCALE="$1" sh /tmp/install.sh </dev/null; }
ts_mode repo >/tmp/ts-repo.txt 2>&1 || { cat /tmp/ts-repo.txt; fail "the repo mode failed"; }
written=0
for f in $ts_files; do
	[ ! -e "$f" ] || written=1
done
if [ "$(manager)" = pacman ]; then
	[ "$written" -eq 0 ] || fail "repo wrote a repository on Arch, which has none"
else
	[ "$written" -eq 1 ] || { cat /tmp/ts-repo.txt; fail "repo wrote no repository"; }
fi
out=$(ts_mode repo-remove 2>/tmp/ts-repo-remove.err) ||
	{ cat /tmp/ts-repo-remove.err; fail "repo-remove failed"; }
if [ "$(manager)" = pacman ]; then
	[ -z "$out" ] || fail "repo-remove said '$out' on Arch, which has no repository"
else
	[ "$out" = repo=removed ] || fail "repo-remove said '$out', want repo=removed"
fi
for f in $ts_files; do
	[ ! -e "$f" ] || fail "repo-remove left $f"
done
! grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null || fail "repo-remove left its registry line"
if [ "$(manager)" = dnf ]; then
	! rpm -qa 'gpg-pubkey*' --qf '%{SUMMARY}\n' | grep -qF 'Tailscale Inc.' ||
		fail "repo-remove left Tailscale's key in the rpm keyring"
fi
out=$(ts_mode repo-remove 2>/tmp/ts-repo-remove.err) ||
	{ cat /tmp/ts-repo-remove.err; fail "a second repo-remove failed"; }
[ -z "$out" ] || fail "a second repo-remove said '$out', want nothing"

step "repo-remove replaces the registry in one step and keeps the repositories that stay"
registry=/etc/ostiole/added-repos
mkdir -p /etc/ostiole
(umask 077 && printf 'elrepo\nostiole-tailscale\n' >"$registry")
# A second name for the file: a rewrite in place changes it as well, a
# replacement leaves it as it was.
ln "$registry" "$registry.link"
ts_mode repo-remove >/dev/null 2>/tmp/ts-repo-remove.err ||
	{ cat /tmp/ts-repo-remove.err; fail "repo-remove failed with another repository in the registry"; }
[ "$(cat "$registry")" = elrepo ] || fail "the registry holds '$(cat "$registry")', want elrepo"
[ "$(stat -c %a "$registry")" = 600 ] || fail "the registry is mode $(stat -c %a "$registry"), want 600"
grep -qxF ostiole-tailscale "$registry.link" ||
	fail "repo-remove rewrote the registry in place: a crash in the middle would lose the other repositories"
rm -f "$registry.link"
( set -- "$registry".*; [ ! -e "$1" ] ) || fail "repo-remove left temp files beside the registry"
rm -f "$registry"

step "two writers of the registry do not lose each other's lines"
reg_dir=$(mktemp -d)
sed -n '/^ADDED_REPOS=/,/^### Tailscale$/p' /tmp/install.sh >"$reg_dir/functions.sh"
grep -q '^added_repo_drop() {$' "$reg_dir/functions.sh" || fail "install.sh has no added_repo_drop"
sh -c '. "$1/functions.sh"; ADDED_REPOS="$1/missing/added-repos"; added_repo_remove ostiole-tailscale' sh "$reg_dir" ||
	fail "added_repo_remove failed when the registry directory was missing"
cat >"$reg_dir/race.sh" <<'EOF'
. "$1/functions.sh"
ADDED_REPOS=$1/added-repos
i=0
while [ "$i" -lt 150 ]; do
	i=$((i + 1))
	case "$2" in
	add) added_repo "id$i" ;;
	drop) added_repo_remove none ;;
	esac
done
EOF
sh "$reg_dir/race.sh" "$reg_dir" add &
adder=$!
sh "$reg_dir/race.sh" "$reg_dir" drop &
dropper=$!
race_rc=0
wait "$adder" || race_rc=1
wait "$dropper" || race_rc=1
[ "$race_rc" -eq 0 ] || fail "a writer of the registry failed"
[ "$(grep -c . "$reg_dir/added-repos")" = 150 ] ||
	fail "the registry holds $(grep -c . "$reg_dir/added-repos") of the 150 ids added: a writer lost the others'"
[ "$(stat -c %a "$reg_dir/added-repos")" = 600 ] || fail "the registry is mode $(stat -c %a "$reg_dir/added-repos"), want 600"
( set -- "$reg_dir"/*; [ "$#" = 3 ] ) || fail "the writers left files beside the registry"
rm -rf "$reg_dir"

step "install.sh reads where the installed tailscale came from by the shape of apt's lines"
# The function out of the script, over a stand-in for apt-cache that prints
# the lines it is given. apt lays a source line out as a priority and then a
# URI, with one space less once the priority has four digits.
policy_dir=$(mktemp -d)
printf '#!/bin/sh\ncat "%s/policy"\n' "$policy_dir" >"$policy_dir/apt-cache"
chmod +x "$policy_dir/apt-cache"
sed -n '/^tailscale_from_own_repo() {$/,/^}$/p' /tmp/install.sh >"$policy_dir/function.sh"
[ -s "$policy_dir/function.sh" ] || fail "install.sh has no tailscale_from_own_repo"
policy_says() {
	printf 'tailscale:\n  Installed: 1.2\n  Candidate: 1.2\n  Version table:\n *** 1.2 500\n%s\n' "$1" >"$policy_dir/policy"
	MANAGER=apt-get PATH="$policy_dir:$PATH" sh -c '. "$1" && tailscale_from_own_repo' sh "$policy_dir/function.sh"
}
policy_says '        500 https://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages' || fail "Tailscale's own source is not seen"
policy_says '       1000 https://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages' || fail "a source with a priority of 1000 is not seen"
policy_says '        500 HTTPS://PKGS.TAILSCALE.COM/stable/debian trixie/main amd64 Packages' || fail "the host is compared with its case"
! policy_says '        500 http://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages' || fail "http is taken for Tailscale's repository"
! policy_says '        500 https://pkgs.tailscale.com.example.com/stable/debian trixie/main amd64 Packages' ||
	fail "a host that only starts with pkgs.tailscale.com is taken for Tailscale's"
! policy_says '        500 https://mirror.example.com/pkgs.tailscale.com/stable/debian trixie/main amd64 Packages' ||
	fail "a path that names pkgs.tailscale.com is taken for Tailscale's"
# Another version of the package comes from Tailscale's repository; the installed one does not.
printf 'tailscale:\n  Installed: 1.0\n  Candidate: 1.2\n  Version table:\n     1.2 990\n        500 https://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages\n *** 1.0 100\n        100 /var/lib/dpkg/status\n' >"$policy_dir/policy"
! MANAGER=apt-get PATH="$policy_dir:$PATH" sh -c '. "$1" && tailscale_from_own_repo' sh "$policy_dir/function.sh" ||
	fail "a version that is not the installed one is taken for the installed one"
rm -rf "$policy_dir"

step "install.sh recognizes ifupdown, ifupdown2 and netplan's generator as network managers and names their units"
ifup_dir=$(mktemp -d)
sed -n '/^network_manager() {$/,/^}$/p; /^units_for() {$/,/^}$/p; /^kept() {$/,/^}$/p' /tmp/install.sh >"$ifup_dir/functions.sh"
grep -q '^network_manager() {$' "$ifup_dir/functions.sh" || fail "install.sh has no network_manager"
grep -q '^units_for() {$' "$ifup_dir/functions.sh" || fail "install.sh has no units_for"
grep -q '^kept() {$' "$ifup_dir/functions.sh" || fail "install.sh has no kept"
grep -q 'netplan.io netplan-generator' /tmp/install.sh || fail "install.sh does not remove netplan's generator with netplan.io"
KEEP=netplan.io sh -c '. "$1" && kept netplan-generator' sh "$ifup_dir/functions.sh" ||
	fail "keeping netplan.io did not keep the generator it needs"
! KEEP=netplan-generator sh -c '. "$1" && kept netplan.io' sh "$ifup_dir/functions.sh" ||
	fail "keeping netplan's generator kept netplan.io"
for pkg in ifupdown ifupdown2 netplan-generator; do
	sh -c '. "$1" && network_manager "$2"' sh "$ifup_dir/functions.sh" "$pkg" ||
		fail "network_manager did not recognize $pkg"
done
out=$(sh -c '. "$1" && units_for ifupdown' sh "$ifup_dir/functions.sh")
[ "$out" = "networking.service ifup@.service ifupdown-wait-online.service" ] ||
	fail "units_for ifupdown said '$out', want 'networking.service ifup@.service ifupdown-wait-online.service'"
out=$(sh -c '. "$1" && units_for ifupdown2' sh "$ifup_dir/functions.sh")
[ "$out" = "networking.service ifup@.service" ] ||
	fail "units_for ifupdown2 said '$out', want 'networking.service ifup@.service'"
out=$(sh -c '. "$1" && units_for netplan-generator' sh "$ifup_dir/functions.sh")
[ -z "$out" ] || fail "units_for netplan-generator said '$out', want nothing"
rm -rf "$ifup_dir"

step "an unknown OSTIOLE_TAILSCALE mode is refused without running the installer"
if ts_mode bogus >/tmp/ts-bogus.out 2>/tmp/ts-bogus.err; then
	cat /tmp/ts-bogus.out /tmp/ts-bogus.err
	fail "an unknown OSTIOLE_TAILSCALE mode was accepted"
fi
grep -q "unknown OSTIOLE_TAILSCALE mode: bogus" /tmp/ts-bogus.err ||
	{ cat /tmp/ts-bogus.err; fail "the refusal does not name the mode"; }
[ ! -s /tmp/ts-bogus.out ] || fail "an unknown mode printed on stdout"
[ ! -e /usr/local/bin/ostiole ] || fail "an unknown mode still placed a binary"

step "a router without curl is told so"
hide_cmd curl
if OSTIOLE_BASE_URL="$BASE" sh /tmp/install.sh --yes 2>/tmp/err.txt; then
	show_cmd curl
	fail "a router with no curl installed something"
fi
show_cmd curl
grep -q "curl is required" /tmp/err.txt ||
	{ cat /tmp/err.txt; fail "the refusal does not name curl"; }

step "a router without tar plans its install, and placing the binary alone is refused before it starts"
# A package install brings tar only when the package is missing; placing
# the binary alone installs nothing. A full install cannot be tried here,
# since this container has no systemd and that refusal comes first.
hide_cmd tar
if ! OSTIOLE_BASE_URL="$BASE" sh /tmp/install.sh --dry-run >/dev/null 2>/tmp/err.txt; then
	show_cmd tar
	cat /tmp/err.txt
	fail "a router with no tar could not plan an install"
fi
if OSTIOLE_BASE_URL="$BASE" OSTIOLE_NO_INSTALL=1 sh /tmp/install.sh --yes >/tmp/out.txt 2>/tmp/err.txt; then
	show_cmd tar
	fail "a router with no tar placed a binary"
fi
show_cmd tar
grep -q "tar is required to unpack the release" /tmp/err.txt ||
	{ cat /tmp/out.txt /tmp/err.txt; fail "the refusal is not the one before anything starts"; }
! grep -q "downloading" /tmp/out.txt || fail "a router with no tar downloaded the release first"
[ ! -e /usr/local/bin/ostiole ] || fail "a router with no tar was left a binary"

step "every golden ruleset passes nft -c on $(distro)"
# Whether this distribution's nft reads what the renderer writes is for its
# own nft to say. Nothing above installs nftables, since the plan would not
# name a package that is already there; a missing nft fails here.
if ! command -v nft >/dev/null 2>&1; then
	pkg_refresh
	pkg_install nftables
fi
command -v nft >/dev/null 2>&1 || fail "nft is missing, and installing nftables did not bring it"
nft --version

# -c still asks the kernel, which wants CAP_NET_ADMIN over a network
# namespace: this container's own when it was started with the capability,
# else one made here when the runtime lets a container make it.
printf 'table inet probe {\n}\n' >/tmp/probe.nft
in_ns=
if ! nft -c -f /tmp/probe.nft 2>/tmp/nft-err.txt; then
	if unshare -Urn nft -c -f /tmp/probe.nft 2>>/tmp/nft-err.txt; then
		in_ns="unshare -Urn"
	else
		cat /tmp/nft-err.txt
		fail "nft -c cannot run in this container; start it with --cap-add=NET_ADMIN"
	fi
fi
count=0
for golden in /testdata/*.nft; do
	[ -e "$golden" ] || fail "no golden rulesets in /testdata"
	# shellcheck disable=SC2086 # a command and its flags, to be split
	$in_ns nft -c -f "$golden" 2>/tmp/nft-err.txt ||
		{ cat /tmp/nft-err.txt; fail "nft on $(distro) rejects $golden"; }
	count=$((count + 1))
done
echo "$count golden rulesets pass nft -c"

printf '\nall install.sh checks passed\n'
