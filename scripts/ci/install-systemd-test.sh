#!/bin/sh
# Installs Ostiole for real, the way the documentation says to, into a
# stock image running systemd, and then asks the router whether every
# promise the installer printed came true.
#
#   install-systemd-test.sh <base-url> <version>
#
# Nothing is preinstalled: the test is the official image, the documented
# one-liner, and the end state. It runs twice, because `ostiole repair`
# has to reach that same state on a router somebody has since changed.
set -eu
# shellcheck source=scripts/ci/lib.sh
. "$(dirname "$0")/lib.sh"

BASE="${1:?base url}"
VERSION="${2:?version}"

# upnp_package is what miniupnpd is packaged as here, empty when it does
# not come from the package manager at all. base_packages are the rest
# the installer names, most of which the images already have.
case "$(manager)" in
apt-get)
	tc_package=iproute2
	upnp_package=miniupnpd-nftables
	base_packages="unbound-anchor ca-certificates tzdata curl tar gzip kmod dbus"
	;;
dnf)
	tc_package=iproute-tc
	upnp_package=miniupnpd
	base_packages="iproute ca-certificates tzdata tar gzip kmod dbus dnf5-plugins"
	case "$(distro_id)" in
	# Unpacked from a Fedora rpm rather than installed.
	rocky | rhel | almalinux | centos)
		upnp_package=""
		base_packages="iproute ca-certificates tzdata tar gzip kmod dbus dnf-plugins-core"
		;;
	esac
	;;
pacman)
	tc_package=iproute2
	upnp_package=miniupnpd-nft # built from the AUR, but pacman knows it
	base_packages="ca-certificates tzdata curl tar gzip kmod dbus"
	;;
*) fail "no package manager, or one with no systemd" ;;
esac

# assert_router is the whole end state, asked twice: once of the install
# and once of the repair that has to reproduce it.
assert_router() {
	step "$1: the units are running"
	for unit in ostiole-firewall.service ostiole.service; do
		state=$(systemctl is-enabled "$unit" 2>&1 || true)
		[ "$state" = enabled ] || fail "$unit is $state, not enabled"
	done
	systemctl is-active ostiole.service >/dev/null ||
		fail "ostiole.service is $(systemctl is-active ostiole.service 2>&1): $(systemctl status ostiole.service --no-pager -l | tail -20)"

	step "$1: networkd has the network and NetworkManager cannot start"
	# Enabled and active is as far as a container goes: the address on
	# eth0 belongs to the container runtime, so networkd never takes it
	# over in here. That addresses survive the handover is checked on the
	# VM, where the router owns its own interface.
	systemctl is-enabled systemd-networkd.service >/dev/null 2>&1 ||
		fail "systemd-networkd is $(systemctl is-enabled systemd-networkd.service 2>&1), not enabled"
	systemctl is-active systemd-networkd.service >/dev/null 2>&1 ||
		fail "systemd-networkd is $(systemctl is-active systemd-networkd.service 2>&1), not active"
	# Older systemd says "No such file or directory" where newer says
	# not-found; both mean the unit is gone.
	state=$(systemctl is-enabled NetworkManager.service 2>&1 || true)
	case "$state" in
	masked | not-found | *"No such file"*) ;;
	*) fail "NetworkManager.service is $state, want masked or gone" ;;
	esac

	step "$1: the packages a router needs went on"
	for pkg in nftables dnsmasq unbound ppp "$tc_package" $upnp_package $base_packages; do
		pkg_present "$pkg" || fail "$pkg was not installed"
	done
	# However it got here, it has to be a binary this router can run and
	# the nftables build: the iptables one would write mappings into
	# tables Ostiole's chains never see.
	bin=$(command -v miniupnpd || PATH="$PATH:/usr/sbin:/sbin" command -v miniupnpd) ||
		fail "miniupnpd is not on this router"
	! ldd "$bin" 2>&1 | grep -q "not found" ||
		fail "miniupnpd is missing libraries: $(ldd "$bin" 2>&1 | grep 'not found')"
	ldd "$bin" 2>&1 | grep -q libnftnl ||
		fail "miniupnpd is not the nftables build: $(ldd "$bin" 2>&1)"
	for cmd in nft dnsmasq unbound pppd tc; do
		command -v "$cmd" >/dev/null 2>&1 || PATH="$PATH:/usr/sbin:/sbin" command -v "$cmd" >/dev/null 2>&1 ||
			fail "$cmd is not on this router"
	done

	step "$1: the service units were written"
	units="ostiole-dnsmasq.service ostiole-unbound.service ostiole-pppoe@.service ostiole-miniupnpd.service"
	for unit in $units; do
		systemctl cat "$unit" >/dev/null 2>&1 || fail "$unit was not written"
	done

	step "$1: the DNSSEC root key is in place"
	# unbound refuses to start without it, and a container never runs the
	# distribution's unbound, so Ostiole has to have written it.
	[ -s /var/lib/unbound/root.key ] || fail "the DNSSEC root key is missing"
	systemctl cat ostiole-unbound.service | grep -q unbound-anchor ||
		fail "ostiole-unbound.service does not refresh the root key: $(systemctl cat ostiole-unbound.service)"

	step "$1: chrony keeps the time in place of the distribution's service"
	pkg_present chrony || fail "chrony was not installed"
	PATH="$PATH:/usr/sbin:/sbin" command -v chronyd >/dev/null 2>&1 || fail "chronyd is not on this router"
	echo "  $(PATH="$PATH:/usr/sbin:/sbin" chronyd -v)"
	systemctl cat ostiole-chronyd.service >/dev/null 2>&1 || fail "ostiole-chronyd.service was not written"
	# The daemon takes the clock over as it starts, in the background.
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		[ -f /etc/chrony/ostiole.conf ] && break
		sleep 1
	done
	[ -f /etc/chrony/ostiole.conf ] ||
		fail "the time service's configuration was not written: $(journalctl -u ostiole.service --no-pager | tail -20)"
	PATH="$PATH:/usr/sbin:/sbin" chronyd -p -f /etc/chrony/ostiole.conf >/dev/null ||
		fail "chronyd refuses the configuration Ostiole wrote: $(cat /etc/chrony/ostiole.conf)"
	for unit in chronyd.service chrony.service systemd-timesyncd.service; do
		state=$(systemctl show -P LoadState "$(systemctl show -P Id "$unit")")
		case "$state" in
		masked | not-found) ;;
		*) fail "$unit is $state, want masked or gone" ;;
		esac
	done

	step "$1: the packages a router has no use for are not there"
	for pkg in bluez firewalld ufw NetworkManager network-manager networkmanager unattended-upgrades PackageKit packagekit cockpit cockpit-ws; do
		! pkg_present "$pkg" || fail "$pkg is installed"
	done

	step "$1: Bluetooth is blocked"
	[ -f /etc/modprobe.d/ostiole-bluetooth.conf ] || fail "the Bluetooth block was not written"

	step "$1: the bootstrap ruleset is in the kernel"
	PATH="$PATH:/usr/sbin:/sbin"
	nft list table inet ostiole >/tmp/ruleset.txt ||
		fail "Ostiole's table is not loaded"
	grep -q "bootstrap:management" /tmp/ruleset.txt ||
		{ cat /tmp/ruleset.txt; fail "the loaded table is not the bootstrap ruleset"; }
	grep -q "policy drop" /tmp/ruleset.txt ||
		{ cat /tmp/ruleset.txt; fail "the bootstrap input chain does not drop"; }

	step "$1: the router was persisted"
	[ -f /etc/sysctl.d/99-ostiole.conf ] || fail "no sysctl file"
	grep -q "net/ipv4/ip_forward\|net.ipv4.ip_forward" /etc/sysctl.d/99-ostiole.conf ||
		fail "the sysctl file does not turn forwarding on"
	[ -f /etc/systemd/journald.conf.d/ostiole.conf ] || fail "the journal was not bounded"

	step "$1: the web UI answers"
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if curl -fsSk https://127.0.0.1:9443/api/v1/health >/tmp/health.txt 2>/dev/null; then
			break
		fi
		sleep 1
	done
	grep -q "ok\|status" /tmp/health.txt 2>/dev/null ||
		fail "the UI did not answer on 9443: $(cat /tmp/health.txt 2>/dev/null)"
}

# assert_tailscale is the end state of the opt-in daemon: on the router,
# from Tailscale's own repository where there is one, with a unit of ours,
# and nothing started it.
assert_tailscale() {
	step "$1: tailscaled is on this router"
	command -v tailscaled >/dev/null 2>&1 || PATH="$PATH:/usr/sbin:/sbin" command -v tailscaled >/dev/null 2>&1 ||
		fail "tailscaled is not on this router"
	systemctl cat ostiole-tailscaled.service >/dev/null 2>&1 ||
		fail "ostiole-tailscaled.service was not written"
	# The package's own unit never runs here: Ostiole's does.
	state=$(systemctl is-enabled tailscaled.service 2>&1 || true)
	[ "$state" = masked ] || fail "tailscaled.service is $state, want masked"
	[ -z "$(systemctl show -P ExecMainStartTimestamp tailscaled.service)" ] ||
		fail "the package's own tailscaled.service was started"
	# Joining a tailnet is an apply, not an install: nothing here starts it.
	! systemctl is-active ostiole-tailscaled.service >/dev/null 2>&1 ||
		fail "ostiole-tailscaled.service is running, and nothing asked it to"

	step "$1: it came from Tailscale's repository, which Ostiole wrote"
	for legacy in /etc/yum.repos.d/tailscale.repo /etc/apt/sources.list.d/tailscale.list /usr/share/keyrings/tailscale-archive-keyring.gpg; do
		[ ! -e "$legacy" ] || fail "$legacy, which older releases wrote, is still here"
	done
	case "$(manager)" in
	apt-get)
		for f in /etc/apt/sources.list.d/ostiole-tailscale.sources /usr/share/keyrings/ostiole-tailscale.asc /etc/apt/preferences.d/ostiole-tailscale; do
			[ -f "$f" ] || fail "$f was not written"
		done
		! pkg_present tailscale-archive-keyring ||
			fail "tailscale-archive-keyring is installed, the pin should keep it off"
		apt_installed_from_tailscale ||
			fail "the installed tailscale does not come from pkgs.tailscale.com: $(apt-cache policy tailscale | head -12)"
		apt-cache policy tailscale | grep -q '^ \*\*\* .* 990$' ||
			fail "the installed tailscale is not at the priority the pin gives it: $(apt-cache policy tailscale | head -12)"
		;;
	dnf)
		for f in /etc/yum.repos.d/ostiole-tailscale.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale; do
			[ -f "$f" ] || fail "$f was not written"
		done
		# shellcheck disable=SC2016 # the literal $basearch is what is checked
		grep -q '^baseurl=.*/\$basearch$' /etc/yum.repos.d/ostiole-tailscale.repo ||
			fail "the repository file lost its \$basearch: $(cat /etc/yum.repos.d/ostiole-tailscale.repo)"
		# Fedora packages tailscale too, and its build must not have been taken.
		from=$(dnf_ci --disablerepo='*' -q repoquery --installed --qf '%{from_repo}\n' tailscale 2>/dev/null)
		[ "$from" = ostiole-tailscale ] || fail "tailscale was installed from ${from:-nowhere}, not ostiole-tailscale"
		;;
	esac

	step "$1: the registry names the repository Ostiole added"
	case "$(manager)" in
	apt-get | dnf)
		grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null ||
			fail "ostiole-tailscale is not in the registry of repositories the installer added"
		[ "$(stat -c %a /etc/ostiole/added-repos)" = 600 ] ||
			fail "the registry is mode $(stat -c %a /etc/ostiole/added-repos), want 600"
		;;
	pacman)
		! grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null ||
			fail "the registry names a Tailscale repository on Arch, which has none"
		;;
	esac
}

# script_key prints the armored key a variable of install.sh holds.
script_key() {
	sed -n "/^$1='/,/^-----END PGP PUBLIC KEY BLOCK-----'\$/p" /tmp/install.sh |
		sed "s/^$1='//; s/'\$//"
}

# apt_installed_from_tailscale says the installed version of tailscale is
# offered by pkgs.tailscale.com over https. A source line is a priority and
# then a URI, however far it is indented.
apt_installed_from_tailscale() {
	apt-cache policy tailscale 2>/dev/null | awk '
		$1 == "***" { on = 1; next }
		$1 ~ /^-?[0-9]+$/ && $2 !~ /^-?[0-9]+$/ { if (on && index(tolower($2), "https://pkgs.tailscale.com/") == 1) found = 1; next }
		{ on = 0 }
		END { exit !found }'
}

# ensure_gpg puts gpg on a router that has none. The installs above run
# without it, which is what the armored key file is for.
ensure_gpg() {
	command -v gpg >/dev/null 2>&1 || case "$(manager)" in
	dnf) pkg_install gnupg2 ;;
	*) pkg_install gnupg ;;
	esac
}

# primary_keys lists the fingerprint of every primary key in a key file.
primary_keys() {
	GNUPGHOME="$1" gpg --batch --show-keys --with-colons "$2" 2>/dev/null |
		awk -F: '$1 == "pub" { want = 1; next } $1 == "fpr" && want { print $10; want = 0 }'
}

# tailscale_key_check holds the pin to what Tailscale serves: the key the
# script carries is the fingerprint it names, and that is the one key
# pkgs.tailscale.com hands out today. During a rotation it may hand out two,
# which fails here as well. This is the alert for a rotation: nothing
# watches for one.
tailscale_key_check() {
	step "the Tailscale key the script carries is the pinned one, and the one Tailscale serves"
	ensure_gpg
	keys=$(mktemp -d)
	chmod 700 "$keys"
	pinned=$(sed -n 's/^TAILSCALE_KEY_FPR=\([0-9A-F]*\).*/\1/p' /tmp/install.sh)
	[ -n "$pinned" ] || fail "install.sh pins no Tailscale key"
	script_key TAILSCALE_KEY >"$keys/embedded.asc"
	curl -fsSL --max-time 60 -o "$keys/served.asc" https://pkgs.tailscale.com/stable/fedora/repo.gpg ||
		fail "could not fetch the key pkgs.tailscale.com serves"
	for k in embedded served; do
		found=$(primary_keys "$keys" "$keys/$k.asc")
		[ "$found" = "$pinned" ] ||
			fail "the $k Tailscale key file holds: $(printf '%s' "$found" | tr '\n' ' ')(want only $pinned)"
	done
	rm -rf "$keys"
}

# Everything Ostiole, and the releases before it, write for Tailscale's repository.
TS_FILES="/etc/yum.repos.d/ostiole-tailscale.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale
/etc/apt/sources.list.d/ostiole-tailscale.sources /usr/share/keyrings/ostiole-tailscale.asc
/etc/apt/preferences.d/ostiole-tailscale /etc/yum.repos.d/tailscale.repo
/etc/apt/sources.list.d/tailscale.list /usr/share/keyrings/tailscale-archive-keyring.gpg"

# The ones Ostiole writes now, which a router with a package from elsewhere
# must not get.
TS_OSTIOLE_FILES="/etc/yum.repos.d/ostiole-tailscale.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale
/etc/apt/sources.list.d/ostiole-tailscale.sources /usr/share/keyrings/ostiole-tailscale.asc
/etc/apt/preferences.d/ostiole-tailscale"

# only_key_value_lines says a file holds nothing but the key=value lines the
# daemon reads, which is what a mode must print on stdout.
only_key_value_lines() {
	! grep -qvE '^(source|version|repo)=' "$1"
}

# tailscale_script runs one of install.sh's Tailscale modes straight from a
# copy of the script, as `ostiole tailscale-package` runs the one built into
# the binary. It is how a changed copy is run.
tailscale_script() {
	OSTIOLE_TAILSCALE="$1" OSTIOLE_NO_DOWNLOAD=1 OSTIOLE_IGNORE_KERNEL=1 \
		sh "${2:-/tmp/install.sh}" </dev/null >/tmp/tailscale-script.log 2>&1
}

# tailscale_with_key writes a copy of install.sh that pins the key in a file.
tailscale_with_key() {
	awk -v keyfile="$1" '
		/^TAILSCALE_KEY=/ {
			printf "TAILSCALE_KEY=\047"
			while ((getline line < keyfile) > 0) print line
			print "\047"
			skip = 1
			next
		}
		skip && /^-----END PGP PUBLIC KEY BLOCK-----.$/ { skip = 0; next }
		!skip { print }
	' /tmp/install.sh >"$2"
}

# rpm_summaries lists what the rpm keyring holds, by the name each key carries.
rpm_summaries() { rpm -qa 'gpg-pubkey*' --qf '%{SUMMARY}\n'; }

# assert_no_tailscale is the state with no package, no repository and no
# key of Ostiole's, whether the router never had them or lost them.
assert_no_tailscale() {
	step "$1: no Tailscale package, repository, key or registry line is left"
	! pkg_present tailscale || fail "the tailscale package is installed"
	! pkg_present tailscale-archive-keyring || fail "tailscale-archive-keyring is installed"
	# dash keeps the path of a command it has looked up, gone or not.
	hash -r
	! { command -v tailscaled || PATH="$PATH:/usr/sbin:/sbin" command -v tailscaled; } >/dev/null 2>&1 ||
		fail "tailscaled is on the router"
	for f in $TS_FILES; do
		[ ! -e "$f" ] || fail "$f is left"
	done
	! grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null ||
		fail "ostiole-tailscale is still in the registry"
	! ls /var/lib/apt/lists/pkgs.tailscale.com_* >/dev/null 2>&1 ||
		fail "apt still holds lists from pkgs.tailscale.com"
	case "$(manager)" in
	dnf)
		! rpm_summaries | grep -qF 'Tailscale Inc.' || fail "Tailscale's key is in the rpm keyring"
		! ls -d /var/cache/libdnf5/ostiole-tailscale-* /var/cache/libdnf5/tailscale-stable-* \
			/var/cache/dnf/ostiole-tailscale-* /var/cache/dnf/tailscale-stable-* >/dev/null 2>&1 ||
			fail "dnf still holds a cache, or a keyring, for Tailscale's repository"
		;;
	esac
}

# assert_unmasked says tailscaled.service is not masked: with no package
# there is no unit file for a mask to keep from starting.
assert_unmasked() {
	state=$(systemctl is-enabled tailscaled.service 2>&1 || true)
	[ "$state" != masked ] || fail "$1: tailscaled.service is still masked, with no package to keep off"
}

# assert_openvpn is the end state of the opt-in client: on the router,
# with a unit template of ours, and on Enterprise Linux the kernel data
# channel module, which a container (no Secure Boot) always takes.
assert_openvpn() {
	step "$1: openvpn is on this router"
	bin=$(command -v openvpn || PATH="$PATH:/usr/sbin:/sbin" command -v openvpn) ||
		fail "openvpn is not on this router"
	# Some releases exit 1 from --version, so the banner is the answer.
	"$bin" --version 2>&1 | grep -q '^OpenVPN ' ||
		fail "openvpn --version did not run: $("$bin" --version 2>&1 | tail -5)"
	echo "  $("$bin" --version 2>&1 | head -1)"
	[ -f /etc/systemd/system/ostiole-openvpn@.service ] ||
		fail "ostiole-openvpn@.service was not written"
	case "$(distro_id)" in
	rocky | rhel | almalinux | centos)
		pkg_present kmod-ovpn || elrepo_behind || fail "kmod-ovpn was not installed"
		grep -qxF elrepo /etc/ostiole/added-repos 2>/dev/null ||
			fail "ELRepo is not in the registry of repositories the installer added"
		[ "$(stat -c %a /etc/ostiole/added-repos)" = 600 ] ||
			fail "the registry is mode $(stat -c %a /etc/ostiole/added-repos), want 600"
		;;
	*)
		[ ! -f /etc/ostiole/added-repos ] || ! grep -qxF elrepo /etc/ostiole/added-repos ||
			fail "the registry names ELRepo on a router that has none"
		;;
	esac
	# Connecting is an apply, not an install: nothing here starts one.
	! systemctl list-units --state=active 'ostiole-openvpn@*' 2>/dev/null | grep -q ostiole-openvpn ||
		fail "an ostiole-openvpn instance is running, and nothing asked it to"
}

# assert_wireless is the end state of the opt-in radio packages: on the
# router, with a unit of ours, and nothing started it.
assert_wireless() {
	step "$1: hostapd and iw are on this router"
	for cmd in hostapd iw; do
		command -v "$cmd" >/dev/null 2>&1 || PATH="$PATH:/usr/sbin:/sbin" command -v "$cmd" >/dev/null 2>&1 ||
			fail "$cmd is not on this router"
	done
	[ -f /lib/firmware/regulatory.db ] || [ -f /usr/lib/firmware/regulatory.db ] ||
		fail "no regulatory database; every radio would stay on the lowest power"
	systemctl cat ostiole-hostapd@.service >/dev/null 2>&1 ||
		fail "ostiole-hostapd@.service was not written"
	state=$(systemctl is-enabled hostapd.service 2>&1 || true)
	case "$state" in
	masked | not-found | disabled | *"No such file"*) ;;
	*) fail "hostapd.service is $state, want masked or gone" ;;
	esac
	# Serving a network is an apply, not an install: nothing here starts one.
	! systemctl list-units --state=active 'ostiole-hostapd@*' 2>/dev/null | grep -q ostiole-hostapd ||
		fail "an ostiole-hostapd instance is running, and nothing asked it to"
}

# assert_proxy is the end state of the opt-in sidecar: on the router,
# with a unit and an account of ours, and nothing started it.
assert_proxy() {
	step "$1: ostiole-proxy is on this router"
	command -v ostiole-proxy >/dev/null 2>&1 || PATH="$PATH:/usr/sbin:/sbin" command -v ostiole-proxy >/dev/null 2>&1 ||
		fail "ostiole-proxy is not on this router"
	systemctl cat ostiole-proxy.service >/dev/null 2>&1 ||
		fail "ostiole-proxy.service was not written"
	getent passwd ostiole-proxy >/dev/null 2>&1 ||
		fail "the ostiole-proxy account was not created"
	# Publishing a site is an apply, not an install: nothing here starts it.
	! systemctl is-active ostiole-proxy.service >/dev/null 2>&1 ||
		fail "ostiole-proxy.service is running, and nothing asked it to"
}

# no_warnings holds the installer to its own output: a line that starts
# with "warning:" is something it could not do, and on a stock image
# there is nothing it should not be able to do but install a kmod-ovpn
# ELRepo has not built yet.
no_warnings() {
	left=$(grep '^warning:' "$1") || return 0
	if elrepo_behind; then
		left=$(printf '%s\n' "$left" | grep -vxF "$KMOD_OVPN_MISSING") || return 0
	fi
	printf '%s\n' "$left"
	fail "the install warned about something"
}

KMOD_OVPN_MISSING="warning: kmod-ovpn did not install; OpenVPN runs its data channel in userspace"

# elrepo_behind says ELRepo's newest kmod-ovpn was built for an older point
# release than the kernel the repositories offer. A point release changes
# the kernel symbols the module needs, so it cannot install until ELRepo
# builds it again, which lags the release by weeks. The kernel decides, not
# os-release: an image can trail its repositories.
elrepo_behind() {
	case "$(distro_id)" in
	rocky | rhel | almalinux | centos) ;;
	*) return 1 ;;
	esac
	kernel=$(el_minor kernel-core)
	built=$(el_minor kmod-ovpn --repo elrepo)
	[ -n "$kernel" ] && [ -n "$built" ] && [ "$built" -lt "$kernel" ] || return 1
	echo "  note: ELRepo's kmod-ovpn is for point release $built, the kernel for $kernel; OpenVPN's data channel runs in userspace" >&2
}

# el_minor is the point release of a package's newest build: 3 for
# 6.12.0-264.16.1.el10_3.
el_minor() {
	pkg=$1
	shift
	dnf_ci -q repoquery "$@" --latest-limit 1 --qf '%{release}\n' "$pkg" 2>/dev/null |
		sed -n 's/.*\.el[0-9]*_\([0-9][0-9]*\).*/\1/p' | head -1
}

step "the documented install, agreed to in advance"
# Piped, with the answer passed through `sh -s --`, because that is the
# published one-liner and because a pipe leaves stdin useless for the
# question the installer asks. Fetched to a file first and checked: the
# status of `curl | sh` is the shell's, and a shell given nothing to
# read exits 0, which would pass this step without installing anything.
curl -fsSL "$BASE/install.sh" >/tmp/install.sh
[ -s /tmp/install.sh ] || fail "$BASE/install.sh served nothing"
# shellcheck disable=SC2002 # the pipe is what is being tested
cat /tmp/install.sh | OSTIOLE_BASE_URL="$BASE" OSTIOLE_VERSION="$VERSION" sh -s -- --yes >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log; fail "the documented install failed"; }
cat /tmp/install.log
no_warnings /tmp/install.log

assert_router "install"

step "the install ends with a pointer to the setup code, never the code"
# The log is no terminal, as a detached unit or cloud-init is none, so the
# closing points at the command and leaves the code out of the journal.
tail -n 20 /tmp/install.log | grep -qF 'ostiole setup-code' ||
	fail "the install's last lines do not point at ostiole setup-code"
# C locale so the character class means upper-case Crockford only.
if LC_ALL=C grep -Eqw '[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}' /tmp/install.log ||
	grep -qF '#code=' /tmp/install.log; then
	fail "the install log carries a setup code"
fi

step "ostiole setup-code prints a code and a link that carries it"
ostiole setup-code >/tmp/setup-code.log 2>&1 ||
	{ cat /tmp/setup-code.log; fail "ostiole setup-code failed"; }
cat /tmp/setup-code.log
code=$(LC_ALL=C grep -Ewo '[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}' /tmp/setup-code.log | head -1)
[ -n "$code" ] || fail "ostiole setup-code printed no XXXX-XXXX-XXXX code"
grep -qF "/setup#code=$code" /tmp/setup-code.log ||
	fail "ostiole setup-code printed no /setup#code= link with that code"

step "setup is refused without the code, and takes it once"
# The header is what a browser sends; without it the 403 would be the
# CSRF check's and not the code's.
setup_url=https://127.0.0.1:9443/api/v1/setup
setup_post() {
	setup_code=$1
	shift
	curl -sk -o /tmp/setup-reply.json -w '%{http_code}' "$@" \
		-H 'Content-Type: application/json' -H 'X-Requested-With: ostiole' \
		-d "{\"username\":\"admin\",\"password\":\"a long passphrase for the test router\",\"code\":\"$setup_code\"}" \
		"$setup_url"
}
needed() { curl -fsSk "$setup_url" | grep -Eq "\"needed\": ?$1"; }
needed true || fail "the setup page does not say an account is needed"
for attempt in "" AAAA-AAAA-AAAA; do
	status=$(setup_post "$attempt")
	[ "$status" = 403 ] || { cat /tmp/setup-reply.json; fail "setup with code '$attempt' answered $status, want 403"; }
	! grep -qi 'x-requested-with' /tmp/setup-reply.json || fail "the 403 for '$attempt' is the CSRF check's, not the code's"
done
needed true || fail "a refused setup made an account"
status=$(setup_post "$code" -c /tmp/ostiole-cookies.txt)
[ "$status" = 201 ] || { cat /tmp/setup-reply.json; fail "setup with the code answered $status, want 201"; }
needed false || fail "an account was made and setup is still needed"
[ ! -e /etc/ostiole/setup-code.json ] || fail "the setup code is still on file after it was used"
status=$(setup_post "$code")
[ "$status" = 409 ] || { cat /tmp/setup-reply.json; fail "setup with the used code answered $status, want 409"; }

step "a second run inside the revert window removes nothing"
# A timer of the name the handover arms stands for the window, and ppp,
# which the install put on and the repair below puts back, for a package
# the handover left to remove.
systemd-run --quiet --unit=ostiole-network-revert --on-active=900 --timer-property=AccuracySec=1s true ||
	fail "could not arm a stand-in revert timer"
[ -f /etc/ostiole/network-takeover.json ] || fail "the install left no handover record"
ostiole takeover --network --for-install --remove-on-confirm ppp >/tmp/window.log 2>&1 ||
	{ cat /tmp/window.log; fail "the install's handover step failed inside the window"; }
cat /tmp/window.log
grep -qF 'a handover is waiting to be confirmed; nothing was removed' /tmp/window.log ||
	fail "the handover step did not say it was waiting"
pkg_present ppp || fail "ppp was removed while a revert was armed"
systemctl stop ostiole-network-revert.timer
step "and finishes the removal once nothing is armed"
# Without the list: the blocked run above saved it in the record.
ostiole takeover --network --for-install >/tmp/window2.log 2>&1 ||
	{ cat /tmp/window2.log; fail "the handover step failed after the window"; }
cat /tmp/window2.log
! pkg_present ppp || fail "ppp is still installed after the window closed"

step "ostiole repair puts it all back"
ostiole repair --yes >/tmp/repair.log 2>&1 ||
	{ cat /tmp/repair.log; fail "ostiole repair failed"; }
no_warnings /tmp/repair.log

assert_router "repair"

# Whether this image has gpg already. None of the installs below uses it:
# the key travels as an armored file so that no router needs it.
if command -v gpg >/dev/null 2>&1; then
	echo "  note: gpg is on this image, so the installs below do not prove a router can do without it"
fi

step "ostiole repair --tailscale is refused before anything runs"
if ostiole repair --yes --tailscale >/tmp/tailscale.log 2>&1; then
	cat /tmp/tailscale.log
	fail "ostiole repair accepted the removed --tailscale flag"
fi
grep -q 'unknown flag' /tmp/tailscale.log ||
	{ cat /tmp/tailscale.log; fail "the refusal does not say the flag is unknown"; }
! pkg_present tailscale || fail "a refused repair installed Tailscale"

# The first cases need a router that has no Tailscale, which this one has not
# yet. Arch has no repository to get wrong, and no key.
case "$(manager)" in
pacman) ;;
*)
	step "a key that does not verify installs nothing and leaves nothing behind"
	script_key AUR_UPNP_KEY >/tmp/other-key.asc
	tailscale_with_key /tmp/other-key.asc /tmp/install-wrongkey.sh
	keyring_before=""
	[ "$(manager)" != dnf ] || keyring_before=$(rpm -qa 'gpg-pubkey*' | sort)
	if tailscale_script install /tmp/install-wrongkey.sh; then
		cat /tmp/tailscale-script.log
		fail "an install with the wrong key succeeded"
	fi
	tail -5 /tmp/tailscale-script.log
	assert_no_tailscale "wrong key"
	assert_unmasked "wrong key"
	# Whatever key the install tried must not have been left trusted.
	[ "$(manager)" != dnf ] || [ "$keyring_before" = "$(rpm -qa 'gpg-pubkey*' | sort)" ] ||
		fail "the failed install changed the rpm keyring: $(rpm -qa 'gpg-pubkey*' | sort)"

	step "another Tailscale source stops the install and is left as it was"
	script_key TAILSCALE_KEY >/tmp/tailscale-key.asc
	case "$(manager)" in
	apt-get)
		other=/etc/apt/sources.list.d/other-tailscale.list
		# The host in capitals: it is the same host.
		printf 'deb [trusted=yes] HTTPS://PKGS.TAILSCALE.COM/stable/debian trixie main\n' >"$other"
		held=/var/lib/apt/lists/pkgs.tailscale.com_stable_debian_dists_trixie_InRelease
		: >"$held"
		;;
	dnf)
		other=/etc/yum.repos.d/other-tailscale.repo
		# shellcheck disable=SC2016 # $basearch is dnf's, not the shell's
		printf '[other-tailscale]\nname=mine\nbaseurl=HTTPS://PKGS.TAILSCALE.COM/stable/fedora/$basearch\nenabled=0\n' >"$other"
		rpm --import /tmp/tailscale-key.asc
		;;
	esac
	sum=$(cksum <"$other")
	if tailscale_script install; then
		cat /tmp/tailscale-script.log
		fail "an install went ahead beside another Tailscale source"
	fi
	grep -q "another Tailscale source is set up in $other" /tmp/tailscale-script.log ||
		{ cat /tmp/tailscale-script.log; fail "the refusal does not name $other"; }
	[ "$(cksum <"$other")" = "$sum" ] || fail "$other was changed"
	! pkg_present tailscale || fail "tailscale was installed beside another source"
	for f in $TS_FILES; do
		[ ! -e "$f" ] || fail "$f was written"
	done
	assert_unmasked "another source"
	case "$(manager)" in
	apt-get) [ -e "$held" ] || fail "apt's lists from the other source were deleted" ;;
	dnf) rpm_summaries | grep -qF '<info@tailscale.com>' || fail "the other source's key left the rpm keyring" ;;
	esac
	rm -f "$other" "${held:-}"
	;;
esac

step "install over what older releases left replaces it, twice"
case "$(manager)" in
apt-get)
	printf 'deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian trixie main\n' >/etc/apt/sources.list.d/tailscale.list
	printf 'x' >/usr/share/keyrings/tailscale-archive-keyring.gpg
	# What does not set up a source must not be taken for one: a line that is
	# commented out, and a file apt does not read.
	printf '# deb https://pkgs.tailscale.com/stable/debian trixie main\n' >/etc/apt/sources.list.d/commented-tailscale.list
	printf 'deb https://pkgs.tailscale.com/stable/debian trixie main\n' >/etc/apt/sources.list.d/old-tailscale.list.bak
	;;
dnf)
	# shellcheck disable=SC2016 # $basearch is dnf's, not the shell's
	printf '[tailscale-stable]\nname=Tailscale stable\nbaseurl=https://pkgs.tailscale.com/stable/fedora/$basearch\nenabled=1\n' >/etc/yum.repos.d/tailscale.repo
	# shellcheck disable=SC2016 # $basearch is dnf's, not the shell's
	printf '[commented]\nname=mine\n#baseurl=https://pkgs.tailscale.com/stable/fedora/$basearch\nenabled=0\n' >/etc/yum.repos.d/commented-tailscale.repo
	# shellcheck disable=SC2016 # $basearch is dnf's, not the shell's
	printf '[old]\nname=mine\nbaseurl=https://pkgs.tailscale.com/stable/fedora/$basearch\nenabled=0\n' >/etc/yum.repos.d/old-tailscale.repo.bak
	;;
pacman)
	sync_before=$(ls -l --time-style=full-iso /var/lib/pacman/sync)
	;;
esac
ostiole tailscale-package install >/tmp/ts-install1.log 2>&1 ||
	{ cat /tmp/ts-install1.log; fail "ostiole tailscale-package install failed"; }
no_warnings /tmp/ts-install1.log
ostiole tailscale-package install >/tmp/ts-install2.log 2>&1 ||
	{ cat /tmp/ts-install2.log; fail "the second ostiole tailscale-package install failed"; }
no_warnings /tmp/ts-install2.log
tailscale_script install || { cat /tmp/tailscale-script.log; fail "the script's install failed on a router that has Tailscale"; }
case "$(manager)" in
pacman)
	grep -qx 'source=distribution' /tmp/tailscale-script.log ||
		{ cat /tmp/tailscale-script.log; fail "the install does not say the package is the distribution's"; }
	[ "$sync_before" = "$(ls -l --time-style=full-iso /var/lib/pacman/sync)" ] ||
		fail "the install refreshed Arch's package databases: a refresh without an upgrade breaks pinned packages"
	;;
*)
	grep -qx 'source=tailscale' /tmp/tailscale-script.log ||
		{ cat /tmp/tailscale-script.log; fail "a repeated install does not say the package is Tailscale's"; }
	;;
esac
rm -f /etc/apt/sources.list.d/commented-tailscale.list /etc/apt/sources.list.d/old-tailscale.list.bak \
	/etc/yum.repos.d/commented-tailscale.repo /etc/yum.repos.d/old-tailscale.repo.bak

assert_tailscale "package install"
assert_router "package install"

step "a plain repair keeps Tailscale as the package install left it"
ostiole repair --yes >/tmp/repair6.log 2>&1 ||
	{ cat /tmp/repair6.log; fail "the repair after tailscale-package install failed"; }
no_warnings /tmp/repair6.log

assert_tailscale "plain repair after the package install"

case "$(manager)" in
apt-get)
	step "a higher tailscale from another source is never the candidate"
	# Tailscale's repository is the only source of the package, whatever
	# version another source offers: Debian and Ubuntu ship none today.
	fake=/var/tmp/fake-tailscale
	mkdir -p "$fake/pkg/DEBIAN" "$fake/repo"
	printf 'Package: tailscale\nVersion: 9.9.9\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: stand-in\n' >"$fake/pkg/DEBIAN/control"
	dpkg-deb -Znone --build "$fake/pkg" "$fake/repo/tailscale_9.9.9_all.deb" >/dev/null
	printf 'Package: tailscale\nVersion: 9.9.9\nArchitecture: all\nMaintainer: test <test@example.com>\nFilename: ./tailscale_9.9.9_all.deb\nSize: %s\nSHA256: %s\nDescription: stand-in\n' \
		"$(stat -c %s "$fake/repo/tailscale_9.9.9_all.deb")" \
		"$(sha256sum "$fake/repo/tailscale_9.9.9_all.deb" | cut -d' ' -f1)" >"$fake/repo/Packages"
	echo "deb [trusted=yes] file:$fake/repo ./" >/etc/apt/sources.list.d/fake-tailscale.list
	apt-get update >/tmp/fake-update.log 2>&1 || { cat /tmp/fake-update.log; fail "apt-get update failed with the stand-in source"; }
	apt-cache policy tailscale | grep -q '^     9\.9\.9 -1$' ||
		fail "the stand-in 9.9.9 is not pinned out: $(apt-cache policy tailscale | head -12)"
	[ "$(apt-cache policy tailscale | sed -n 's/^  Candidate: //p')" != 9.9.9 ] ||
		fail "a higher version from another source is the candidate"
	apt_installed_from_tailscale || fail "the installed tailscale no longer comes from pkgs.tailscale.com"
	rm -rf "$fake" /etc/apt/sources.list.d/fake-tailscale.list
	apt-get update -qq >/dev/null 2>&1 || fail "apt-get update failed after the stand-in source went"

	step "an install sees a source with a priority of 1000, which apt lays out with one space less, as Tailscale's"
	# A pin on the origin gives the source line that priority, whatever the
	# package's own pin says of its versions; the install that follows asks
	# where the package came from. How the function reads other lines is
	# install-script-test.sh's.
	printf 'Package: *\nPin: origin "pkgs.tailscale.com"\nPin-Priority: 1000\n' >/etc/apt/preferences.d/zz-ostiole-test
	DEBIAN_FRONTEND=noninteractive apt-get remove --purge -y -qq tailscale >/dev/null 2>&1 || fail "could not remove tailscale"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install did not see a source with a priority of 1000 as Tailscale's"; }
	apt-cache policy tailscale | grep -q '^ \{7\}1000 https://pkgs\.tailscale\.com/' ||
		{ apt-cache policy tailscale | head -12; fail "apt did not give the source a priority of 1000, so nothing was tested"; }
	rm -f /etc/apt/preferences.d/zz-ostiole-test
	;;
esac

step "repo-remove, which the purge runs, takes the repository out and leaves the package"
repo_remove_out=$(OSTIOLE_TAILSCALE=repo-remove OSTIOLE_IGNORE_KERNEL=1 OSTIOLE_NO_DOWNLOAD=1 \
	sh /tmp/install.sh </dev/null 2>/tmp/ts-reporemove.err) ||
	{ cat /tmp/ts-reporemove.err; fail "repo-remove failed"; }
case "$(manager)" in
pacman) [ -z "$repo_remove_out" ] || fail "repo-remove said '$repo_remove_out' on Arch, which has no repository" ;;
*) [ "$repo_remove_out" = repo=removed ] || fail "repo-remove said '$repo_remove_out', want repo=removed" ;;
esac
hash -r
{ command -v tailscaled || PATH="$PATH:/usr/sbin:/sbin" command -v tailscaled; } >/dev/null 2>&1 ||
	fail "repo-remove took tailscaled off the router"
pkg_present tailscale || fail "repo-remove took the tailscale package off the router"
for f in $TS_FILES; do
	[ ! -e "$f" ] || fail "repo-remove left $f"
done
! grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null || fail "repo-remove left its registry line"
! ls /var/lib/apt/lists/pkgs.tailscale.com_* >/dev/null 2>&1 || fail "repo-remove left apt's lists from pkgs.tailscale.com"
case "$(manager)" in
dnf) ! rpm_summaries | grep -qF 'Tailscale Inc.' || fail "repo-remove left Tailscale's key in the rpm keyring" ;;
esac
repo_remove_out=$(OSTIOLE_TAILSCALE=repo-remove OSTIOLE_IGNORE_KERNEL=1 OSTIOLE_NO_DOWNLOAD=1 \
	sh /tmp/install.sh </dev/null 2>/tmp/ts-reporemove.err) ||
	{ cat /tmp/ts-reporemove.err; fail "a second repo-remove failed"; }
[ -z "$repo_remove_out" ] || fail "a second repo-remove said '$repo_remove_out', want nothing"
# The removals below are meant to find the repository, its key and its pin
# there, so they are put back first.
case "$(manager)" in
pacman) ;;
*)
	ostiole tailscale-package repo >/tmp/ts-repo-back.log 2>&1 ||
		{ cat /tmp/ts-repo-back.log; fail "ostiole tailscale-package repo failed"; }
	grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null || fail "the repo job did not record the repository"
	;;
esac

# TS_UNREADABLE is what the Updates page says beside Tailscale's repository
# when a check could not read it. os_check runs the cron's own check of the
# operating system's updates, as `ostiole crons run` does, against a
# configuration directory of its own: this router has no config.json, and the
# daemon that is running keeps its state and its package manager lock in
# /etc/ostiole, which the check leaves alone. What it reads from the router is
# the registry of the repositories the installer added, at its fixed path. The
# note it leaves is in that directory's state file.
TS_UNREADABLE="Tailscale's repository could not be read at the last check, so its updates are not listed."
OS_CHECK_DIR=/var/tmp/ostiole-os-check
os_check() {
	rm -rf "$OS_CHECK_DIR"
	mkdir -m 0700 "$OS_CHECK_DIR"
	echo '{}' >"$OS_CHECK_DIR/config.json"
	ostiole --config-dir "$OS_CHECK_DIR" crons run system:os-update-check >/tmp/os-check.log 2>&1 ||
		{ cat /tmp/os-check.log; fail "the check of the system's updates failed"; }
}
unreadable_note_set() { grep -qF "$TS_UNREADABLE" "$OS_CHECK_DIR/updates/state.json" 2>/dev/null; }

# Another repository's cache, which only Tailscale's own may be taken from:
# dnf's `clean all --repo=` empties every one.
case "$(manager)" in
dnf)
	for d in /var/cache/libdnf5/bystander-0000 /var/cache/dnf/bystander-0000; do
		mkdir -p "$d"
		: >"$d/keep"
	done
	;;
esac
bystander_kept() {
	case "$(manager)" in
	dnf)
		for d in /var/cache/libdnf5/bystander-0000 /var/cache/dnf/bystander-0000; do
			[ -e "$d/keep" ] || fail "$1 emptied the cache of a repository that is not Tailscale's"
		done
		;;
	esac
}

case "$(manager)" in
pacman) ;;
*)
	step "a repo job that fails after the key is written takes the key away, so the next one tries again"
	if [ "$(manager)" = dnf ]; then
		ts_key_file=/etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale
	else
		ts_key_file=/usr/share/keyrings/ostiole-tailscale.asc
	fi
	# A directory where the registry's file goes: the last write fails.
	mv /etc/ostiole/added-repos /tmp/added-repos.keep
	mkdir /etc/ostiole/added-repos
	# A key that differs is what makes dnf write it all again.
	echo junk >>"$ts_key_file"
	if ostiole tailscale-package repo >/tmp/ts-repo-fail.log 2>&1; then
		cat /tmp/ts-repo-fail.log
		fail "a repo job that could not record the repository succeeded"
	fi
	rmdir /etc/ostiole/added-repos
	mv /tmp/added-repos.keep /etc/ostiole/added-repos
	[ ! -e "$ts_key_file" ] || fail "the key file was left after a failed job: nothing would rewrite the rest"
	case "$(manager)" in
	dnf)
		! rpm_summaries | grep -qF '<info@tailscale.com>' || fail "the failed job left its key in the rpm keyring"
		! ls -d /var/cache/libdnf5/ostiole-tailscale-* /var/cache/dnf/ostiole-tailscale-* >/dev/null 2>&1 ||
			fail "the failed job left dnf's cache for the repository"
		bystander_kept "the failed job"
		;;
	esac
	ostiole tailscale-package repo >/tmp/ts-repo-fail2.log 2>&1 ||
		{ cat /tmp/ts-repo-fail2.log; fail "the next repo job did not recover"; }
	[ "$(cat "$ts_key_file")" = "$(script_key TAILSCALE_KEY)" ] ||
		fail "the key file is not the one the release carries after the retry"

	if [ "$(manager)" = dnf ]; then
		step "a repo job that finds the right key and cannot record the repository takes the key away too"
		# No junk this time: the key is the release's, which dnf takes as a
		# repository that only needs its file written.
		mv /etc/ostiole/added-repos /tmp/added-repos.keep
		mkdir /etc/ostiole/added-repos
		if ostiole tailscale-package repo >/tmp/ts-repo-fast.log 2>&1; then
			cat /tmp/ts-repo-fast.log
			fail "a repo job that could not record the repository succeeded"
		fi
		rmdir /etc/ostiole/added-repos
		mv /tmp/added-repos.keep /etc/ostiole/added-repos
		[ ! -e "$ts_key_file" ] || fail "the right key file was left after a failed job: nothing would record the repository"
		ostiole tailscale-package repo >/tmp/ts-repo-fast2.log 2>&1 ||
			{ cat /tmp/ts-repo-fast2.log; fail "the next repo job did not recover"; }
		grep -qxF ostiole-tailscale /etc/ostiole/added-repos || fail "the repo job did not record the repository"
	fi
	;;
esac

case "$(manager)" in
dnf)
	step "a rotated key is replaced everywhere it is trusted, and a cut network leaves nothing to retry on"
	ensure_gpg
	# An earlier key of Tailscale's, which nothing here can sign with: the
	# same name in the rpm keyring is what finds it.
	rot=$(mktemp -d)
	chmod 700 "$rot"
	GNUPGHOME="$rot" gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
		'Tailscale Inc. (Package repository signing key) <rotation-test@example.com>' rsa2048 sign never >/dev/null 2>&1 ||
		fail "could not make a stand-in for an earlier Tailscale key"
	GNUPGHOME="$rot" gpg --batch --armor --export rotation-test@example.com >/tmp/old-key.asc
	swap_in_old_key() {
		cat /tmp/old-key.asc >/etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale
		rpm --import /tmp/old-key.asc
		rm -rf /var/cache/libdnf5/ostiole-tailscale-* /var/cache/dnf/ostiole-tailscale-*
	}
	swap_in_old_key
	rpm_summaries | grep -qF 'rotation-test@example.com' || fail "the stand-in key did not reach the rpm keyring"
	ostiole tailscale-package repo >/tmp/ts-repo.log 2>&1 ||
		{ cat /tmp/ts-repo.log; fail "ostiole tailscale-package repo failed"; }
	! rpm_summaries | grep -qF 'rotation-test@example.com' || fail "the earlier key is still in the rpm keyring"
	rpm_summaries | grep -qF '<info@tailscale.com>' || fail "Tailscale's key is not in the rpm keyring"
	[ "$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale)" = "$(script_key TAILSCALE_KEY)" ] ||
		fail "the key file is not the one the release carries"
	# The repository made mandatory and refreshed: with the file's own
	# skip_if_unavailable=1 an unreadable one would only be skipped.
	rc=0
	dnf_ci -q --repo=ostiole-tailscale --setopt=ostiole-tailscale.skip_if_unavailable=0 --refresh \
		check-update </dev/null >/tmp/ts-check.log 2>&1 || rc=$?
	case "$rc" in 0 | 100) ;; *) cat /tmp/ts-check.log; fail "dnf check-update could not read the repository unasked (exit $rc)" ;; esac
	bystander_kept "the key rotation"

	swap_in_old_key
	# Both families, since a resolver may ask for either first.
	printf '192.0.2.1 pkgs.tailscale.com\n2001:db8::1 pkgs.tailscale.com\n' >>/etc/hosts
	if ostiole tailscale-package repo >/tmp/ts-repo2.log 2>&1; then
		cat /tmp/ts-repo2.log
		fail "a repo job that could not reach Tailscale succeeded"
	fi
	grep -v 'pkgs.tailscale.com' /etc/hosts >/tmp/hosts.clean
	cat /tmp/hosts.clean >/etc/hosts
	[ ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale ] ||
		fail "a failed key replacement left the key file, so nothing would try again"
	! rpm_summaries | grep -qF '<info@tailscale.com>' || fail "a failed key replacement left Tailscale's key in the rpm keyring"
	! ls -d /var/cache/libdnf5/ostiole-tailscale-* /var/cache/dnf/ostiole-tailscale-* >/dev/null 2>&1 ||
		fail "a failed key replacement left dnf's cache for the repository"
	bystander_kept "the failed key replacement"
	ostiole tailscale-package repo >/tmp/ts-repo3.log 2>&1 ||
		{ cat /tmp/ts-repo3.log; fail "the repo job did not recover once the network was back"; }
	[ "$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale)" = "$(script_key TAILSCALE_KEY)" ] ||
		fail "the key file is not the one the release carries after the retry"

	step "a check that cannot reach Tailscale's repository says so, and stops saying so once it can"
	# Here the key and its keyring are in place, so only the network can make
	# the repository unreadable. A refused connection stands for the outage: one
	# that is silently dropped holds a check for the whole of its three minutes.
	os_check
	! unreadable_note_set || fail "a check that could read Tailscale's repository left the note about it"
	printf '127.0.0.1 pkgs.tailscale.com\n::1 pkgs.tailscale.com\n' >>/etc/hosts
	os_check
	grep -v 'pkgs.tailscale.com' /etc/hosts >/tmp/hosts.clean
	cat /tmp/hosts.clean >/etc/hosts
	unreadable_note_set || fail "a check that could not reach Tailscale's repository left no note: $(cat "$OS_CHECK_DIR/updates/state.json")"
	os_check
	! unreadable_note_set || fail "the note about Tailscale's repository stayed after a check could read it"

	step "a repo job killed while dnf fetches the repository leaves a key file that is not the release's, so the next one runs"
	# A reboot or the job's timeout kills it with no cleanup. A stand-in for
	# dnf kills the script when it is asked for the makecache. /tmp is
	# mounted noexec, so a stand-in there would never run.
	cut=$(mktemp -d -p /var/tmp)
	cat >"$cut/dnf" <<EOF
#!/bin/sh
case " \$* " in *" makecache "*) kill -KILL \$PPID; exit 1 ;; esac
exec $(command -v dnf) "\$@"
EOF
	chmod +x "$cut/dnf"
	swap_in_old_key
	if PATH="$cut:$PATH" OSTIOLE_TAILSCALE=repo OSTIOLE_NO_DOWNLOAD=1 OSTIOLE_IGNORE_KERNEL=1 \
		sh /tmp/install.sh </dev/null >/tmp/ts-cut.log 2>&1; then
		cat /tmp/ts-cut.log
		fail "a repo job killed at the makecache succeeded"
	fi
	rm -rf "$cut"
	[ "$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale 2>/dev/null)" != "$(script_key TAILSCALE_KEY)" ] ||
		fail "a repo job killed before dnf had the key left the release's key file, so nothing would run it again"
	ostiole tailscale-package repo >/tmp/ts-repo4.log 2>&1 ||
		{ cat /tmp/ts-repo4.log; fail "the repo job did not recover after the kill"; }
	rc=0
	dnf_ci -q --repo=ostiole-tailscale --setopt=ostiole-tailscale.skip_if_unavailable=0 --refresh \
		check-update </dev/null >/tmp/ts-check2.log 2>&1 || rc=$?
	case "$rc" in 0 | 100) ;; *) cat /tmp/ts-check2.log; fail "dnf check-update could not read the repository after the kill (exit $rc)" ;; esac
	! grep -q 'Is this ok' /tmp/ts-check2.log || { cat /tmp/ts-check2.log; fail "a check asked about a key after the recovery"; }

	step "a key that only ends like Tailscale's is left in the rpm keyring when the earlier key is forgotten"
	# rpm 6 names a key by its whole fingerprint, so another key with the same
	# last 8 hex is not Tailscale's. A stand-in for rpm lists one more key of
	# that kind, and writes down any request to remove it.
	fake=$(mktemp -d -p /var/tmp)
	cat >"$fake/rpm" <<EOF
#!/bin/sh
echo ran >>$fake/ran
case "\$*" in
*'%{RELEASE}'*)
	$(command -v rpm) "\$@"
	printf 'gpg-pubkey-11111111111111111111111111111111957f5868-aaaaaaaa\t11111111111111111111111111111111957f5868\tAnother key <another@example.com> public key\n'
	;;
'-e gpg-pubkey-1111'*) echo "\$2" >>$fake/asked ;;
*) exec $(command -v rpm) "\$@" ;;
esac
EOF
	chmod +x "$fake/rpm"
	swap_in_old_key
	PATH="$fake:$PATH" OSTIOLE_TAILSCALE=repo OSTIOLE_NO_DOWNLOAD=1 OSTIOLE_IGNORE_KERNEL=1 \
		sh /tmp/install.sh </dev/null >/tmp/ts-fake.log 2>&1 ||
		{ cat /tmp/ts-fake.log; fail "the repo job failed beside a key that only ends like Tailscale's"; }
	[ -s "$fake/ran" ] || fail "the stand-in for rpm never ran"
	[ ! -s "$fake/asked" ] || fail "the repo job removed $(cat "$fake/asked"), which is not Tailscale's key: it only ends in the same 8 hex"
	! rpm_summaries | grep -qF 'rotation-test@example.com' || fail "the earlier key is still in the rpm keyring"
	rm -rf "$fake" "$rot"
	;;
apt-get)
	step "a rotated key is replaced, and apt reads the repository again"
	cat /tmp/other-key.asc >/usr/share/keyrings/ostiole-tailscale.asc
	# Held to a W: or E: line that names the host, as apt words it.
	apt-get update >/tmp/ts-apt-swapped.log 2>&1 || true
	grep -qE '^(W|E): .*pkgs\.tailscale\.com' /tmp/ts-apt-swapped.log ||
		{ cat /tmp/ts-apt-swapped.log; fail "a key that does not verify went unnoticed by apt"; }
	os_check
	unreadable_note_set || fail "a check that could not verify Tailscale's repository left no note: $(cat "$OS_CHECK_DIR/updates/state.json")"
	ostiole tailscale-package repo >/tmp/ts-repo.log 2>&1 ||
		{ cat /tmp/ts-repo.log; fail "ostiole tailscale-package repo failed"; }
	[ "$(cat /usr/share/keyrings/ostiole-tailscale.asc)" = "$(script_key TAILSCALE_KEY)" ] ||
		fail "the key file is not the one the release carries"
	apt-get update >/tmp/ts-apt-fixed.log 2>&1 || { cat /tmp/ts-apt-fixed.log; fail "apt-get update failed after the key was replaced"; }
	! grep -qE '^(W|E): .*pkgs\.tailscale\.com' /tmp/ts-apt-fixed.log ||
		{ cat /tmp/ts-apt-fixed.log; fail "apt still complains about the repository after the key was replaced"; }
	os_check
	! unreadable_note_set || fail "the note about Tailscale's repository stayed after a check could read it"
	;;
esac

step "a removal the package manager refuses fails and keeps tailscaled.service masked"
case "$(manager)" in
dnf)
	mkdir -p /etc/dnf/protected.d
	echo tailscale >/etc/dnf/protected.d/ostiole-test.conf
	;;
apt-get)
	cp -p /var/lib/dpkg/info/tailscale.prerm /tmp/tailscale.prerm
	printf '#!/bin/sh\nexit 1\n' >/var/lib/dpkg/info/tailscale.prerm
	;;
pacman)
	cp -p /etc/pacman.conf /tmp/pacman.conf
	sed -i 's/^#\?HoldPkg .*/HoldPkg = pacman glibc tailscale/' /etc/pacman.conf
	;;
esac
if tailscale_script remove; then
	cat /tmp/tailscale-script.log
	fail "a removal the package manager refused succeeded"
fi
case "$(manager)" in
dnf) rm -f /etc/dnf/protected.d/ostiole-test.conf ;;
apt-get) cp -p /tmp/tailscale.prerm /var/lib/dpkg/info/tailscale.prerm ;;
pacman) cp -p /tmp/pacman.conf /etc/pacman.conf ;;
esac
pkg_present tailscale || fail "the refused removal took the package anyway"
state=$(systemctl is-enabled tailscaled.service 2>&1 || true)
[ "$state" = masked ] || fail "tailscaled.service is $state after a refused removal, want masked"

case "$(manager)" in
apt-get)
	step "an install over a package dpkg left half-configured finishes it, and fails when it cannot"
	# What a reboot in the middle of an install leaves.
	half_configured() {
		awk '/^Package: tailscale$/ { t = 1 } t && /^Status:/ { print "Status: install ok half-configured"; t = 0; next } { print }' \
			/var/lib/dpkg/status >/tmp/dpkg-status.new
		cat /tmp/dpkg-status.new >/var/lib/dpkg/status
	}
	half_configured
	[ "$(dpkg-query -W -f '${db:Status-Status}' tailscale)" = half-configured ] || fail "could not leave tailscale half-configured"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "a repeated install did not finish the configuration"; }
	[ "$(dpkg-query -W -f '${db:Status-Status}' tailscale)" = installed ] || fail "tailscale is still not configured after the install"
	half_configured
	cp -p /var/lib/dpkg/info/tailscale.postinst /tmp/tailscale.postinst
	printf '#!/bin/sh\nexit 1\n' >/var/lib/dpkg/info/tailscale.postinst
	if tailscale_script install; then
		cat /tmp/tailscale-script.log
		fail "an install reported success over a package that will not configure"
	fi
	cp -p /tmp/tailscale.postinst /var/lib/dpkg/info/tailscale.postinst
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install did not recover once the package could configure"; }
	[ "$(dpkg-query -W -f '${db:Status-Status}' tailscale)" = installed ] || fail "tailscale is not configured after the recovery"

	# dpkg_killed runs dpkg and kills it once it has entered its stalled
	# maintainer script with an unapplied journal, as a reboot does.
	dpkg_killed() {
		rm -f /var/tmp/dpkg-cut-ready
		setsid dpkg "$@" >/dev/null 2>&1 &
		cut_pid=$!
		n=0
		while { [ ! -e /var/tmp/dpkg-cut-ready ] || [ -z "$(ls -A /var/lib/dpkg/updates)" ]; } && [ "$n" -lt 150 ]; do
			sleep 0.2
			n=$((n + 1))
		done
		kill -s KILL -- "-$cut_pid"
		wait "$cut_pid" 2>/dev/null || true
		rm -f /var/tmp/dpkg-cut-ready
		[ -n "$(ls -A /var/lib/dpkg/updates)" ] || fail "dpkg left no journal behind, so it was not cut short"
	}
	# dpkg_cut kills dpkg while a maintainer script of tailscale runs, as a
	# reboot does. dpkg then holds the package in a state it was cut short
	# in, with its journal not applied, and apt refuses to work at all.
	dpkg_cut() {
		cut_script=/var/lib/dpkg/info/tailscale.$1
		shift
		cp -p "$cut_script" /tmp/tailscale.maint
		printf '#!/bin/sh\ntouch /var/tmp/dpkg-cut-ready\nsleep 600\n' >"$cut_script"
		dpkg_killed "$@"
		cp -p /tmp/tailscale.maint "$cut_script"
	}
	tailscale_state() { dpkg-query -W -f '${db:Status-Status}' tailscale 2>/dev/null || echo none; }

	step "an install waits for dpkg's lock, then finishes a package a reboot cut short"
	command -v perl >/dev/null 2>&1 || pkg_install perl-base
	half_configured
	dpkg_cut postinst --configure tailscale
	[ "$(tailscale_state)" = half-configured ] || fail "tailscale is $(tailscale_state), want half-configured"
	# Another run of dpkg's, as a held fcntl lock: dpkg does not wait for it,
	# and flock(1) cannot take one. It lets go after 7 seconds so install.sh
	# hits the held lock and retries after 5 seconds.
	rm -f /tmp/dpkg-lock-held
	perl -e 'use Fcntl; sysopen(F, "/var/lib/dpkg/lock-frontend", O_RDWR | O_CREAT) or die "open: $!";
		my $l = pack("s s x4 q q l x4", F_WRLCK, 0, 0, 0, 0);
		fcntl(F, F_SETLK, $l) or die "lock: $!";
		print "held\n"; $| = 1; sleep 7' >/tmp/dpkg-lock-held &
	lock_pid=$!
	n=0
	while [ ! -s /tmp/dpkg-lock-held ] && [ "$n" -lt 50 ]; do
		sleep 0.2
		n=$((n + 1))
	done
	[ -s /tmp/dpkg-lock-held ] || fail "could not hold dpkg's lock"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install did not wait for dpkg's lock"; }
	grep -q ' locked by ' /tmp/tailscale-script.log || { cat /tmp/tailscale-script.log; fail "the install never hit dpkg's held lock"; }
	wait "$lock_pid" || true
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the install, want installed"

	step "an install and a removal finish a package whose removal a reboot cut short"
	dpkg_cut postrm --remove tailscale
	[ "$(tailscale_state)" = half-installed ] || fail "tailscale is $(tailscale_state), want half-installed"
	hash -r
	! PATH="$PATH:/usr/sbin:/sbin" command -v tailscaled >/dev/null 2>&1 || fail "tailscaled is still on the router after a cut removal"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install did not finish a package that was half removed"; }
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the install, want installed"
	dpkg_cut postrm --remove tailscale
	tailscale_script remove || { cat /tmp/tailscale-script.log; fail "the removal did not finish a package that was half removed"; }
	[ "$(tailscale_state)" = none ] || fail "tailscale is $(tailscale_state) after the removal, want none"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install after a finished removal failed"; }

	step "a removed package that kept its files does not stop an install beside a tailscaled put there by hand"
	DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq tailscale >/dev/null 2>&1 || fail "could not remove tailscale and keep its configuration"
	[ "$(tailscale_state)" = config-files ] || fail "tailscale is $(tailscale_state), want config-files"
	printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/tailscaled
	chmod +x /usr/local/bin/tailscaled
	hash -r
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install refused a tailscaled put there by hand because dpkg kept the old configuration"; }
	rm -f /usr/local/bin/tailscaled
	hash -r
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install after the hand-made tailscaled went failed"; }
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the install, want installed"

	step "an install and a removal recover a half-installed tailscale whose files are still on disk"
	half_dir=$(mktemp -d /var/tmp/half.XXXXXX)
	(
		cd "$half_dir" &&
			apt-get download tailscale >/dev/null 2>&1 &&
			dpkg-deb -R tailscale_*.deb pkg &&
			printf '#!/bin/sh\ntouch /var/tmp/dpkg-cut-ready\nsleep 600\n' >pkg/DEBIAN/preinst &&
			chmod 755 pkg/DEBIAN/preinst &&
			dpkg-deb -Znone -b pkg stuck.deb >/dev/null
	) || fail "could not make a package that stops in its preinst"
	dpkg_killed -i "$half_dir/stuck.deb"
	[ "$(tailscale_state)" = half-installed ] || fail "tailscale is $(tailscale_state), want half-installed"
	PATH="$PATH:/usr/sbin:/sbin" command -v tailscaled >/dev/null 2>&1 || fail "tailscaled is gone, so the binary-on-disk case was not tested"
	rm -f /etc/apt/sources.list.d/ostiole-tailscale.sources /var/lib/apt/lists/pkgs.tailscale.com_*
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install did not repair a half-installed tailscale with its source gone"; }
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the install, want installed"
	dpkg_killed -i "$half_dir/stuck.deb"
	rm -rf "$half_dir"
	[ "$(tailscale_state)" = half-installed ] || fail "tailscale is $(tailscale_state), want half-installed before removal"
	rm -f /etc/apt/sources.list.d/ostiole-tailscale.sources /var/lib/apt/lists/pkgs.tailscale.com_*
	tailscale_script remove || { cat /tmp/tailscale-script.log; fail "the removal did not purge a reinstreq half-installed tailscale"; }
	[ "$(tailscale_state)" = none ] || fail "tailscale is $(tailscale_state) after the removal, want none"
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install after purging a reinstreq tailscale failed"; }
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the reinstall, want installed"

	step "a journal that another package left is applied before a removal and before an install"
	stub_dir=$(mktemp -d /var/tmp/stub.XXXXXX)
	mkdir "$stub_dir/pkg" "$stub_dir/pkg/DEBIAN"
	printf 'Package: ostiole-ci-stub\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: stand-in\n' >"$stub_dir/pkg/DEBIAN/control"
	printf '#!/bin/sh\n[ -e /var/tmp/ostiole-ci-stub-done ] && exit 0\ntouch /var/tmp/ostiole-ci-stub-done /var/tmp/dpkg-cut-ready\nsleep 600\n' >"$stub_dir/pkg/DEBIAN/postinst"
	chmod 755 "$stub_dir/pkg/DEBIAN/postinst"
	dpkg-deb -Znone -b "$stub_dir/pkg" "$stub_dir/stub.deb" >/dev/null
	stub_cut() {
		rm -f /var/tmp/ostiole-ci-stub-done
		dpkg_killed -i "$stub_dir/stub.deb"
		[ "$(dpkg-query -W -f '${db:Status-Status}' ostiole-ci-stub)" = half-configured ] || fail "the stand-in package was not cut short in its postinst"
		[ "$(tailscale_state)" != half-configured ] && [ "$(tailscale_state)" != half-installed ] || fail "tailscale is $(tailscale_state), not clean"
	}
	stub_cut
	tailscale_script remove || { cat /tmp/tailscale-script.log; fail "the removal stopped at the journal of another package"; }
	[ "$(tailscale_state)" = none ] || fail "tailscale is $(tailscale_state) after the removal, want none"
	dpkg --purge ostiole-ci-stub >/dev/null 2>&1 || fail "could not remove the stand-in package"
	stub_cut
	tailscale_script install || { cat /tmp/tailscale-script.log; fail "the install stopped at the journal of another package"; }
	[ "$(tailscale_state)" = installed ] || fail "tailscale is $(tailscale_state) after the install, want installed"
	dpkg --purge ostiole-ci-stub >/dev/null 2>&1 || fail "could not remove the stand-in package"
	rm -rf "$stub_dir" /var/tmp/ostiole-ci-stub-done
	;;
esac

step "ostiole tailscale-package remove takes the package, its repository and the node off, twice"
for n in 1 2; do
	ostiole tailscale-package remove >"/tmp/ts-remove$n.log" 2>&1 ||
		{ cat "/tmp/ts-remove$n.log"; fail "ostiole tailscale-package remove failed (run $n)"; }
done
assert_no_tailscale "remove"
! systemctl cat ostiole-tailscaled.service >/dev/null 2>&1 ||
	fail "ostiole-tailscaled.service is still written"
[ ! -e /var/lib/tailscale ] && [ ! -e /var/cache/tailscale ] ||
	fail "the node's state is still on the router"
assert_unmasked "remove"
bystander_kept "the removal"
assert_router "remove"

step "a removal on a router with no Ostiole repository file still succeeds"
# The shape of a router that got its package some other way. The install is
# the script's own, to hold what the package manager says to stderr.
OSTIOLE_TAILSCALE=install OSTIOLE_IGNORE_KERNEL=1 OSTIOLE_NO_DOWNLOAD=1 \
	sh /tmp/install.sh </dev/null >/tmp/ts-install3.out 2>/tmp/ts-install3.err ||
	{ cat /tmp/ts-install3.err; fail "the script's install failed"; }
only_key_value_lines /tmp/ts-install3.out ||
	{ cat /tmp/ts-install3.out; fail "an install printed something other than source= and version= on stdout"; }
grep -q '^version=.' /tmp/ts-install3.out || { cat /tmp/ts-install3.out; fail "the install printed no version="; }
for f in /etc/yum.repos.d/ostiole-tailscale.repo /etc/apt/sources.list.d/ostiole-tailscale.sources; do
	rm -f "$f"
done
ostiole tailscale-package remove >/tmp/ts-remove3.log 2>&1 ||
	{ cat /tmp/ts-remove3.log; fail "ostiole tailscale-package remove failed without a repository file"; }
assert_no_tailscale "remove without a repository file"
bystander_kept "the removal without a repository file"
rm -rf /var/cache/libdnf5/bystander-0000 /var/cache/dnf/bystander-0000

step "a package from elsewhere is kept: install writes nothing of Ostiole's, and says it is the router's own"
case "$(manager)" in
dnf)
	case "$(distro_id)" in
	rocky | rhel | almalinux | centos)
		# A source of an older release: Tailscale's own, under its own name.
		# shellcheck disable=SC2016 # $basearch is dnf's, not the shell's
		printf '[tailscale-stable]\nname=Tailscale stable\nbaseurl=https://pkgs.tailscale.com/stable/rhel/%s/$basearch\nenabled=1\ntype=rpm\nrepo_gpgcheck=1\ngpgcheck=1\ngpgkey=https://pkgs.tailscale.com/stable/rhel/%s/repo.gpg\n' \
			"$(. /etc/os-release && echo "${VERSION_ID%%.*}")" "$(. /etc/os-release && echo "${VERSION_ID%%.*}")" >/etc/yum.repos.d/tailscale.repo
		;;
	esac
	# On Fedora this is Fedora's own build, with no repository of ours to hide it.
	dnf_ci install -y -q tailscale >/dev/null 2>&1 || fail "could not install tailscale the router's own way"
	;;
apt-get)
	# Read in subshells: os-release sets VERSION, which this script keeps.
	os_id=$(. /etc/os-release && echo "$ID")
	suite=$(. /etc/os-release && echo "${VERSION_CODENAME:-}")
	# A release Tailscale has no repository for yet takes the one the
	# script falls back on, which carries the same packages.
	case "$os_id" in
	debian) fallback=bookworm ;;
	*) fallback=noble ;;
	esac
	suite_status=404
	if [ -n "$suite" ]; then
		suite_status=$(curl -sS -o /dev/null -w '%{http_code}' -I -L --max-redirs 3 --proto =https --max-time 15 \
			"https://pkgs.tailscale.com/stable/$os_id/dists/$suite/InRelease") || fail "could not ask pkgs.tailscale.com about $suite"
	fi
	case "$suite_status" in
	200) ;;
	404) suite=$fallback ;;
	*) fail "pkgs.tailscale.com answered $suite_status for the $suite release" ;;
	esac
	curl -fsSL -o /usr/share/keyrings/tailscale-archive-keyring.gpg \
		"https://pkgs.tailscale.com/stable/$os_id/$suite.noarmor.gpg" || fail "could not fetch the older release's keyring"
	printf 'deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/%s %s main\n' \
		"$os_id" "$suite" >/etc/apt/sources.list.d/tailscale.list
	apt-get update -qq >/dev/null 2>&1 || fail "apt-get update failed with the older release's source"
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tailscale >/dev/null 2>&1 ||
		fail "could not install tailscale the router's own way"
	;;
pacman)
	pacman -S --noconfirm --needed tailscale >/dev/null 2>&1 || fail "could not install tailscale the router's own way"
	;;
esac
# The checksum of the source the package came from, which an install of ours
# must leave as it is. Fedora and Arch have none.
legacy_sum() { cksum /etc/yum.repos.d/tailscale.repo /etc/apt/sources.list.d/tailscale.list 2>/dev/null || true; }
legacy_before=$(legacy_sum)
case "$(manager):$(distro_id)" in
apt-get:* | dnf:rocky | dnf:rhel | dnf:almalinux | dnf:centos)
	[ -n "$legacy_before" ] || fail "the source the package came from was not written, so nothing is compared"
	;;
esac
OSTIOLE_TAILSCALE=install OSTIOLE_IGNORE_KERNEL=1 OSTIOLE_NO_DOWNLOAD=1 \
	sh /tmp/install.sh </dev/null >/tmp/ts-existing.out 2>/tmp/ts-existing.err ||
	{ cat /tmp/ts-existing.err; fail "the install failed on a router that has Tailscale from elsewhere"; }
only_key_value_lines /tmp/ts-existing.out || { cat /tmp/ts-existing.out; fail "stdout held more than key=value lines"; }
if [ "$(manager)" = pacman ]; then
	grep -qx 'source=distribution' /tmp/ts-existing.out || { cat /tmp/ts-existing.out; fail "want source=distribution"; }
else
	grep -qx 'source=existing' /tmp/ts-existing.out || { cat /tmp/ts-existing.out; fail "want source=existing"; }
fi
for f in $TS_OSTIOLE_FILES; do
	[ ! -e "$f" ] || fail "the install wrote $f beside a package that was here already"
done
! grep -qxF ostiole-tailscale /etc/ostiole/added-repos 2>/dev/null || fail "the install recorded a repository it did not add"
[ "$legacy_before" = "$(legacy_sum)" ] ||
	fail "the install touched the source the package came from"
# What removing it takes with it, whatever its origin; the script's own
# output is held to the same two-key rule.
OSTIOLE_TAILSCALE=remove OSTIOLE_IGNORE_KERNEL=1 OSTIOLE_NO_DOWNLOAD=1 \
	sh /tmp/install.sh </dev/null >/tmp/ts-existing-remove.out 2>/tmp/ts-existing-remove.err ||
	{ cat /tmp/ts-existing-remove.err; fail "the script's removal failed"; }
only_key_value_lines /tmp/ts-existing-remove.out || { cat /tmp/ts-existing-remove.out; fail "a removal printed something other than repo=removed on stdout"; }
ostiole tailscale-package remove >/tmp/ts-remove4.log 2>&1 ||
	{ cat /tmp/ts-remove4.log; fail "ostiole tailscale-package remove failed"; }
assert_no_tailscale "remove of a package from elsewhere"
assert_unmasked "remove of a package from elsewhere"

tailscale_key_check

step "ostiole repair --wireless adds what a radio needs"
ostiole repair --yes --wireless >/tmp/wireless.log 2>&1 ||
	{ cat /tmp/wireless.log; fail "ostiole repair --wireless failed"; }
no_warnings /tmp/wireless.log

assert_wireless "wireless"
assert_router "wireless"

step "a plain repair keeps the wireless packages"
ostiole repair --yes >/tmp/repair3.log 2>&1 ||
	{ cat /tmp/repair3.log; fail "the repair after --wireless failed"; }
no_warnings /tmp/repair3.log

assert_wireless "plain repair"

step "ostiole repair --openvpn adds the VPN client"
ostiole repair --yes --openvpn >/tmp/openvpn.log 2>&1 ||
	{ cat /tmp/openvpn.log; fail "ostiole repair --openvpn failed"; }
no_warnings /tmp/openvpn.log

assert_openvpn "openvpn"
assert_router "openvpn"

step "a plain repair keeps OpenVPN"
ostiole repair --yes >/tmp/repair5.log 2>&1 ||
	{ cat /tmp/repair5.log; fail "the repair after --openvpn failed"; }
no_warnings /tmp/repair5.log

assert_openvpn "plain repair"

step "ostiole repair --proxy adds the reverse proxy"
# The script this runs is the one built into the binary, which trusts
# the release key and not the one the build under test was signed with.
OSTIOLE_BASE_URL="$BASE" ostiole repair --yes --proxy --no-verify >/tmp/proxy.log 2>&1 ||
	{ cat /tmp/proxy.log; fail "ostiole repair --proxy failed"; }
no_warnings /tmp/proxy.log

assert_proxy "proxy"
assert_router "proxy"

step "a plain repair keeps the reverse proxy"
OSTIOLE_BASE_URL="$BASE" ostiole repair --yes >/tmp/repair4.log 2>&1 ||
	{ cat /tmp/repair4.log; fail "the repair after --proxy failed"; }
no_warnings /tmp/repair4.log

assert_proxy "plain repair"

step "what the router says about itself"
ostiole host || true

step "removing foreign networkd files inside the daemon sandbox and from the CLI"
# Without udev every link stays pending on minimal Debian images. Trigger only
# net devices: an unfiltered trigger reaches the host runner's devices.
if ! command -v udevadm >/dev/null 2>&1 || ! systemctl cat systemd-udevd.service >/dev/null 2>&1; then
	case "$(manager)" in
	apt-get) pkg_install udev ;;
	dnf) pkg_install systemd-udev ;;
	esac
	systemctl daemon-reload
fi
systemctl start systemd-udevd.service
udevadm trigger --subsystem-match=net
udevadm settle --timeout=10 || true
systemctl restart systemd-networkd.service
links_settled() {
	[ -d /run/systemd/netif/links ] || return 1
	found=0
	for ifidx in /sys/class/net/*/ifindex; do
		[ -f "$ifidx" ] || continue
		found=1
		idx=$(cat "$ifidx")
		f="/run/systemd/netif/links/$idx"
		[ -f "$f" ] || return 1
		grep -q '^ADMIN_STATE=.' "$f" || return 1
		if grep -q '^ADMIN_STATE=pending$' "$f"; then
			return 1
		fi
		if grep -q '^ADMIN_STATE=initialized$' "$f" && ! grep -q '^NETWORK_FILE=.' "$f"; then
			return 1
		fi
	done
	[ "$found" = 1 ]
}
wait_links_settled() {
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		if links_settled; then
			return 0
		fi
		sleep 1
	done
	return 1
}
wait_links_settled || {
	networkctl --no-pager list || true
	fail "links stayed pending after starting udev and restarting systemd-networkd"
}

# The repair above restarted the daemon.
for _ in 1 2 3 4 5 6 7 8 9 10; do
	curl -fsSk https://127.0.0.1:9443/api/v1/health >/dev/null 2>&1 && break
	sleep 1
done

# Plant a shadowed .network with 0640 root:systemd-network and remove it via
# the signed-in daemon route, verifying that the copy out of the sandbox keeps its owner and mode.
printf '[Match]\nName=nonexistent0\n' >/etc/systemd/network/05-test.network
chown root:systemd-network /etc/systemd/network/05-test.network
chmod 0640 /etc/systemd/network/05-test.network
status=$(curl -sk -b /tmp/ostiole-cookies.txt -o /tmp/remove-unit.json -w '%{http_code}' \
	-H 'Content-Type: application/json' -H 'X-Requested-With: ostiole' \
	-d '{"name":"05-test.network"}' \
	https://127.0.0.1:9443/api/v1/host/networkd/remove)
[ "$status" = 200 ] || {
	cat /tmp/remove-unit.json
	journalctl -u ostiole.service --no-pager -n 20 || true
	fail "POST /api/v1/host/networkd/remove answered $status, want 200"
}
[ ! -e /etc/systemd/network/05-test.network ] || fail "05-test.network is still in /etc/systemd/network"
[ -f /etc/ostiole/networkd-removed/05-test.network ] || fail "05-test.network was not moved to /etc/ostiole/networkd-removed"
got_stat=$(stat -c '%a %U:%G' /etc/ostiole/networkd-removed/05-test.network)
[ "$got_stat" = "640 root:systemd-network" ] ||
	fail "moved 05-test.network has $got_stat, want 640 root:systemd-network"

# Plant a dummy .netdev, let networkd create cidummy0, remove the .netdev via
# the CLI and verify the live device remains listed by networkctl.
printf '[NetDev]\nName=cidummy0\nKind=dummy\n' >/etc/systemd/network/10-ci-dummy0.netdev
networkctl reload
udevadm trigger --subsystem-match=net
udevadm settle --timeout=10 || true
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
	if [ -f /sys/class/net/cidummy0/ifindex ] && links_settled; then
		break
	fi
	sleep 1
done
if [ ! -f /sys/class/net/cidummy0/ifindex ] || ! links_settled; then
	networkctl --no-pager list || true
	fail "cidummy0 did not settle after creating 10-ci-dummy0.netdev"
fi
ostiole host remove-unit --yes 10-ci-dummy0.netdev >/tmp/remove-netdev.log 2>&1 ||
	{ cat /tmp/remove-netdev.log; fail "ostiole host remove-unit failed on 10-ci-dummy0.netdev"; }
[ ! -e /etc/systemd/network/10-ci-dummy0.netdev ] || fail "10-ci-dummy0.netdev is still in /etc/systemd/network"
[ -f /etc/ostiole/networkd-removed/10-ci-dummy0.netdev ] || fail "10-ci-dummy0.netdev was not moved to /etc/ostiole/networkd-removed"
grep -qF 'cidummy0 stays until the next restart.' /tmp/remove-netdev.log ||
	{ cat /tmp/remove-netdev.log; fail "remove-unit did not report that cidummy0 stays until restart"; }
networkctl --no-pager list | grep -qw cidummy0 ||
	{ networkctl --no-pager list || true; fail "networkctl no longer lists cidummy0 after removing its .netdev"; }

# Plant a second dummy managed by an early .network: its link state carries
# NETWORK_FILE= and removing that .network must be refused.
printf '[NetDev]\nName=cidummy1\nKind=dummy\n' >/etc/systemd/network/10-ci-dummy1.netdev
printf '[Match]\nName=cidummy1\n\n[Network]\nAddress=198.51.100.10/32\n' >/etc/systemd/network/00-ci-dummy1.network
networkctl reload
udevadm trigger --subsystem-match=net
udevadm settle --timeout=10 || true
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
	if [ -f /sys/class/net/cidummy1/ifindex ] && links_settled; then
		idx=$(cat /sys/class/net/cidummy1/ifindex)
		if grep -q '^NETWORK_FILE=/etc/systemd/network/00-ci-dummy1\.network$' "/run/systemd/netif/links/$idx"; then
			break
		fi
	fi
	sleep 1
done
if [ ! -f /sys/class/net/cidummy1/ifindex ] || ! links_settled; then
	networkctl --no-pager list || true
	fail "cidummy1 did not settle after creating 10-ci-dummy1.netdev"
fi
idx=$(cat /sys/class/net/cidummy1/ifindex)
grep -q '^NETWORK_FILE=/etc/systemd/network/00-ci-dummy1\.network$' "/run/systemd/netif/links/$idx" || {
	cat "/run/systemd/netif/links/$idx" || true
	fail "cidummy1 link state does not carry NETWORK_FILE=/etc/systemd/network/00-ci-dummy1.network"
}
if ostiole host remove-unit --yes 00-ci-dummy1.network >/tmp/remove-inuse.log 2>&1; then
	cat /tmp/remove-inuse.log
	fail "ostiole host remove-unit removed 00-ci-dummy1.network while cidummy1 followed it"
fi
[ -f /etc/systemd/network/00-ci-dummy1.network ] || fail "refused removal removed 00-ci-dummy1.network anyway"
grep -qF 'cidummy1 follows 00-ci-dummy1.network' /tmp/remove-inuse.log ||
	{ cat /tmp/remove-inuse.log; fail "refusal did not explain that cidummy1 follows 00-ci-dummy1.network"; }

printf '\nthe install did what it said it would\n'
