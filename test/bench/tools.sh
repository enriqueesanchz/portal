#!/bin/sh
# Fetches the tools portal is compared against into ./bin, pinned by version
# and checksum. Runs in the dev container (make bench-tools); derper has no
# release binary, so it is built from source.
set -eu
cd "$(dirname "$0")"
mkdir -p bin
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # fetch SHA256 URL FILE...: download, verify, keep FILEs
	sum=$1 url=$2
	shift 2
	for f in "$@"; do :; done
	[ -x "bin/${f##*/}" ] && return
	echo "fetching ${url##*/}"
	wget -qO "$tmp/dl" "$url"
	echo "$sum  $tmp/dl" | sha256sum -c -s
	case $url in
	*.tar.gz | *.tgz) tar xzf "$tmp/dl" -C "$tmp" ;;
	*) cp "$tmp/dl" "$tmp/$1" ;;
	esac
	for f in "$@"; do install -m 755 "$tmp/$f" bin/; done
}

gh=https://github.com
fetch 46a243659c28249f42702ecad4af136a388d5c8f7a77a7eaaa77f98495d5ba61 \
	$gh/tailscale/tailcat/releases/download/v0.8.0/tailcat_0.8.0_linux_amd64.tar.gz tailcat
fetch 579cca9f0a52fe5ffff4e5872afa70c5d7c35f9400e271d5fdfc2f2eb0799d46 \
	$gh/n0-computer/dumbpipe/releases/download/v0.40.4/dumbpipe-v0.40.4-linux-x86_64.tar.gz dumbpipe
fetch bf0abcf4e4317498ed14eb304bac948ccea0446a2bb8cd725012ad80fa5268fb \
	$gh/n0-computer/sendme/releases/download/v0.37.3/sendme-v0.37.3-linux-x86_64.tar.gz sendme
fetch 5bae9cb4a5cc08a727d2dc8cb1572908daf1311db60daff863b60cb021f53704 \
	$gh/n0-computer/iroh/releases/download/v1.7.0/iroh-relay-v1.7.0-x86_64-unknown-linux-musl.tar.gz iroh-relay
fetch dbd52fdb8095a6a3219fa68775209bf7c98a8531c6b463aadff553f7319e19a7 \
	$gh/schollz/croc/releases/download/v11.7.2/croc_v11.7.2_Linux-64bit.tar.gz croc
fetch 4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b \
	$gh/juanfont/headscale/releases/download/v0.29.8/headscale_0.29.8_linux_amd64 headscale
fetch 2e8321225d551e09639d3f845ce2d1cff2862fb0dfc051148b1f9774f38ad6af \
	$gh/pepa65/qft/releases/download/0.8.0/qft qft
fetch 260dac5f494b7cac5f15afcf52231295e225d7d4200d3cee5af8ba53bc6ccf60 \
	https://pkgs.tailscale.com/stable/tailscale_1.106.5_amd64.tgz \
	tailscale_1.106.5_amd64/tailscale tailscale_1.106.5_amd64/tailscaled

if [ ! -x bin/derper ]; then
	echo "building derper"
	GOTOOLCHAIN=auto GOBIN="$PWD/bin" go install -trimpath -ldflags='-s -w' tailscale.com/cmd/derper@v1.106.5
fi
