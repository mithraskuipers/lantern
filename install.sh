#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this installer as root: sudo sh install.sh" >&2
    exit 1
fi
if [ ! -f /etc/debian_version ]; then
    echo "LANtern installation supports Debian-based Linux systems only." >&2
    exit 1
fi
if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-query >/dev/null 2>&1; then
    echo "This system needs apt-get and dpkg-query to install LANtern." >&2
    exit 1
fi

echo "Installation is needed for permanent local-only hotspots that start after reboot."
echo "Temporary hotspots can run directly from this folder with: sudo python3 lantern.py"
export LANTERN_INSTALL_NOTE_SHOWN=1

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bootstrap_packages=
if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 is missing. APT will show its package plan and ask before installing."
    echo "APT installation can run package maintainer scripts and change service state; LANtern will leave packages installed during uninstall."
    apt-get update
    apt-get --no-install-recommends --no-remove install python3
    if ! command -v python3 >/dev/null 2>&1; then
        echo "Python 3 was not installed. LANtern setup stopped." >&2
        exit 1
    fi
    bootstrap_packages=python3
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "LANtern needs Python 3.9 or newer. This system's python3 is too old." >&2
    exit 1
fi

if [ -n "$bootstrap_packages" ]; then
    export LANTERN_BOOTSTRAP_PACKAGES="$bootstrap_packages"
    exec python3 "$script_dir/lantern.py" install
else
    exec python3 "$script_dir/lantern.py" install
fi
