#!/usr/bin/env python3
"""Manage Wi-Fi access points through NetworkManager on Debian systems."""

from __future__ import annotations

import fcntl
import hashlib
import getpass
import html
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import quote

PREFIX = "LANtern-"
STATE = Path("/var/lib/lantern/profiles.json")
INSTALL_MANIFEST = Path("/var/lib/lantern/install.json")
LOCK = Path("/run/lock/lantern.lock")
LOCAL_ONLY_UNIT = Path("/etc/systemd/system/lantern-local-only.service")
LOCAL_ONLY_UNIT_NAME = "lantern-local-only.service"
NFT_TABLE = "lantern"
NFT_SET = "local_only_ifaces"
PORTAL_SET = "portal_ifaces"
PORTAL_PORT = 8088
SHARED_DNSMASQ_DIR = Path("/etc/NetworkManager/dnsmasq-shared.d")
STATE_VERSION = 1
REQUIRED_PACKAGES = ("python3", "network-manager", "iw", "nftables")
RUNTIME_COMMAND_PACKAGES = {
    "nmcli": "network-manager",
    "iw": "iw",
    "nft": "nftables",
    "systemctl": "systemd",
}
INSTALLED_COMMAND = Path("/usr/local/bin/lantern")
LEGACY_STATE = Path("/var/lib/netshare/profiles.json")
LEGACY_INSTALL_MANIFEST = Path("/var/lib/netshare/install.json")
LEGACY_LOCK = Path("/run/lock/netshare.lock")
LEGACY_LOCAL_ONLY_UNIT = Path("/etc/systemd/system/netshare-local-only.service")
LEGACY_LOCAL_ONLY_UNIT_NAME = "netshare-local-only.service"
LEGACY_NFT_TABLE = "netshare"
LEGACY_INSTALLED_COMMAND = Path("/usr/local/bin/netshare")
PORTAL_SERVERS: dict[str, tuple[ThreadingHTTPServer, threading.Thread]] = {}


class LanternError(Exception):
    """An expected operational error that should be shown to the user."""


class Cancelled(BaseException):
    """Raised by signal handlers so in-flight setup can roll back."""


def run(args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


def say(message: str = "", color: str = "") -> None:
    colors = {"blue": "\033[94m", "green": "\033[92m", "yellow": "\033[93m", "red": "\033[91m"}
    active = sys.stdout.isatty()
    start = colors.get(color, "") if active else ""
    end = "\033[0m" if active and color else ""
    print(f"{start}{message}{end}")


def nm(args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    return run(["nmcli", *args], timeout)


def checked_nm(args: list[str], what: str, timeout: int = 20) -> str:
    rc, out, err = nm(args, timeout)
    if rc:
        raise LanternError(f"{what}: {err or 'NetworkManager command failed'}")
    return out


def require_system() -> bool:
    if os.name != "posix" or not Path("/etc/debian_version").exists():
        say("LANtern currently supports Debian-based Linux systems.", "red")
        return False
    if sys.version_info < (3, 9):
        say("LANtern requires Python 3.9 or newer.", "red")
        return False
    if os.geteuid() != 0:
        say("Please run with sudo: sudo python3 lantern.py", "yellow")
        return False
    missing = [command for command in RUNTIME_COMMAND_PACKAGES if not shutil.which(command)]
    if missing:
        say("LANtern cannot start because required system command(s) are missing: " + ", ".join(missing), "red")
        packages = sorted({RUNTIME_COMMAND_PACKAGES[command] for command in missing})
        say("Install or repair them with: sudo apt install " + " ".join(packages))
        say("No hotspot changes were made.")
        return False
    rc, _, _ = run(["systemctl", "is-active", "--quiet", "NetworkManager"])
    if rc:
        say("NetworkManager is not active. Start it with: sudo systemctl enable --now NetworkManager", "red")
        return False
    return True


def require_linux_root() -> bool:
    if os.name != "posix" or not Path("/etc/debian_version").exists():
        say("LANtern installation commands support Debian-based Linux systems only.", "red")
        return False
    if sys.version_info < (3, 9):
        say("LANtern requires Python 3.9 or newer.", "red")
        return False
    if os.geteuid() != 0:
        say("Please run with sudo.", "yellow")
        return False
    missing = [command for command in ("apt-get", "dpkg-query") if not shutil.which(command)]
    if missing:
        say("Missing installation command(s): " + ", ".join(missing), "red")
        return False
    return True


def missing_runtime_commands() -> list[str]:
    return [command for command in RUNTIME_COMMAND_PACKAGES if not shutil.which(command)]


def package_installed(package: str) -> bool:
    rc, output, _ = run(["dpkg-query", "-W", "-f=${db:Status-Status}", package])
    return rc == 0 and output == "installed"


def atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f"{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_install_manifest(path: Path = INSTALL_MANIFEST) -> dict:
    if not path.exists():
        raise LanternError(f"No LANtern install record found at {path}. Refusing to guess which files or packages to remove.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LanternError(f"Cannot read installer record {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") not in (1, 2):
        raise LanternError(f"Invalid installer record at {path}. It was left untouched.")
    package_key = "packages_missing_before_install" if data.get("version") == 2 else "packages_added"
    packages = data.get(package_key)
    if not isinstance(packages, list):
        raise LanternError(f"Invalid package list in {path}. It was left untouched.")
    if any(not isinstance(package, str) or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", package) for package in packages):
        raise LanternError(f"Invalid package list in {path}. It was left untouched.")
    # Normalize old records without changing the on-disk file until install succeeds.
    data = {**data, "version": 2, "packages_missing_before_install": packages}
    data.pop("packages_added", None)
    return data


def acquire_legacy_lock() -> None:
    """Refuse to move old state while a NetShare process may still be using it."""
    try:
        LEGACY_LOCK.parent.mkdir(parents=True, exist_ok=True)
        with LEGACY_LOCK.open("a", encoding="utf-8") as lock_file:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise LanternError("A NetShare process is still running. Close it before upgrading to LANtern.") from exc
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    except OSError as exc:
        raise LanternError(f"Could not check whether NetShare is running: {exc}") from exc


def validate_legacy_state_migration() -> bool:
    """Check legacy state before APT or app files are changed."""
    if not LEGACY_STATE.exists():
        return False
    acquire_legacy_lock()
    if STATE.exists():
        raise LanternError(f"Both old and new state files exist ({LEGACY_STATE} and {STATE}). Neither was changed. Resolve this state conflict before upgrading.")
    try:
        state = json.loads(LEGACY_STATE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LanternError(f"Cannot read old NetShare state {LEGACY_STATE}: {exc}. It was left untouched.") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION or not isinstance(state.get("profiles"), dict):
        raise LanternError(f"Old NetShare state {LEGACY_STATE} is invalid. It was left untouched.")
    for uuid, record in state["profiles"].items():
        if not isinstance(uuid, str) or not isinstance(record, dict) or record.get("uuid") != uuid:
            raise LanternError(f"Old NetShare state {LEGACY_STATE} has an invalid profile record. It was left untouched.")
    return True


def migrate_legacy_state() -> bool:
    """Move validated state into LANtern's directory without overwriting anything."""
    if not validate_legacy_state_migration():
        return False
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.parent.chmod(0o700)
    os.replace(LEGACY_STATE, STATE)
    os.chmod(STATE, 0o600)
    try:
        LEGACY_STATE.parent.rmdir()
    except OSError:
        pass
    return True


def legacy_command_is_alias() -> bool:
    return LEGACY_INSTALLED_COMMAND.is_symlink() and LEGACY_INSTALLED_COMMAND.resolve(strict=False) == INSTALLED_COMMAND.resolve(strict=False)


def install_legacy_command_alias(verified_legacy_command: bool) -> None:
    if not LEGACY_INSTALLED_COMMAND.exists() and not LEGACY_INSTALLED_COMMAND.is_symlink():
        return
    if legacy_command_is_alias():
        return
    if not verified_legacy_command:
        raise LanternError(f"{LEGACY_INSTALLED_COMMAND} exists but is not verified as an older LANtern installation. It was left untouched.")
    temp_link = LEGACY_INSTALLED_COMMAND.with_name(f".{LEGACY_INSTALLED_COMMAND.name}.lantern-tmp-{os.getpid()}")
    try:
        temp_link.symlink_to(INSTALLED_COMMAND)
        os.replace(temp_link, LEGACY_INSTALLED_COMMAND)
    except OSError as exc:
        temp_link.unlink(missing_ok=True)
        raise LanternError(f"Could not preserve the old netshare command as a LANtern compatibility link: {exc}") from exc


def remove_legacy_startup_unit() -> None:
    if LEGACY_LOCAL_ONLY_UNIT.is_symlink() and LEGACY_LOCAL_ONLY_UNIT.resolve(strict=False) == LOCAL_ONLY_UNIT.resolve(strict=False):
        return
    if not LEGACY_LOCAL_ONLY_UNIT.exists():
        return
    # This unit used to be a required dependency of NetworkManager. Stop it and
    # remove only systemd links that resolve to this exact legacy unit file.
    run(["systemctl", "stop", LEGACY_LOCAL_ONLY_UNIT_NAME], timeout=30)
    target = LEGACY_LOCAL_ONLY_UNIT.resolve(strict=False)
    for relation in ("requires", "wants"):
        link = LEGACY_LOCAL_ONLY_UNIT.parent / f"NetworkManager.service.{relation}" / LEGACY_LOCAL_ONLY_UNIT_NAME
        if link.is_symlink() and link.resolve(strict=False) == target:
            link.unlink()
    wanted = LEGACY_LOCAL_ONLY_UNIT.parent / "multi-user.target.wants" / LEGACY_LOCAL_ONLY_UNIT_NAME
    if wanted.is_symlink() and wanted.resolve(strict=False) == target:
        wanted.unlink()
    LEGACY_LOCAL_ONLY_UNIT.unlink(missing_ok=True)
    rc, _, err = run(["systemctl", "daemon-reload"])
    if rc:
        raise LanternError(f"Could not reload systemd after migrating the old NetShare startup unit: {err}")


def restart_legacy_portals(state: dict) -> None:
    for record in state["profiles"].values():
        if not (record.get("permanent") and record.get("portal", {}).get("enabled")):
            continue
        unit = legacy_portal_unit_path(record["uuid"])
        if not unit.exists():
            continue
        rc, _, err = run(["systemctl", "enable", "--now", unit.name], timeout=30)
        if rc:
            raise LanternError(f"Could not restart the existing captive portal service {unit.name}: {err}")


def restart_managed_portals(state: dict) -> None:
    for record in state["profiles"].values():
        if not (record.get("permanent") and record.get("portal", {}).get("enabled")):
            continue
        unit = portal_unit_path(record["uuid"])
        if not unit.exists():
            continue
        rc, _, err = run(["systemctl", "restart", unit.name], timeout=30)
        if rc:
            raise LanternError(f"Could not restart the captive portal service {unit.name}: {err}")


def install_packages(packages: list[str]) -> bool:
    """Show APT's proposed changes and require consent before installing dependencies."""
    if not packages:
        return True
    command = ["apt-get", "--simulate", "--no-install-recommends", "--no-remove", "install", *packages]
    try:
        plan = subprocess.run(command, text=True, capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        say(f"Could not preview the APT install plan: {exc}", "red")
        return False
    if plan.returncode:
        say("APT could not calculate an install plan. No package install was started.", "red")
        if plan.stderr:
            say(plan.stderr.strip())
        return False
    say("APT install preview (the real APT command will show its plan again):", "blue")
    say(plan.stdout.strip() or "APT reported no package changes.")
    say("APT package installation can run package maintainer scripts and change service state. LANtern will not remove these packages during uninstall or claim to restore those effects.", "yellow")
    if input("Proceed with this APT install? [y/N]: ").strip().lower() not in ("y", "yes"):
        say("Package installation declined. LANtern was not installed.", "yellow")
        return False
    try:
        # --no-remove protects against a changed package plan removing existing packages.
        # Keep APT interactive so its final plan and any configuration prompts remain visible.
        result = subprocess.run(["apt-get", "--no-install-recommends", "--no-remove", "install", *packages])
    except OSError as exc:
        say(f"Could not start APT: {exc}", "red")
        return False
    if result.returncode:
        say("APT did not complete package installation. LANtern was not installed.", "red")
        return False
    return True


def install_lantern() -> int:
    if not require_linux_root():
        return 1
    if os.environ.get("LANTERN_INSTALL_NOTE_SHOWN") != "1":
        say("Installation is needed for permanent local-only hotspots that start after reboot.")
        say("Temporary hotspots can run directly from the project folder with: sudo python3 lantern.py")
    source = Path(__file__).resolve()
    if not source.is_file():
        say(f"Cannot find the LANtern program source at {source}.", "red")
        return 1
    try:
        validate_legacy_state_migration()
    except LanternError as exc:
        say(str(exc), "red")
        return 1
    missing = [package for package in REQUIRED_PACKAGES if not package_installed(package)]
    present = [package for package in REQUIRED_PACKAGES if package not in missing]
    say("Already installed: " + (", ".join(present) if present else "none"))
    say("Need to install: " + (", ".join(missing) if missing else "none"))
    prior_added: list[str] = []
    prior_manifest = {}
    legacy_manifest_exists = LEGACY_INSTALL_MANIFEST.exists()
    legacy_command_verified = False
    if LEGACY_INSTALLED_COMMAND.exists() and not legacy_command_is_alias():
        if not legacy_manifest_exists:
            say(f"{LEGACY_INSTALLED_COMMAND} exists without a verifiable old install record. It was left untouched.", "red")
            return 1
        try:
            legacy_manifest = read_install_manifest(LEGACY_INSTALL_MANIFEST)
        except LanternError as exc:
            say(str(exc), "red")
            return 1
        if not legacy_manifest.get("sha256") or file_sha256(LEGACY_INSTALLED_COMMAND) != legacy_manifest["sha256"]:
            say(f"{LEGACY_INSTALLED_COMMAND} does not match the old install record. It was left untouched.", "red")
            return 1
        legacy_command_verified = True
    manifest_path = INSTALL_MANIFEST if INSTALL_MANIFEST.exists() else LEGACY_INSTALL_MANIFEST
    if manifest_path.exists():
        try:
            prior_manifest = read_install_manifest(manifest_path)
            prior_added = prior_manifest["packages_missing_before_install"]
        except LanternError as exc:
            say(str(exc), "red")
            return 1
    prior_hash = prior_manifest.get("sha256") if manifest_path == INSTALL_MANIFEST else None
    if INSTALLED_COMMAND.exists() and (not prior_hash or file_sha256(INSTALLED_COMMAND) != prior_hash):
        say(f"{INSTALLED_COMMAND} already exists and is not verified as a LANtern installation. It was left untouched.", "red")
        return 1
    bootstrap_added = set(filter(None, os.environ.get("LANTERN_BOOTSTRAP_PACKAGES", "").split(",")))
    if not bootstrap_added.issubset(REQUIRED_PACKAGES):
        say("Invalid bootstrap package record. Refusing to continue.", "red")
        return 1
    added = sorted(set(prior_added) | set(missing) | bootstrap_added)
    default_hostname = prior_manifest.get("portal_hostname", "lantern.lan")
    if default_hostname == "lantern":
        default_hostname = "lantern.lan"
    while True:
        entered_hostname = input(f"Default captive portal hostname [{default_hostname}]: ").strip().lower()
        candidate = (entered_hostname or default_hostname).rstrip(".")
        if valid_portal_hostname(candidate):
            default_hostname = candidate
            break
        say("Use a DNS hostname such as lantern.lan with letters, digits, and hyphens. Do not enter a URL or port.", "yellow")
    manifest = {**prior_manifest, "version": 2, "status": "installing", "packages_missing_before_install": added,
                "portal_hostname": default_hostname,
                "command": str(INSTALLED_COMMAND)}
    atomic_json(INSTALL_MANIFEST, manifest)
    if missing:
        say("Updating apt package information…")
        if subprocess.run(["apt-get", "update"]).returncode:
            say("apt-get update failed. LANtern was not installed.", "red")
            return 1
        say("Installing required packages…")
        if not install_packages(missing):
            return 1
    missing_commands = missing_runtime_commands()
    if missing_commands:
        say("Required system command(s) are still missing after package setup: " + ", ".join(missing_commands), "red")
        packages = sorted({RUNTIME_COMMAND_PACKAGES[command] for command in missing_commands})
        say("Install or repair them with: sudo apt install " + " ".join(packages))
        say("LANtern was not installed. No LANtern command or startup service was changed.", "yellow")
        return 1
    INSTALLED_COMMAND.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".lantern.", dir=INSTALLED_COMMAND.parent)
    try:
        with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        os.chmod(temp_name, 0o755)
        os.replace(temp_name, INSTALLED_COMMAND)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    manifest.update({"status": "installed", "sha256": file_sha256(INSTALLED_COMMAND)})
    atomic_json(INSTALL_MANIFEST, manifest)
    try:
        migrate_legacy_state()
        install_legacy_command_alias(legacy_command_verified)
        remove_legacy_startup_unit()
        state = load_state()
        local_profiles = [record for record in state["profiles"].values() if record.get("local_only")]
        if local_profiles:
            rc, _, _ = run(["systemctl", "is-active", "--quiet", "NetworkManager"])
            if rc:
                say("Saved local-only profiles need startup migration. NetworkManager is inactive. Start it and rerun install before relying on those hotspots.", "yellow")
            else:
                firewall_sync()
                if any(record.get("permanent") for record in local_profiles):
                    local_only_unit(True)
                    restart_managed_portals(state)
                    restart_legacy_portals(state)
                clear_legacy_firewall()
    except LanternError as exc:
        say(f"LANtern was installed, but local-only startup migration needs attention: {exc}", "red")
        return 1
    if LEGACY_INSTALL_MANIFEST.exists():
        LEGACY_INSTALL_MANIFEST.unlink()
        try:
            LEGACY_INSTALL_MANIFEST.parent.rmdir()
        except OSError:
            pass
    say("LANtern is installed. Start it with: sudo lantern", "green")
    if shutil.which("systemctl"):
        rc, _, _ = run(["systemctl", "is-active", "--quiet", "NetworkManager"])
        if rc:
            say("NetworkManager is not active. LANtern needs it running. Check with systemctl status NetworkManager.", "yellow")
    return 0


def uninstall_lantern() -> int:
    if not require_linux_root():
        return 1
    try:
        manifest = read_install_manifest()
    except LanternError as exc:
        say(str(exc), "red")
        return 1
    say("Uninstall removes LANtern-managed profiles, services, and files. APT packages and package-maintainer effects remain in their current state.", "yellow")
    expected_hash = manifest.get("sha256")
    if INSTALLED_COMMAND.exists() and (not expected_hash or file_sha256(INSTALLED_COMMAND) != expected_hash):
        say(f"The installed command {INSTALLED_COMMAND} has changed or has no recorded checksum. Refusing to remove it.", "red")
        return 1
    try:
        profiles = managed_profiles()
    except LanternError as exc:
        say(str(exc), "red")
        return 1
    if profiles:
        say("LANtern has saved hotspot profiles:", "yellow")
        for profile in profiles:
            say(f"  {profile['name']} ({profile.get('status', 'unknown')})")
        if not require_system():
            say("Start NetworkManager and retry so LANtern can remove profiles and restore saved uplink settings.", "red")
            return 1
        if input("Stop and remove all listed LANtern hotspots before uninstalling? [y/N]: ").strip().lower() not in ("y", "yes"):
            say("Uninstall cancelled. No profiles or app files were changed.")
            return 1
        for profile in profiles:
            if not remove_record(profile):
                say("Uninstall stopped because a hotspot or uplink could not be cleaned up. Resolve the issue and retry.", "red")
                return 1
    try:
        refresh_local_only_unit()
    except LanternError as exc:
        say(f"Cannot remove LANtern's local-only startup protection: {exc}", "red")
        return 1
    packages = [package for package in manifest["packages_missing_before_install"] if package_installed(package)]
    if INSTALLED_COMMAND.exists():
        INSTALLED_COMMAND.unlink()
    if legacy_command_is_alias():
        LEGACY_INSTALLED_COMMAND.unlink(missing_ok=True)
    elif LEGACY_INSTALLED_COMMAND.exists() and LEGACY_INSTALL_MANIFEST.exists():
        try:
            old_manifest = read_install_manifest(LEGACY_INSTALL_MANIFEST)
            if old_manifest.get("sha256") and file_sha256(LEGACY_INSTALLED_COMMAND) == old_manifest["sha256"]:
                LEGACY_INSTALLED_COMMAND.unlink()
        except (LanternError, OSError):
            say(f"Could not verify the old command at {LEGACY_INSTALLED_COMMAND}. It was left untouched.", "yellow")
    INSTALL_MANIFEST.unlink(missing_ok=True)
    if not LEGACY_INSTALLED_COMMAND.exists() or legacy_command_is_alias():
        LEGACY_INSTALL_MANIFEST.unlink(missing_ok=True)
    try:
        STATE.parent.rmdir()
    except OSError:
        pass
    try:
        LEGACY_STATE.parent.rmdir()
    except OSError:
        pass
    say("LANtern has been removed. APT packages were left installed.", "green")
    if packages:
        say("These required packages were missing before LANtern setup and remain installed:")
        for package in packages:
            say(f"  {package}")
    say("APT package maintainer effects and service state were not changed during uninstall. Manage packages separately with APT if you want to remove them.")
    return 0


def nft_script(script: str, action: str) -> None:
    try:
        proc = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LanternError(f"Could not {action} the local-only firewall rule: {exc}") from exc
    if proc.returncode:
        detail = proc.stderr.strip() or proc.stdout.strip() or "nft command failed"
        raise LanternError(f"Could not {action} the local-only firewall rule: {detail}")


def valid_iface_name(iface: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface))


def ensure_local_only_firewall() -> None:
    rc, _, _ = run(["nft", "list", "table", "inet", NFT_TABLE])
    if rc:
        nft_script(
            f"""add table inet {NFT_TABLE}
add set inet {NFT_TABLE} {NFT_SET} {{ type ifname; }}
add set inet {NFT_TABLE} {PORTAL_SET} {{ type ifname; }}
add chain inet {NFT_TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
add rule inet {NFT_TABLE} forward iifname @{NFT_SET} counter drop comment \"lantern-local-only-ingress\"
add rule inet {NFT_TABLE} forward oifname @{NFT_SET} counter drop comment \"lantern-local-only-egress\"
add chain inet {NFT_TABLE} portal_prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}
add rule inet {NFT_TABLE} portal_prerouting iifname @{PORTAL_SET} tcp dport 80 counter redirect to :{PORTAL_PORT} comment \"lantern-captive-portal-http\"
""",
            "create",
        )
        return
    rc, _, _ = run(["nft", "list", "set", "inet", NFT_TABLE, NFT_SET])
    if rc:
        nft_script(f"add set inet {NFT_TABLE} {NFT_SET} {{ type ifname; }}\n", "create")
    rc, _, _ = run(["nft", "list", "set", "inet", NFT_TABLE, PORTAL_SET])
    if rc:
        nft_script(f"add set inet {NFT_TABLE} {PORTAL_SET} {{ type ifname; }}\n", "create")
    rc, _, _ = run(["nft", "list", "chain", "inet", NFT_TABLE, "forward"])
    if rc:
        nft_script(f"add chain inet {NFT_TABLE} forward {{ type filter hook forward priority -10; policy accept; }}\n", "create")
    _, chain, _ = run(["nft", "list", "chain", "inet", NFT_TABLE, "forward"])
    if "lantern-local-only-ingress" not in chain:
        nft_script(f"add rule inet {NFT_TABLE} forward iifname @{NFT_SET} counter drop comment \"lantern-local-only-ingress\"\n", "install")
    if "lantern-local-only-egress" not in chain:
        nft_script(f"add rule inet {NFT_TABLE} forward oifname @{NFT_SET} counter drop comment \"lantern-local-only-egress\"\n", "install")
    rc, _, _ = run(["nft", "list", "chain", "inet", NFT_TABLE, "portal_prerouting"])
    if rc:
        nft_script(f"add chain inet {NFT_TABLE} portal_prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}\n", "create")
    _, portal_chain, _ = run(["nft", "list", "chain", "inet", NFT_TABLE, "portal_prerouting"])
    if "lantern-captive-portal-http" not in portal_chain:
        nft_script(f"add rule inet {NFT_TABLE} portal_prerouting iifname @{PORTAL_SET} tcp dport 80 counter redirect to :{PORTAL_PORT} comment \"lantern-captive-portal-http\"\n", "install")


def nft_set_has_iface(set_name: str, iface: str) -> bool:
    rc, output, err = run(["nft", "list", "set", "inet", NFT_TABLE, set_name])
    if rc:
        raise LanternError(f"Could not inspect LANtern's {set_name} firewall set: {err}")
    return json.dumps(iface) in output


def nft_set_add_iface(set_name: str, iface: str) -> None:
    if not nft_set_has_iface(set_name, iface):
        nft_script(f"add element inet {NFT_TABLE} {set_name} {{ {json.dumps(iface)} }}\n", "add an interface to")


def nft_set_remove_iface(set_name: str, iface: str) -> bool:
    try:
        if nft_set_has_iface(set_name, iface):
            nft_script(f"delete element inet {NFT_TABLE} {set_name} {{ {json.dumps(iface)} }}\n", "remove an interface from")
        return True
    except LanternError as exc:
        if "No such file" in str(exc) or "not found" in str(exc).lower():
            return True
        say(str(exc), "red")
        return False


def add_local_only_block(iface: str, portal: bool = False) -> None:
    if not valid_iface_name(iface):
        raise LanternError(f"Unsupported network interface name for local-only firewall rules: {iface!r}")
    ensure_local_only_firewall()
    nft_set_add_iface(NFT_SET, iface)
    if portal:
        nft_set_add_iface(PORTAL_SET, iface)


def remove_local_only_block(iface: str, remove_local: bool, remove_portal: bool) -> bool:
    if not valid_iface_name(iface):
        say(f"Invalid interface in local-only recovery record: {iface!r}", "red")
        return False
    rc, _, err = run(["nft", "list", "table", "inet", NFT_TABLE])
    if rc:
        if "No such file" in err or "not found" in err.lower():
            return True
        say(f"Could not inspect the local-only firewall table: {err}", "red")
        return False
    ok = nft_set_remove_iface(NFT_SET, iface) if remove_local else True
    if remove_portal:
        ok = nft_set_remove_iface(PORTAL_SET, iface) and ok
    if not ok:
        return False
    return True


def firewall_sync() -> int:
    state = load_state()
    profiles = [record for record in state["profiles"].values()
                if record.get("local_only")]
    if any(not valid_iface_name(record.get("ap", "")) for record in profiles):
        raise LanternError("A saved local-only profile has an invalid adapter name. Firewall setup stopped.")
    ensure_local_only_firewall()
    nft_script(f"flush set inet {NFT_TABLE} {NFT_SET}\n", "refresh")
    nft_script(f"flush set inet {NFT_TABLE} {PORTAL_SET}\n", "refresh")
    if profiles:
        elements = ", ".join(json.dumps(iface) for iface in sorted({record["ap"] for record in profiles}))
        nft_script(f"add element inet {NFT_TABLE} {NFT_SET} {{ {elements} }}\n", "restore")
        portal_profiles = [record for record in profiles if record.get("portal", {}).get("enabled")]
        if portal_profiles:
            portal_elements = ", ".join(json.dumps(iface) for iface in sorted({record["ap"] for record in portal_profiles}))
            nft_script(f"add element inet {NFT_TABLE} {PORTAL_SET} {{ {portal_elements} }}\n", "restore captive portal")
    return 0


def start_permanent_local_only() -> int:
    """Apply local-only blocks first, then activate permanent hotspot profiles."""
    firewall_sync()
    state = load_state()
    for record in state["profiles"].values():
        if not (record.get("local_only") and record.get("permanent")):
            continue
        if not profile_matches(record):
            say(f"Skipping missing or changed local-only profile {record.get('name', record.get('uuid', '?'))}.", "yellow")
            continue
        rc, active_uuid, _ = nm(["-g", "GENERAL.CON-UUID", "device", "show", record["ap"]])
        if rc or active_uuid != record["uuid"]:
            checked_nm(["connection", "up", record["uuid"]],
                       f"Could not start protected local-only hotspot {record['name']}", 45)
    return 0


def clear_local_only_firewall() -> None:
    rc, _, err = run(["nft", "list", "table", "inet", NFT_TABLE])
    if rc:
        if "No such file" in err or "not found" in err.lower():
            return
        raise LanternError(f"Could not inspect LANtern's local-only firewall table: {err}")
    nft_script(f"delete table inet {NFT_TABLE}\n", "remove")


def clear_legacy_firewall() -> None:
    rc, _, err = run(["nft", "list", "table", "inet", LEGACY_NFT_TABLE])
    if rc:
        if "No such file" in err or "not found" in err.lower():
            return
        raise LanternError(f"Could not inspect the old NetShare firewall table: {err}")
    nft_script(f"delete table inet {LEGACY_NFT_TABLE}\n", "remove the old NetShare firewall table")


def local_only_unit(enable: bool) -> None:
    if enable:
        remove_legacy_startup_unit()
        if not INSTALLED_COMMAND.is_file():
            raise LanternError("Permanent local-only mode needs the installed LANtern command. Run sudo sh install.sh first.")
        try:
            manifest = read_install_manifest()
        except LanternError as exc:
            raise LanternError("Permanent local-only mode needs a verified LANtern installation. Run sudo sh install.sh first.") from exc
        if manifest.get("sha256") != file_sha256(INSTALLED_COMMAND):
            raise LanternError("The installed LANtern command does not match its install record. Reinstall LANtern before using permanent local-only mode.")
        state = load_state()
        for record in state["profiles"].values():
            if record.get("local_only") and record.get("permanent"):
                checked_nm(["connection", "modify", record["uuid"], "connection.autoconnect", "no"],
                           f"Could not disable automatic activation for local-only profile {record['name']}")
        legacy_portals = list(LOCAL_ONLY_UNIT.parent.glob("netshare-portal-*.service"))
        alias_line = "Alias=netshare-local-only.service\n" if legacy_portals else ""
        content = f"""[Unit]
Description=Restore LANtern local-only hotspot firewall rules
Wants=NetworkManager.service
After=NetworkManager.service nftables.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/lantern local-only-start
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
{alias_line}"""
        current_content = LOCAL_ONLY_UNIT.read_text(encoding="utf-8") if LOCAL_ONLY_UNIT.exists() else None
        if current_content != content:
            if current_content is not None:
                # Remove older versions' NetworkManager dependency before writing
                # the non-blocking startup unit. This prevents stale Requires links.
                run(["systemctl", "disable", "--now", LOCAL_ONLY_UNIT_NAME])
                target = LOCAL_ONLY_UNIT.resolve()
                for relation in ("requires", "wants"):
                    link = LOCAL_ONLY_UNIT.parent / f"NetworkManager.service.{relation}" / LOCAL_ONLY_UNIT_NAME
                    if link.is_symlink() and link.resolve() == target:
                        link.unlink()
            LOCAL_ONLY_UNIT.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".lantern-local-only.", dir=LOCAL_ONLY_UNIT.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temp_name, 0o644)
                os.replace(temp_name, LOCAL_ONLY_UNIT)
            except BaseException:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
                raise
        rc, _, err = run(["systemctl", "daemon-reload"])
        if rc:
            raise LanternError(f"Could not reload systemd after installing local-only protection: {err}")
        rc, _, err = run(["systemctl", "enable", LOCAL_ONLY_UNIT_NAME])
        if rc:
            raise LanternError(f"Could not enable local-only firewall protection at boot: {err}")
        return
    if LOCAL_ONLY_UNIT.exists():
        rc, _, err = run(["systemctl", "disable", "--now", LOCAL_ONLY_UNIT_NAME])
        if rc:
            raise LanternError(f"Could not disable local-only startup protection: {err}")
        LOCAL_ONLY_UNIT.unlink(missing_ok=True)
        rc, _, err = run(["systemctl", "daemon-reload"])
        if rc:
            raise LanternError(f"Could not reload systemd after removing local-only protection: {err}")
    remove_legacy_startup_unit()


def refresh_local_only_unit() -> None:
    state = load_state()
    records = [record for record in state["profiles"].values() if record.get("local_only")]
    active = any(record.get("permanent") for record in records)
    local_only_unit(active)
    if not records:
        clear_local_only_firewall()
        clear_legacy_firewall()


@contextmanager
def instance_lock() -> Iterator[None]:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open("a", encoding="utf-8") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LanternError("Another LANtern process is already running.") from exc
        yield


def load_state() -> dict:
    if not STATE.exists():
        return {"version": STATE_VERSION, "profiles": {}}
    try:
        state = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LanternError(f"Cannot read {STATE}: {exc}. The file was left untouched. Fix it or back it up before continuing.") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION or not isinstance(state.get("profiles"), dict):
        raise LanternError(f"Unsupported or invalid LANtern state in {STATE}. State was left untouched.")
    for uuid, record in state["profiles"].items():
        if not isinstance(uuid, str) or not isinstance(record, dict) or record.get("uuid") != uuid:
            raise LanternError(f"Invalid profile record in {STATE}. State was left untouched.")
    return state


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.parent.chmod(0o700)
    fd, temp_name = tempfile.mkstemp(prefix="profiles.", suffix=".tmp", dir=STATE.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, STATE)
        dir_fd = os.open(STATE.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def put_record(record: dict) -> None:
    state = load_state()
    state["profiles"][record["uuid"]] = record
    save_state(state)


def forget_record(uuid: str) -> None:
    state = load_state()
    state["profiles"].pop(uuid, None)
    if state["profiles"]:
        save_state(state)
    elif STATE.exists():
        STATE.unlink()


def connection_rows() -> list[dict]:
    rc, output, _ = nm(["-t", "--escape", "no", "-f", "NAME,UUID", "connection", "show"])
    if rc:
        return []
    rows = []
    for line in output.splitlines():
        name, sep, uuid = line.partition(":")
        if sep and uuid:
            rows.append({"name": name, "uuid": uuid})
    return rows


def device_rows() -> list[dict]:
    rc, output, _ = nm(["-t", "--escape", "no", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"])
    if rc:
        return []
    rows = []
    for line in output.splitlines():
        fields = line.split(":", 3)
        if len(fields) >= 3:
            rows.append({"name": fields[0], "type": fields[1], "state": fields[2], "connection": fields[3] if len(fields) == 4 else ""})
    return rows


def wifi_capabilities() -> tuple[set[str], str]:
    rc, output, err = run(["iw", "list"], timeout=30)
    if rc:
        return set(), err or "iw list failed"
    supported = set()
    for block in re.split(r"(?=^Wiphy\s+)", output, flags=re.M):
        head = re.match(r"^Wiphy\s+(\S+)", block)
        if not head:
            continue
        modes = re.search(r"Supported interface modes:\s*\n((?:\s+\*?\s*\S+.*\n)+)", block)
        if modes and re.search(r"^\s*\*?\s*AP\s*$", modes.group(1), re.M):
            supported.add(head.group(1) if head.group(1).startswith("phy") else f"phy{head.group(1)}")
    return supported, output


def radio_phy(iface: str) -> Optional[str]:
    rc, out, _ = run(["iw", "dev", iface, "info"])
    if rc:
        return None
    match = re.search(r"^\s*wiphy\s+(\d+)\s*$", out, re.M)
    return f"phy{match.group(1)}" if match else None


def adapter_report() -> list[dict]:
    devices = [d for d in device_rows() if d["type"] == "wifi"]
    phys, raw = wifi_capabilities()
    for device in devices:
        phy = radio_phy(device["name"])
        device.update({"phy": phy or "unknown", "ap": bool(phy and phy in phys)})
    if not raw:
        say("Could not read adapter capabilities. Check the kernel driver and iw installation.", "yellow")
    return devices


def show_adapters(devices: list[dict]) -> None:
    say("\nWi-Fi adapters", "blue")
    say("─" * 76)
    if not devices:
        say("No Wi-Fi adapters found. Check the adapter, driver, and NetworkManager.", "yellow")
        return
    for device in devices:
        say(f"  {device['name']:<12} {device['state']:<18} {device['phy']:<8} {'AP supported' if device['ap'] else 'AP not confirmed'}")
        if device["connection"] and device["connection"] != "--":
            say(f"               Current connection: {device['connection']}")
    say("AP mode is a driver capability. It does not guarantee simultaneous AP and client operation on one radio.")


def managed_profiles() -> list[dict]:
    state = load_state()
    existing = {row["uuid"]: row for row in connection_rows()}
    result = []
    for uuid, record in state["profiles"].items():
        row = existing.get(uuid)
        item = dict(record)
        item["exists"] = row is not None
        if row:
            item["current_name"] = row["name"]
        result.append(item)
    return sorted(result, key=lambda item: item["name"].casefold())


def active_uplinks(exclude: str) -> list[dict]:
    profiles = {row["uuid"]: row for row in connection_rows()}
    result = []
    for device in device_rows():
        if device["name"] == exclude or device["type"] not in ("wifi", "ethernet") or not device["state"].lower().startswith("connected"):
            continue
        rc, uuid, _ = nm(["-g", "GENERAL.CON-UUID", "device", "show", device["name"]])
        if rc or not uuid or uuid == "--" or uuid not in profiles:
            continue
        result.append({"device": device["name"], "uuid": uuid, "name": profiles[uuid]["name"]})
    return result


def route_metric(uuid: str) -> str:
    rc, value, err = nm(["-g", "ipv4.route-metric", "connection", "show", uuid])
    if rc:
        raise LanternError(f"Could not read the uplink route metric: {err or 'NetworkManager command failed'}")
    return value if value and value != "--" else "-1"


def restore_uplink(record: dict) -> bool:
    saved = record.get("uplink_state")
    if not saved:
        return True
    uuid = saved.get("uuid")
    if not uuid:
        say("Saved uplink information is invalid. Route restoration needs manual attention.", "red")
        return False
    if uuid not in {row["uuid"] for row in connection_rows()}:
        say(f"The saved uplink profile {uuid} no longer exists. Its previous route metric cannot be restored.", "yellow")
        return True
    metric = saved.get("metric") or "-1"
    rc, _, err = nm(["connection", "modify", uuid, "ipv4.route-metric", metric])
    if rc:
        say(f"Could not restore the uplink route metric: {err}", "red")
        return False
    rc, _, err = nm(["connection", "up", uuid, "ifname", saved.get("device", "")], timeout=30) if saved.get("device") else nm(["connection", "up", uuid], timeout=30)
    if rc:
        say(f"Restored the saved metric, but could not reactivate uplink {saved.get('device', uuid)}: {err}", "yellow")
        return False
    return True


def profile_matches(record: dict) -> bool:
    row = next((r for r in connection_rows() if r["uuid"] == record["uuid"]), None)
    return bool(row and row["name"] == record["name"] and row["name"].startswith(PREFIX))


def remove_record(record: dict) -> bool:
    """Remove only a profile whose exact UUID and name match our state record."""
    if not stop_portal(record):
        say("The captive portal service could not be stopped. The profile was left in place.", "yellow")
        return False
    if profile_matches(record):
        nm(["connection", "down", record["uuid"]], timeout=30)
        rc, _, err = nm(["connection", "delete", record["uuid"]], timeout=30)
        if rc:
            say(f"Could not remove {record['name']}: {err}", "red")
            return False
    elif record.get("exists"):
        say(f"Refusing to remove {record['name']}: its NetworkManager identity no longer matches LANtern state.", "red")
        return False
    if record.get("local_only"):
        state = load_state()
        others = [other for uuid, other in state["profiles"].items()
                  if uuid != record["uuid"] and other.get("local_only") and other.get("ap") == record.get("ap")]
        shared_iface = bool(others)
        shared_portal = any(other.get("portal", {}).get("enabled") for other in others)
        remove_local = not shared_iface
        remove_portal = record.get("portal", {}).get("enabled") and not shared_portal
        if (remove_local or remove_portal) and not remove_local_only_block(record.get("ap", ""), remove_local, remove_portal):
            record["status"] = "needs-recovery"
            put_record(record)
            say("The hotspot profile is removed, but its local-only firewall entry could not be cleared. The recovery record was kept.", "yellow")
            return False
    if not restore_uplink(record):
        record["status"] = "needs-recovery"
        put_record(record)
        say("The hotspot profile is removed. LANtern kept its recovery record so you can retry the uplink restoration.", "yellow")
        return False
    remove_portal_dns(record)
    forget_record(record["uuid"])
    try:
        refresh_local_only_unit()
    except LanternError as exc:
        say(f"Removed the hotspot, but could not refresh the startup firewall service: {exc}", "yellow")
    say(f"Removed {record['name']} and stopped the access point.", "green")
    return True


def undo(identifier: str) -> bool:
    records = managed_profiles()
    record = next((p for p in records if identifier in (p["uuid"], p["name"], p.get("current_name"))), None)
    if not record:
        say("That profile is not recorded as owned by LANtern. No NetworkManager profile was changed.", "red")
        return False
    return remove_record(record)


def new_profile_name(ssid: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_-]+", "-", ssid).strip("-")[:28] or "hotspot"
    return f"{PREFIX}{stem}-{secrets.token_hex(3)}"


def get_ap_ipv4(iface: str) -> Optional[str]:
    rc, output, _ = nm(["-g", "IP4.ADDRESS", "device", "show", iface])
    if rc:
        return None
    for value in output.splitlines():
        try:
            address = ipaddress.ip_interface(value).ip
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv4Address):
            return str(address)
    return None


def valid_portal_hostname(hostname: str) -> bool:
    if not isinstance(hostname, str) or len(hostname) > 253 or not hostname:
        return False
    labels = hostname.rstrip(".").split(".")
    return all(1 <= len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels)


def portal_dnsmasq_path(uuid: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
        raise LanternError("Invalid NetworkManager UUID for the portal DNS entry.")
    return SHARED_DNSMASQ_DIR / f"lantern-{uuid}.conf"


def write_portal_dns(record: dict) -> None:
    hostname = record.get("portal", {}).get("hostname")
    if not hostname:
        return
    if not valid_portal_hostname(hostname):
        raise LanternError("Invalid captive portal hostname in saved profile.")
    path = portal_dnsmasq_path(record["uuid"])
    SHARED_DNSMASQ_DIR.mkdir(parents=True, exist_ok=True)
    # NetworkManager reads this directory for each shared connection's dnsmasq instance.
    path.write_text(f"interface-name={hostname},{record['ap']}\n", encoding="ascii")


def remove_portal_dns(record: dict) -> None:
    path = portal_dnsmasq_path(record["uuid"])
    path.unlink(missing_ok=True)
    try:
        SHARED_DNSMASQ_DIR.rmdir()
    except OSError:
        pass


def wait_for_ap_ipv4(iface: str, timeout: int = 120) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        address = get_ap_ipv4(iface)
        if address:
            return address
        time.sleep(0.5)
    raise LanternError(f"Timed out waiting for an IPv4 address on hotspot adapter {iface}.")


def render_portal(record: dict, ap_ip: str) -> bytes:
    portal = record.get("portal", {})
    title = html.escape(portal.get("title") or f"Welcome to {record['ssid']}")
    ssid = html.escape(record["ssid"])
    message = html.escape(portal.get("message") or "This network provides local access only. Internet access is not available.")
    service_cards = []
    for service in portal.get("services", []):
        port = int(service["port"])
        path = quote(service.get("path", "/"), safe="/%?=&-_.~")
        scheme = service.get("scheme", "http")
        if scheme not in ("http", "https"):
            scheme = "http"
        url = f"{scheme}://{ap_ip}:{port}{path}"
        service_cards.append(
            "<article class=\"service\"><h2>" + html.escape(service["name"]) + "</h2>"
            "<p>" + html.escape(service.get("description", "")) + "</p>"
            "<a href=\"" + html.escape(url, quote=True) + "\">Open service</a></article>"
        )
    if not service_cards:
        service_cards.append("<p>No local services have been configured.</p>")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
*{{box-sizing:border-box}}body{{margin:0;padding:24px;font:16px/1.5 system-ui,sans-serif;background:#eef2ff;color:#182230}}
main{{max-width:680px;margin:6vh auto;padding:32px;background:#fff;border-radius:16px;box-shadow:0 12px 40px #17255422}}
h1{{margin-top:0}}.ssid{{color:#4f46e5}}.notice{{padding:14px 16px;background:#f1f5f9;border-radius:10px;white-space:pre-wrap}}
.service{{margin-top:16px;padding:18px;border:1px solid #dbe3ef;border-radius:10px}}.service h2{{margin:0 0 6px;font-size:1.1rem}}
a{{display:inline-block;margin-top:8px;padding:8px 14px;border-radius:8px;background:#4f46e5;color:white;text-decoration:none}}
small{{display:block;margin-top:24px;color:#64748b}}
</style></head><body><main><h1>{title}</h1><p>Connected to <span class="ssid">{ssid}</span></p>
<p class="notice">{message}</p><h2>Local services</h2>{''.join(service_cards)}
<small>Hotspot address: {html.escape(ap_ip)}</small></main></body></html>"""
    return page.encode("utf-8")


def portal_handler(record: dict, ap_ip: str) -> type[BaseHTTPRequestHandler]:
    page = render_portal(record, ap_ip)
    # Captive network assistants may not resolve a private hostname while they
    # are validating connectivity. Keep probe redirects independent of DNS.
    portal_url = f"http://{ap_ip}:{PORTAL_PORT}/"

    class Handler(BaseHTTPRequestHandler):
        server_version = "LANternPortal/1.0"

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def _respond(self, body: bool) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            if body:
                self.wfile.write(page)

        def do_GET(self) -> None:
            if self.path.partition("?")[0] != "/":
                self.send_response(302)
                self.send_header("Location", portal_url)
                self.send_header("Cache-Control", "no-store, max-age=0")
                self.end_headers()
                return
            self._respond(True)

        def do_HEAD(self) -> None:
            if self.path.partition("?")[0] != "/":
                self.send_response(302)
                self.send_header("Location", portal_url)
                self.send_header("Cache-Control", "no-store, max-age=0")
                self.end_headers()
                return
            self._respond(False)

        def do_POST(self) -> None:
            self.send_error(405)

    return Handler


def portal_server(record: dict, ap_ip: str) -> ThreadingHTTPServer:
    class Server(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return Server((ap_ip, PORTAL_PORT), portal_handler(record, ap_ip))


def portal_unit_path(uuid: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
        raise LanternError("Invalid NetworkManager UUID for the portal service.")
    return Path(f"/etc/systemd/system/lantern-portal-{uuid}.service")


def legacy_portal_unit_path(uuid: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
        raise LanternError("Invalid NetworkManager UUID for the old portal service.")
    return Path(f"/etc/systemd/system/netshare-portal-{uuid}.service")


def start_portal(record: dict) -> None:
    ap_ip = wait_for_ap_ipv4(record["ap"])
    if record.get("permanent"):
        if not INSTALLED_COMMAND.is_file():
            raise LanternError("A permanent captive portal needs the installed LANtern command. Run sudo sh install.sh first.")
        unit = portal_unit_path(record["uuid"])
        content = f"""[Unit]
Description=LANtern captive portal for {record['name']}
After=NetworkManager.service lantern-local-only.service
Requires=NetworkManager.service
Requires=lantern-local-only.service
PartOf=NetworkManager.service

[Service]
Type=simple
ExecStart=/usr/local/bin/lantern portal-serve {record['uuid']}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=NetworkManager.service
"""
        fd, temp_name = tempfile.mkstemp(prefix=".lantern-portal.", dir=unit.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temp_name, 0o644)
            os.replace(temp_name, unit)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        rc, _, err = run(["systemctl", "daemon-reload"])
        if rc:
            raise LanternError(f"Could not reload systemd for the captive portal: {err}")
        rc, _, err = run(["systemctl", "enable", "--now", unit.name], timeout=30)
        if rc:
            raise LanternError(f"Could not start the captive portal service: {err}")
    else:
        if record["uuid"] in PORTAL_SERVERS:
            return
        server = portal_server(record, ap_ip)
        thread = threading.Thread(target=server.serve_forever, name=f"lantern-portal-{record['uuid'][:8]}", daemon=True)
        thread.start()
        PORTAL_SERVERS[record["uuid"]] = (server, thread)


def stop_portal(record: dict) -> bool:
    if not record.get("portal", {}).get("enabled"):
        return True
    if record.get("permanent"):
        try:
            units = (portal_unit_path(record["uuid"]), legacy_portal_unit_path(record["uuid"]))
        except LanternError as exc:
            say(str(exc), "red")
            return False
        for unit in units:
            if not unit.exists() and not unit.is_symlink():
                continue
            rc, _, err = run(["systemctl", "disable", "--now", unit.name], timeout=30)
            if rc:
                say(f"Could not stop the captive portal service {unit.name}: {err}", "red")
                return False
            if unit.is_file() and not unit.is_symlink():
                unit.unlink(missing_ok=True)
        run(["systemctl", "daemon-reload"])
        return True
    running = PORTAL_SERVERS.pop(record["uuid"], None)
    if running:
        server, thread = running
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    return True


def serve_portal_service(uuid: str) -> int:
    state = load_state()
    record = state["profiles"].get(uuid)
    if not record or not record.get("portal", {}).get("enabled") or not record.get("local_only"):
        raise LanternError("No saved local-only captive portal matches this service.")
    ap_ip = wait_for_ap_ipv4(record["ap"], timeout=180)
    server = portal_server(record, ap_ip)
    server.serve_forever()
    return 0


def create_profile(ssid: str, password: str, ap: str, uplink: Optional[dict], permanent: bool, local_only: bool,
                   portal: Optional[dict] = None) -> Optional[dict]:
    name = new_profile_name(ssid)
    created = False
    autoconnect = "yes" if permanent and not local_only else "no"
    args = ["connection", "add", "type", "wifi", "ifname", ap, "con-name", name,
            "ssid", ssid, "wifi.mode", "ap", "connection.autoconnect", autoconnect,
            "ipv4.method", "shared", "ipv6.method", "disabled" if local_only else "shared"]
    if local_only:
        args += ["802-11-wireless.ap-isolation", "yes"]
    if password:
        args += ["wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", password]
    try:
        checked_nm(args, "Could not create the access point profile")
        created = True
        rc, uuid, err = nm(["-g", "connection.uuid", "connection", "show", name])
        if rc or not uuid:
            checked_nm(["connection", "delete", name], "Could not clean up an unidentified profile")
            raise LanternError(f"Could not read the new profile UUID: {err or 'no UUID returned'}")
        record = {"uuid": uuid, "name": name, "ssid": ssid, "ap": ap, "uplink": uplink["device"] if uplink else None,
                  "permanent": permanent, "local_only": local_only, "portal": portal or {"enabled": False},
                  "status": "preparing", "uplink_state": None}
        put_record(record)
        if record["portal"].get("hostname"):
            write_portal_dns(record)
        if local_only:
            add_local_only_block(ap)
            if permanent:
                local_only_unit(True)
        if uplink:
            old_metric = route_metric(uplink["uuid"])
            record["uplink_state"] = {"uuid": uplink["uuid"], "device": uplink["device"], "metric": old_metric}
            put_record(record)
            checked_nm(["connection", "modify", uplink["uuid"], "ipv4.route-metric", "50"], f"Could not prioritize uplink {uplink['device']}")
            checked_nm(["connection", "up", uplink["uuid"], "ifname", uplink["device"]], f"Could not reactivate uplink {uplink['device']}", 30)
        checked_nm(["connection", "up", uuid], "Could not start the access point", 45)
        if record["portal"].get("enabled"):
            start_portal(record)
            nft_set_add_iface(PORTAL_SET, ap)
        record["status"] = "active"
        put_record(record)
    except BaseException as exc:
        # Best effort rollback. Keep the durable record if restoration fails.
        try:
            if "record" in locals():
                remove_portal_dns(record)
                remove_record(record)
            elif created:
                nm(["connection", "delete", name])
        except BaseException as rollback_error:
            say(f"Setup rollback also failed: {rollback_error}", "red")
        if isinstance(exc, (KeyboardInterrupt, Cancelled)):
            raise
        if isinstance(exc, LanternError):
            say(str(exc), "red")
            return None
        raise
    say(f"\nAccess point ‘{ssid}’ is running on {ap}.", "green")
    say(f"NetworkManager profile: {name} ({uuid})")
    if local_only:
        say("Internet access: blocked for hotspot clients (local-only mode).")
        say("Client-to-client Wi-Fi traffic is isolated. Laptop services remain reachable when permitted by the laptop firewall.")
        if record["portal"].get("enabled"):
            portal_ip = get_ap_ipv4(ap)
            hostname = record["portal"].get("hostname")
            if hostname and portal_ip:
                say(f"Captive portal: http://{hostname}/ (if the name does not resolve, use http://{portal_ip}:{PORTAL_PORT}/)")
            elif portal_ip:
                say(f"Captive portal: http://{portal_ip}:{PORTAL_PORT}/")
            else:
                say("Captive portal: use the hotspot gateway address with port 8088.")
    else:
        say(f"Internet uplink: {uplink['device']}" if uplink else "Internet sharing uses the system's default route.")
    say("Use Undo / stop to remove it and restore the saved uplink settings.")
    return record


def choose(prompt: str, options: list[str], allow_none: bool = False) -> Optional[str]:
    if not options:
        return None
    while True:
        say("\n" + prompt, "blue")
        for i, item in enumerate(options, 1):
            say(f"  {i}. {item}")
        if allow_none:
            say("  0. Use the system default route")
        answer = input("Choose a number: ").strip()
        if allow_none and answer == "0":
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1]
        say("Please enter one of the listed numbers.", "yellow")


def setup_wizard(devices: list[dict]) -> None:
    capable = [d for d in devices if d["ap"]]
    if not capable:
        say("No adapter currently advertises access point mode.", "red")
        return
    ap = choose("Which Wi-Fi adapter should broadcast the new network?", [d["name"] for d in capable])
    if not ap:
        return
    access = choose("What access should people using this hotspot have?", [
        "Internet access through an uplink",
        "Local only (no internet access)",
    ])
    local_only = bool(access and access.startswith("Local only"))
    uplink = None
    if not local_only:
        uplinks = active_uplinks(ap)
        if uplinks:
            uplink_labels = [f"{u['device']} ({u['name']})" for u in uplinks]
            selected = choose("Which connection should provide their internet?", uplink_labels, True)
            uplink = None if selected is None else uplinks[uplink_labels.index(selected)]
        else:
            say("No other connected Wi-Fi or Ethernet uplink was found. NetworkManager will use the system default route.", "yellow")
    ssid = input("\nNetwork name (SSID, 1–32 UTF-8 bytes): ").strip()
    if not ssid or len(ssid.encode("utf-8")) > 32:
        say("SSID must contain 1–32 UTF-8 bytes.", "red")
        return
    secure = input("Protect it with a password? [Y/n]: ").strip().lower() not in ("n", "no")
    password = ""
    if secure:
        password = getpass.getpass("Wi-Fi password (8–63 ASCII characters): ")
        try:
            valid_password = 8 <= len(password.encode("ascii")) <= 63
        except UnicodeEncodeError:
            valid_password = False
        if not valid_password:
            say("WPA passphrases must contain 8–63 ASCII characters.", "red")
            return
        if password != getpass.getpass("Type it again: "):
            say("Passwords did not match.", "red")
            return
    portal: dict = {"enabled": False}
    if local_only and input("Show a captive portal with local service links? [Y/n]: ").strip().lower() not in ("n", "no"):
        say(f"Portal links open web services on the laptop. Each service must listen on the hotspot address or all interfaces, and the laptop firewall must allow its port.", "yellow")
        portal = {
            "enabled": True,
            "hostname": "",
            "title": input(f"Portal heading [{ssid}]: ").strip() or f"Welcome to {ssid}",
            "message": input("Portal message [Local services are available below. Internet is not provided]: ").strip()
                       or "Local services are available below. Internet is not provided.",
            "services": [],
        }
        while input("Add a local web UI link? [y/N]: ").strip().lower() in ("y", "yes"):
            service_name = input("  Service name: ").strip()
            scheme = input("  Protocol (http/https) [http]: ").strip().lower() or "http"
            port_text = input(f"  Service port (not 80 or {PORTAL_PORT}): ").strip()
            path = input("  Service path [/]: ").strip() or "/"
            try:
                service_port = int(port_text)
            except ValueError:
                say("  Enter a numeric TCP port.", "yellow")
                continue
            if not service_name or scheme not in ("http", "https") or not 1 <= service_port <= 65535 or service_port in (80, PORTAL_PORT):
                say(f"  Use a name and a port from 1–65535, except 80 and {PORTAL_PORT} (reserved for the portal).", "yellow")
                continue
            if not path.startswith("/") or any(ord(char) < 32 for char in path):
                say("  The service path must start with / and contain no control characters.", "yellow")
                continue
            description = input("  Description (optional): ").strip()
            portal["services"].append({"name": service_name, "scheme": scheme, "port": service_port, "path": path, "description": description})
        try:
            install_manifest = read_install_manifest()
            default_hostname = install_manifest.get("portal_hostname", "lantern.lan")
        except LanternError:
            default_hostname = "lantern.lan"
        while True:
            hostname = input(f"Portal browser address [{default_hostname}] (enter 'none' to disable): ").strip().lower()
            if hostname == "none":
                break
            hostname = hostname or default_hostname
            if valid_portal_hostname(hostname):
                portal["hostname"] = hostname.rstrip(".")
                break
            say("Use a DNS hostname such as lantern.lan with letters, digits, and hyphens. Do not enter a URL or port.", "yellow")
    mode = choose("Should this be temporary or permanent?", ["Temporary (stops when you exit)", "Permanent (starts automatically after reboot)"])
    permanent = bool(mode and mode.startswith("Permanent"))
    if local_only and permanent:
        try:
            manifest = read_install_manifest()
            if not INSTALLED_COMMAND.is_file() or manifest.get("sha256") != file_sha256(INSTALLED_COMMAND):
                raise LanternError("missing or changed installed command")
        except (LanternError, OSError):
            say("Permanent local-only mode needs the verified installed command. Run sudo sh install.sh first, then retry.", "red")
            return
    ap_info = next((d for d in devices if d["name"] == ap), None)
    uplink_info = next((d for d in devices if uplink and d["name"] == uplink["device"]), None)
    if ap_info and uplink_info and ap_info.get("phy") == uplink_info.get("phy"):
        say("These adapters share one radio (PHY). Simultaneous AP and uplink operation may not work.", "yellow")
    access_label = "local only (no internet)" if local_only else (uplink["device"] if uplink else "system default route")
    portal_label = "yes" if portal.get("enabled") else "no"
    say(f"\nWi-Fi name: {ssid}\nBroadcast adapter: {ap}\nAccess for clients: {access_label}\nCaptive portal: {portal_label}\nSaved across reboot: {'yes' if permanent else 'no'}")
    if input("Create it now? [y/N]: ").strip().lower() not in ("y", "yes"):
        say("No changes made.")
        return
    record = create_profile(ssid, password, ap, uplink, permanent, local_only, portal)
    if record and not permanent:
        try:
            input("Press Enter when you want to stop this temporary network…")
        except (KeyboardInterrupt, EOFError, Cancelled):
            say("\nStopping temporary network…")
        remove_record(record)


def print_profiles() -> None:
    items = managed_profiles()
    if not items:
        say("No LANtern networks found.")
    for item in items:
        status = item.get("status", "unknown")
        existence = "present" if item["exists"] else "profile missing"
        access = "local-only" if item.get("local_only") else f"uplink={item.get('uplink') or 'default route'}"
        portal_status = ", portal" if item.get("portal", {}).get("enabled") else ""
        say(f"  {item['name']}  SSID={item.get('ssid', '?')}  AP={item.get('ap', '?')}  {access}{portal_status}  [{status}, {existence}]")


def recover_stale_temporary() -> None:
    for record in managed_profiles():
        if not record.get("permanent"):
            say(f"Cleaning up temporary network left from an earlier run: {record['name']}", "yellow")
            remove_record(record)
        elif record.get("status") == "preparing":
            say(f"Rolling back interrupted setup: {record['name']}", "yellow")
            remove_record(record)


def menu() -> int:
    recover_stale_temporary()
    while True:
        say("\n╭──────────────────────────────────────────╮", "blue")
        say("│             LANTERN  •  Wi-Fi           │", "blue")
        say("╰──────────────────────────────────────────╯", "blue")
        say("  1. Create a Wi-Fi network")
        say("  2. Check Wi-Fi adapters")
        say("  3. Show networks managed by LANtern")
        say("  4. Undo / stop a network")
        say("  5. Exit")
        try:
            choice = input("\nChoose an option: ").strip()
        except (KeyboardInterrupt, EOFError, Cancelled):
            say("\nGoodbye.")
            return 0
        if choice == "1":
            setup_wizard(adapter_report())
        elif choice == "2":
            show_adapters(adapter_report())
        elif choice == "3":
            print_profiles()
        elif choice == "4":
            items = managed_profiles()
            if not items:
                say("No LANtern networks to undo.")
                continue
            names = [f"{x['name']} ({x['status']})" for x in items]
            selected = choose("Select the network to stop and remove:", names)
            if selected:
                record = items[names.index(selected)]
                if input(f"Remove {record['name']}? [y/N]: ").strip().lower() in ("y", "yes"):
                    undo(record["uuid"])
        elif choice == "5":
            say("Goodbye.")
            return 0
        else:
            say("Choose 1–5.", "yellow")


def install_signal_handlers() -> None:
    def cancel(_signum: int, _frame: object) -> None:
        raise Cancelled()
    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, cancel)


def main() -> int:
    commands = ("menu", "adapters", "check", "list", "undo", "install", "uninstall", "firewall-sync", "local-only-start", "portal-serve")
    if len(sys.argv) > 3 or (len(sys.argv) > 1 and sys.argv[1] not in commands):
        say("Usage: sudo python3 lantern.py [menu|adapters|list|undo [PROFILE_NAME_OR_UUID]|install|uninstall]", "yellow")
        return 2
    if len(sys.argv) == 3 and sys.argv[1] not in ("undo", "portal-serve"):
        say("Only undo and the internal portal service accept a profile UUID.", "yellow")
        return 2
    command = sys.argv[1] if len(sys.argv) > 1 else "menu"
    if command == "firewall-sync":
        try:
            if not require_linux_root():
                return 1
            return firewall_sync()
        except (LanternError, OSError) as exc:
            say(str(exc), "red")
            return 1
    if command == "local-only-start":
        try:
            if not require_linux_root():
                return 1
            with instance_lock():
                return start_permanent_local_only()
        except (LanternError, OSError) as exc:
            say(str(exc), "red")
            return 1
    if command == "portal-serve":
        try:
            if not require_linux_root() or len(sys.argv) != 3:
                return 1
            return serve_portal_service(sys.argv[2])
        except (LanternError, OSError) as exc:
            say(str(exc), "red")
            return 1
    if command in ("install", "uninstall"):
        try:
            with instance_lock():
                return install_lantern() if command == "install" else uninstall_lantern()
        except (Cancelled, KeyboardInterrupt):
            say("\nCancelled.", "yellow")
            return 130
        except (LanternError, OSError) as exc:
            say(str(exc), "red")
            return 1
    if not require_system():
        return 1
    install_signal_handlers()
    try:
        with instance_lock():
            if command in ("menu",):
                return menu()
            if command in ("adapters", "check"):
                show_adapters(adapter_report())
                return 0
            if command == "list":
                print_profiles()
                return 0
            if command == "undo":
                if len(sys.argv) == 3:
                    return 0 if undo(sys.argv[2]) else 1
                items = managed_profiles()
                if not items:
                    say("No LANtern networks to undo.")
                    return 0
                selected = choose("Select a LANtern profile to remove:", [p["name"] for p in items])
                return 0 if selected and undo(selected) else 1
    except (Cancelled, KeyboardInterrupt):
        say("\nCancelled.", "yellow")
        return 130
    except (LanternError, OSError) as exc:
        say(str(exc), "red")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
