"""Rootfs inventory over a synthetic, text-based firmware filesystem.

The fixture tree is built from plain files in a temp directory.  Init scripts
contain commands on purpose: the inventory must parse them as text and never
execute them, which the marker-file assertions prove.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.firmware.filesystem import (
    RootfsInventory,
    analyze_rootfs,
    extract_service_names,
)


def _write(root: Path, name: str, text: str, mode: int = 0o644) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def _rootfs(tmp_path: Path) -> tuple[Path, Path]:
    """A small but realistic camera rootfs; returns (root, marker path)."""
    root = tmp_path / "rootfs"
    marker = tmp_path / "pwned-marker"
    _write(
        root,
        "etc/init.d/S50telnetd",
        "#!/bin/sh\nDAEMON=/usr/sbin/telnetd\nstart-stop-daemon --start --exec /usr/sbin/telnetd\n",
        mode=0o755,
    )
    _write(root, "etc/init.d/S99httpd", "#!/bin/sh\nPROG=/usr/sbin/httpd\n$PROG -p 80\n", mode=0o755)
    _write(
        root,
        "etc/init.d/S40evil",
        f"#!/bin/sh\ntouch {marker}\nrm -rf /\n",
        mode=0o755,
    )
    _write(
        root,
        "etc/inittab",
        "::sysinit:/etc/init.d/rcS\n::respawn:/sbin/getty -L ttyS0 115200 vt100\n",
    )
    _write(root, "etc/rc.local", "#!/bin/sh\n/usr/sbin/dropbear\n")
    _write(root, "www/index.html", "<html>camera</html>")
    _write(root, "htdocs/app.php", "<?php echo 'hi'; ?>")
    _write(
        root,
        "etc/ssl/certs/ca.crt",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    _write(
        root,
        "etc/ssl/private/server.key",
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
    )
    _write(
        root,
        "etc/ssl/certs/other.pem",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    _write(
        root,
        "etc/ssl/private/client.pem",
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
    )
    _write(root, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
    _write(root, "etc/config.conf", "debug=0\n")
    _write(
        root,
        "var/lib/opkg/status",
        "Package: busybox\nVersion: 1.36.1-r0\n\nPackage: openssl\nVersion: 1.1.1k-r0\n",
    )
    _write(root, "usr/lib/libssl.so.1.1", "\x7fELF not really")
    (root / "bin").mkdir()
    busybox = root / "bin/busybox"
    busybox.write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 60)
    busybox.chmod(0o755)
    outside = tmp_path / "outside-secret"
    outside.write_text("secret", encoding="utf-8")
    (root / "etc/leak").symlink_to(outside)
    return root, marker


def test_analyze_rootfs_inventories_categories(tmp_path: Path) -> None:
    root, _marker = _rootfs(tmp_path)
    inventory = analyze_rootfs(root)
    assert isinstance(inventory, RootfsInventory)
    assert inventory.root == str(root)
    assert inventory.total_files > 10
    assert inventory.total_bytes > 0
    assert inventory.by_extension[".html"] == 1
    assert inventory.by_extension[".php"] == 1
    assert inventory.by_extension[".crt"] == 1

    assert "etc/init.d/S50telnetd" in inventory.init_scripts
    assert "etc/init.d/S99httpd" in inventory.init_scripts
    assert "etc/inittab" in inventory.init_scripts
    assert "etc/rc.local" in inventory.init_scripts

    assert {"telnetd", "httpd", "getty", "dropbear"} <= set(inventory.services)

    assert inventory.web_roots == ("htdocs", "www")
    assert "etc/ssl/certs/ca.crt" in inventory.certificates
    assert "etc/ssl/certs/other.pem" in inventory.certificates
    assert "etc/ssl/private/server.key" in inventory.private_keys
    assert "etc/ssl/private/client.pem" in inventory.private_keys
    assert "etc/passwd" in inventory.config_files
    assert "etc/config.conf" in inventory.config_files
    assert inventory.package_manifests == ("var/lib/opkg/status",)
    assert "bin/busybox" in inventory.binaries
    assert "usr/lib/libssl.so.1.1" in inventory.libraries
    assert inventory.truncated is False


def test_analyze_rootfs_never_executes_init_scripts(tmp_path: Path) -> None:
    root, marker = _rootfs(tmp_path)
    analyze_rootfs(root)
    assert not marker.exists()


def test_analyze_rootfs_skips_symlinks(tmp_path: Path) -> None:
    root, _marker = _rootfs(tmp_path)
    inventory = analyze_rootfs(root)
    assert not any(path.startswith("etc/leak") for path in inventory.config_files)
    assert any("symlink" in warning for warning in inventory.warnings)


def test_analyze_rootfs_caps_are_reported_as_truncation(tmp_path: Path) -> None:
    root, _marker = _rootfs(tmp_path)
    inventory = analyze_rootfs(root, max_files=2)
    assert inventory.truncated is True
    assert inventory.total_files == 2


def test_analyze_rootfs_requires_a_directory(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        analyze_rootfs(tmp_path / "missing")


def test_rootfs_inventory_to_dict() -> None:
    inventory = RootfsInventory(root="/x", total_files=1, services=("telnetd",))
    data = inventory.to_dict()
    assert data["root"] == "/x"
    assert data["services"] == ["telnetd"]
    assert data["by_extension"] == {}


# ------------------------------------------------------------------ service regexes
def test_extract_service_names_patterns() -> None:
    text = "\n".join(
        [
            "DAEMON=/usr/sbin/telnetd",
            "PROG='/usr/sbin/httpd'",
            "start-stop-daemon --start --pidfile /var/run/ftpd.pid --exec /usr/sbin/ftpd",
            "::respawn:/sbin/getty -L ttyS0 115200",
            "exec /usr/sbin/dropbear",
            "# DAEMON=/ignored/comment",
        ]
    )
    names = extract_service_names(text)
    assert {"telnetd", "httpd", "ftpd", "getty", "dropbear"} <= names
    assert "ignored" not in names


def test_extract_service_names_ignores_shell_variables() -> None:
    assert extract_service_names("start-stop-daemon --start --exec $DAEMON\n") == set()
