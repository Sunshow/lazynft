#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 5 ]]; then
  echo "Usage: $0 <version> <variant_desc> <deb_arch> <binary_path> <output_deb>" >&2
  exit 1
fi

VERSION="$1"
VARIANT="$2"
DEB_ARCH="$3"
BIN_PATH="$4"
OUT_DEB="$5"

if [[ ! -f "${BIN_PATH}" ]]; then
  echo "Error: binary not found at ${BIN_PATH}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

PKG_ROOT="${WORK_DIR}/pkg"
mkdir -p "${PKG_ROOT}/DEBIAN" \
         "${PKG_ROOT}/usr/bin" \
         "${PKG_ROOT}/usr/share/doc/lazynft"

cp "${BIN_PATH}" "${PKG_ROOT}/usr/bin/lazynft"
chmod 0755 "${PKG_ROOT}/usr/bin/lazynft"
cp README.md "${PKG_ROOT}/usr/share/doc/lazynft/README.md"
cp LICENSE "${PKG_ROOT}/usr/share/doc/lazynft/copyright"
chmod 0644 "${PKG_ROOT}/usr/share/doc/lazynft/README.md" "${PKG_ROOT}/usr/share/doc/lazynft/copyright"

# Compute Installed-Size in KiB
INSTALLED_KB="$(du -sk "${PKG_ROOT}/usr" | awk '{print $1}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: lazynft
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Recommends: nftables, openssh-client
Installed-Size: ${INSTALLED_KB}
Maintainer: Sunshow <sunshow@gmail.com>
Homepage: https://github.com/Sunshow/lazynft
Description: Zero-syntax visual TUI for Linux nftables firewall (${VARIANT})
 lazynft is an interactive terminal user interface (TUI) for managing,
 inspecting, and composing Linux nftables firewall rulesets without
 memorizing complex nft CLI syntax. Features live command translation,
 scenario wizards, atomic netlink transactions, dry-run validation,
 and deadman auto-rollback protection.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

# Generate DEBIAN/md5sums
(
  cd "${PKG_ROOT}"
  if command -v md5sum >/dev/null 2>&1; then
    find usr -type f -exec md5sum {} + > DEBIAN/md5sums
  else
    python3 -c '
import hashlib, pathlib
lines = []
for p in sorted(pathlib.Path("usr").rglob("*")):
    if p.is_file():
        h = hashlib.md5(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.as_posix()}\n")
pathlib.Path("DEBIAN/md5sums").write_text("".join(lines))
'
  fi
)
chmod 0644 "${PKG_ROOT}/DEBIAN/md5sums"

mkdir -p "$(dirname "${OUT_DEB}")"

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${OUT_DEB}" >/dev/null
else
  # Cross-platform pure Python deb 2.0 builder (for local builds on macOS without dpkg-deb)
  python3 - "${PKG_ROOT}" "${OUT_DEB}" <<'PY'
import io, os, pathlib, sys, tarfile, time

pkg_root = pathlib.Path(sys.argv[1])
out_deb = pathlib.Path(sys.argv[2])
mtime = int(time.time())

def reset_root(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    return ti

ctrl_buf = io.BytesIO()
with tarfile.open(fileobj=ctrl_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
    for name in ("control", "md5sums"):
        tf.add(pkg_root / "DEBIAN" / name, arcname=f"./{name}", filter=reset_root)

data_buf = io.BytesIO()
with tarfile.open(fileobj=data_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
    tf.add(pkg_root / "usr", arcname="./usr", filter=reset_root)

def ar_member(name: str, payload: bytes) -> bytes:
    hdr = f"{name:<16}{mtime:<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    pad = b"\n" if (len(payload) % 2 == 1) else b""
    return hdr + payload + pad

deb_bytes = (
    b"!<arch>\n"
    + ar_member("debian-binary", b"2.0\n")
    + ar_member("control.tar.gz", ctrl_buf.getvalue())
    + ar_member("data.tar.gz", data_buf.getvalue())
)
out_deb.write_bytes(deb_bytes)
PY
fi

echo "Built ${OUT_DEB}"
