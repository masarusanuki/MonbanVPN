#!/bin/bash
# Ubuntu 用の deb を作る。dpkg-deb がなければ podman の Ubuntu コンテナで実行する。出力先: dist/
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v dpkg-deb >/dev/null; then
    exec podman run --rm -v "$PWD:/src:Z" docker.io/library/ubuntu:24.04 /src/packaging/build-deb.sh
fi
umask 022
V=$(sed -n 's/^Version: *//p' packaging/monban_vpn.spec)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
chmod 755 "$T"
bash packaging/install.sh "$T" debian
mv "$T/etc/monban_vpn/config.toml" "$T/usr/share/monban_vpn/config.toml"
gzip -9n "$T/usr/share/man/man8/monban_vpn_ctl.8"
DOC=$T/usr/share/doc/monban-vpn
mkdir -p "$DOC" "$T/DEBIAN" dist
cp -r README.md README_ja.md README_en.md CHANGELOG.md docs "$DOC/"
install -m644 LICENSE "$DOC/copyright"
install -m644 packaging/debian/conffiles "$T/DEBIAN/"
install -m755 packaging/debian/{postinst,prerm,postrm} "$T/DEBIAN/"
sed -i -e '/^@RENAME_POST@$/{r packaging/files/rename-post.sh' -e 'd}' "$T/DEBIAN/postinst"
{ printf '#!/bin/sh\nset -e\n[ "$1" != abort-upgrade ] || exit 0\n'; cat packaging/files/rename-pre.sh; } > "$T/DEBIAN/preinst"
chmod 755 "$T/DEBIAN/preinst"
sed "s/@VERSION@/$V/" packaging/debian/control > "$T/DEBIAN/control"
echo "Installed-Size: $(du -sk --exclude=DEBIAN "$T" | cut -f1)" >> "$T/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz --build "$T" "dist/monban-vpn_${V}_all.deb"
ls -l dist/*.deb
