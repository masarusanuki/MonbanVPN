#!/bin/bash
# RPM を作る。rpmbuild がなければ podman の Rocky Linux 10 コンテナで実行する。出力先: dist/
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v rpmbuild >/dev/null; then
    exec podman run --rm -v "$PWD:/src:Z" docker.io/rockylinux/rockylinux:10 \
        bash -c 'dnf -q -y install rpm-build systemd-rpm-macros >/dev/null && /src/packaging/build-rpm.sh'
fi
V=$(sed -n 's/^Version: *//p' packaging/secure_gate.spec)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/SOURCES" dist
tar czf "$T/SOURCES/secure_gate-$V.tar.gz" --exclude=__pycache__ --transform "s,^,secure_gate-$V/," secure_gate packaging LICENSE README.md README_ja.md README_en.md CHANGELOG.md docs
sed -e '/^@RENAME_PRE@$/{r packaging/files/rename-pre.sh' -e 'd}' -e '/^@RENAME_POST@$/{r packaging/files/rename-post.sh' -e 'd}' \
    packaging/secure_gate.spec > "$T/secure_gate.spec"
rpmbuild --quiet -bb --define "_topdir $T" "$T/secure_gate.spec"
find "$T/RPMS" -name '*.rpm' -exec cp {} dist/ \;
ls -l dist/*.rpm
