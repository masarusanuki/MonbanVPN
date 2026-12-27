#!/bin/bash
# RPM に GPG の署名を付ける。秘密鍵は公開元の手元にだけ置き、リポジトリや CI には入れない。
# 使い方: packaging/sign-rpm.sh --new-key        最初の 1 回だけ。鍵を作り、公開鍵を packaging/ に書き出す
#         packaging/sign-rpm.sh dist/*.rpm       署名して、公開鍵で確かめる
# 鍵の置き場所は ~/.monbanvpn-signing。MONBAN_SIGN_HOME で変えられる
set -euo pipefail
cd "$(dirname "$0")/.."
KEY=packaging/RPM-GPG-KEY-MonbanVPN
if [ "${IN_SIGN_CONTAINER:-}" != 1 ]; then
    KEYS=$(realpath -m "${MONBAN_SIGN_HOME:-$HOME/.monbanvpn-signing}")
    [ $# -gt 0 ] || { sed -n '2,5s/^# //p' "$0"; exit 2; }
    if [ "$1" = --new-key ]; then
        [ ! -e "$KEY" ] || { echo "$KEY がすでにあります。鍵を替えると、利用者は公開鍵を登録し直すことになります"; exit 1; }
        # 途中でやめたときの空の置き場所は、そのまま使う
        [ -z "$(ls -A "$KEYS/private-keys-v1.d" 2>/dev/null)" ] || { echo "$KEYS に鍵がすでにあります"; exit 1; }
        mkdir -p "$KEYS"; chmod 700 "$KEYS"
    fi
    [ -d "$KEYS" ] || { echo "鍵がありません: $KEYS"; exit 1; }
    TTY=(); [ -t 0 ] && TTY=(-t)
    # 道具を入れるときだけ通信し、鍵を見せるときは通信させない
    podman build -q -t localhost/monbanvpn-sign - >/dev/null <<'D'
FROM docker.io/rockylinux/rockylinux:10
RUN dnf -q -y install rpm-sign gnupg2 pinentry && dnf clean all
D
    exec podman run --rm -i "${TTY[@]}" --network none --security-opt label=disable -e IN_SIGN_CONTAINER=1 \
        -v "$PWD:/src" -v "$KEYS:/keys" localhost/monbanvpn-sign /src/packaging/sign-rpm.sh "$@"
fi

export GNUPGHOME=/keys
GPG_TTY=$(tty || true); export GPG_TTY
trap 'gpgconf --kill all' EXIT
if [ "$1" = --new-key ]; then
    # RHEL 系の全ての版と FIPS で確かめられる形式。期限は付けない (切れると、公開済みのものも確かめられなくなる)
    gpg --quick-gen-key "MonbanVPN package signing key" rsa4096 sign never
    gpg --armor --export > "$KEY"
    gpg --with-fingerprint --show-keys "$KEY"
    exit
fi
FPR=$(gpg --with-colons --show-keys "$KEY" | awk -F: '/^fpr/ {print $10; exit}')
gpg --list-secret-keys "$FPR" >/dev/null || { echo "公開鍵 ($KEY) と対になる秘密鍵がありません"; exit 1; }
rpmsign --define "_gpg_name $FPR" --resign "$@" >/dev/null
# 署名がないものや、別の鍵のものを通さないよう、この公開鍵だけを登録した状態で確かめる
DB=$(mktemp -d); rpmkeys --dbpath "$DB" --import "$KEY"
for f in "$@"; do
    out=$(rpmkeys --dbpath "$DB" --define '_pkgverify_level all' --checksig --verbose "$f") || { echo "$out"; echo "検証に失敗: $f"; exit 1; }
    grep -qiE "signature, key (ID|fingerprint:?) .*: OK" <<<"$out" || { echo "$out"; echo "署名がありません: $f"; exit 1; }
    echo "署名しました: $f"
done
sha256sum "$@"
