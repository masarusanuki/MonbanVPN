#!/bin/bash
# 使い捨ての VM で、パッケージの導入から攻撃の試験までを行う。必要なのは podman だけ (/dev/kvm があれば速い)。
#   tests/vm/vm.sh test [OS...]        全ての試験。OS は rocky10 ubuntu24 ubuntu26 (省略すると全部)。失敗があれば終了コード 1
#   tests/vm/vm.sh suites|upgrade OS   結合試験だけ、または公開中の版からの更新試験だけ
#   tests/vm/vm.sh load OS [人数]      負荷試験 (既定 100 人。CPU とメモリーを多めに使う)
#   tests/vm/vm.sh signed OS 署名つきRPM 公開鍵   署名を確かめて入れる手順が、本当に効くかを見る
#   tests/vm/vm.sh build OS            VM の元になるディスクを作る (なければ test が作る)
#   tests/vm/vm.sh start|stop OS       まっさらな VM を起動、または停止して捨てる
#   tests/vm/vm.sh run OS < スクリプト   VM の中で実行
#   tests/vm/vm.sh put OS 手元 VM内     ファイルを送る
# 環境変数: MONBAN_VM_DIR (ディスクの置き場所)、OLD_DIR (更新前のパッケージの置き場所。なければ公開中の最新版を使う)、
#           SUITES (例: "1 6"。動かす組を絞る)、KEEP=1 (終わっても VM を残す)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
DIR=${MONBAN_VM_DIR:-$HOME/.cache/monbanvpn-vm}
ALL="rocky10 ubuntu24 ubuntu26"
V=$(sed -n 's/^Version: *//p' "$ROOT/packaging/monban_vpn.spec")

name() { echo "monbanvpn-test-$1"; }
kind() { case $1 in rocky*) echo rpm;; ubuntu*) echo deb;; *) echo "OS は $ALL のどれかです: $1" >&2; exit 2;; esac; }
package() { case $(kind "$1") in rpm) echo "$ROOT/dist/monban_vpn-$V-1.el10.noarch.rpm";; deb) echo "$ROOT/dist/monban-vpn_${V}_all.deb";; esac; }

fresh() {   # 古いパッケージを試して、直したはずの不具合を見てしまわないように
    local pkg=$1 newer
    newer=$(find "$ROOT/monban_vpn" "$ROOT/packaging" -newer "$pkg" -name '*.py' -o -newer "$pkg" -path '*packaging/files/*' 2>/dev/null | head -3)
    [ -z "$newer" ] || { say "注意: $(basename "$pkg") より新しいファイルがあります。作り直してください:"; echo "$newer"; return 1; }
}

# VM の中の agent.py に渡す。$2 は送り先のパス (/x なら実行)
send() {
    podman exec -i "$(name "$1")" bash -c 'T=$(mktemp); cat > $T; exec 3<>/dev/tcp/127.0.0.1/2222
        printf "POST %s HTTP/1.0\r\nContent-Length: %s\r\n\r\n" "$0" $(stat -c%s $T) >&3; cat $T >&3; rm $T; sed "1,/^\r$/d" <&3' "$2"
}
run() { send "$1" /x; }
put() { send "$1" "/put$3" < "$2"; }

boot() {   # OS ディスク カーネルの引数 podman の引数...
    local os=$1 disk=$2 args=$3 accel=(-accel tcg,thread=multi -cpu max) kvm=(); shift 3
    [ -w /dev/kvm ] && { accel=(-accel kvm -cpu host); kvm=(--device /dev/kvm); }
    ${RUN_TIMEOUT:+timeout $RUN_TIMEOUT} podman run "$@" "${kvm[@]}" --name "$(name "$os")" --security-opt label=disable -v "$DIR/$os:/w" localhost/monbanvpn-qemu \
        qemu-system-x86_64 "${accel[@]}" -smp "${VM_CPUS:-4}" -m "${VM_MEMORY:-3072}" -nographic -no-reboot -kernel /w/kernel -initrd /w/initrd \
        -append "root=/dev/vda rw console=ttyS0 mitigations=off quiet systemd.show_status=0 $args" \
        -drive "file=/w/$disk,if=virtio,cache=unsafe" -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:2222 -device virtio-rng-pci
}

say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }

build() {
    local os=$1 id; kind "$os" >/dev/null; mkdir -p "$DIR/$os"
    say "$os: VM のもとを作ります (10 分ほどかかります)"
    podman build -q -t localhost/monbanvpn-qemu -f "$HERE/Containerfile.qemu" "$HERE" >/dev/null
    case $os in rocky*) podman build -q --build-arg "V=${os#rocky}" -t "localhost/monbanvpn-$os" -f "$HERE/Containerfile.rocky" "$HERE";;
        *) podman build -q --build-arg "V=${os#ubuntu}.04" -t "localhost/monbanvpn-$os" -f "$HERE/Containerfile.ubuntu" "$HERE";; esac >/dev/null
    say "$os: 中身を書き出します"
    id=$(podman create "localhost/monbanvpn-$os"); podman export "$id" -o "$DIR/$os/root.tar"; podman rm "$id" >/dev/null
    podman run --rm --security-opt label=disable -v "$DIR/$os:/w" localhost/monbanvpn-qemu bash -c 'set -e
        mkdir /r; tar xf /w/root.tar -C /r; echo vpntest > /r/etc/hostname; printf "127.0.0.1 localhost vpntest\n" > /r/etc/hosts
        cp /r/boot/kernel /r/boot/initrd /w/; rm -rf /r/dev/*; truncate -s 6G /w/base.raw; mke2fs -q -F -t ext4 -d /r /w/base.raw
        qemu-img convert -O qcow2 /w/base.raw /w/new.qcow2; rm /w/root.tar /w/base.raw'
    say "$os: ディスクができました ($(du -sh "$DIR/$os/new.qcow2" | cut -f1))"
    if [ "$(kind "$os")" = rpm ]; then
        say "$os: SELinux のラベルを付けます"       # SELinux のラベルは、1 回起動して付ける。付け終わると再起動し、QEMU が止まる
        stop "$os"
        RUN_TIMEOUT=1800 boot "$os" new.qcow2 "selinux=1 security=selinux enforcing=0" --rm > "$DIR/$os/relabel.log" 2>&1 </dev/null \
            || { echo "SELinux のラベル付けが終わりません"; tail -5 "$DIR/$os/relabel.log"; return 1; }
    fi
    mv "$DIR/$os/new.qcow2" "$DIR/$os/base.qcow2"
    say "$os: VM のもとができました"
}

stop() { podman rm -i -f -t 0 "$(name "$1")" >/dev/null; }

start() {
    local os=$1 args=""; kind "$os" >/dev/null; [ -e "$DIR/$os/base.qcow2" ] || build "$os"
    stop "$os"
    podman run --rm --security-opt label=disable -v "$DIR/$os:/w" localhost/monbanvpn-qemu qemu-img create -q -f qcow2 -b base.qcow2 -F qcow2 /w/run.qcow2
    [ "$(kind "$os")" = deb ] || args="selinux=1 security=selinux enforcing=1"
    boot "$os" run.qcow2 "$args" -d >/dev/null
    say "$os: VM を起動します"
    for _ in $(seq 100); do echo 'systemctl is-system-running --wait' | run "$os" 2>/dev/null | grep -qE 'running|degraded' && { say "$os: 起動しました"; return; }; sleep 3; done
    echo "$os が起動しません"; podman logs "$(name "$os")" | tail -20; return 1
}

prepare() {   # OS パッケージ
    start "$1"; tar c -C "$ROOT/tests" e2e | send "$1" /put/root/e2e.tar; put "$1" "$2" "/root/${2##*/}"
    echo "mkdir -p /tmp/mail; sysctl -qw kernel.printk_ratelimit=0; tar xf /root/e2e.tar -C /root && bash /root/e2e/prepare.sh /root/${2##*/} > /root/prepare.log 2>&1 && echo READY || tail -20 /root/prepare.log" | run "$1" | tee "$OUT/prepare.log" | grep -q READY \
        || { cat "$OUT/prepare.log"; echo "準備に失敗しました"; return 1; }
    say "$os: 導入と初期設定ができました"
}

wait_for() {   # OS 秒数 VM の中で動かすコマンド。長い試験の間、接続を張ったままにしない
    local sel=""; [ "$(kind "$1")" = deb ] || sel="-p SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0"
    echo "rm -f /root/finished; systemd-run -q --unit monban_test $sel bash -c 'cd /root/e2e; $3; echo > /root/finished'" | run "$1"
    local i=0
    while [ $((i += 10)) -lt "$2" ]; do
        echo '[ -e /root/finished ] && echo YES' | run "$1" 2>/dev/null | grep -q YES && return
        [ $((i % 300)) = 0 ] && say "$1: 試験中 ($((i / 60)) 分)"
        sleep 10
    done
    echo "時間切れ"
}

judge() {   # 記録... 途中で落ちた試験も失敗とみなす
    local bad=0 f; for f in "$@"; do
        printf '%-22s 成功 %3d  失敗 %d\n' "$(basename "$f" .log)" "$(grep -c '^OK' "$f")" "$(grep -c '^FAIL' "$f")"
        grep -A1 '^FAIL' "$f" | cut -c1-400 || true
        grep -q '^失敗: 0 ' "$f" || { bad=1; grep -q '^失敗: ' "$f" || { echo "最後まで動いていません"; tail -5 "$f"; }; }
    done; return $bad
}

suites() {
    local os=$1 i logs=() list=${SUITES:-1 2 3 4 5 6 7 8 9}; OUT=$DIR/$os/results; mkdir -p "$OUT"
    [ -e "$(package "$os")" ] || { echo "先に packaging/build-$(kind "$os").sh で作ってください: $(package "$os")"; return 1; }
    fresh "$(package "$os")" || return 1
    prepare "$os" "$(package "$os")" || return 1
    say "$os: 結合試験を始めます"
    wait_for "$os" 7200 "for i in $list; do [ \$i = 1 ] && i=; python3 run\$i.py > /root/run\$i.log 2>&1; done"
    for i in $list; do [ "$i" != 1 ] || i=; echo "cat /root/run$i.log" | run "$os" > "$OUT/run$i.log"; logs+=("$OUT/run$i.log"); done
    [ -n "${KEEP:-}" ] || stop "$os"
    judge "${logs[@]}"
}

upgrade() {
    local os=$1 old; OUT=$DIR/$os/results; mkdir -p "$OUT" "$DIR/$os/old"
    if [ -n "${OLD_DIR:-}" ]; then old=$(ls "$OLD_DIR"/monban*[0-9]*."$(kind "$os")" | grep -v latest | head -1)
    else case $(kind "$os") in rpm) old=monban_vpn-latest.el10.noarch.rpm;; deb) old=monban-vpn-latest_all.deb;; esac
        curl -sfL -o "$DIR/$os/old/$old" "https://github.com/masarusanuki/MonbanVPN/releases/latest/download/$old"; old=$DIR/$os/old/$old; fi
    prepare "$os" "$old" || return 1
    put "$os" "$(package "$os")" "/root/new.$(kind "$os")"
    say "$os: 更新試験を始めます"
    wait_for "$os" 1800 "python3 upgrade.py /root/new.$(kind "$os") > /root/upgrade.log 2>&1"
    echo 'cat /root/upgrade.log' | run "$os" > "$OUT/upgrade.log"
    [ -n "${KEEP:-}" ] || stop "$os"
    judge "$OUT/upgrade.log"
}

load() {
    local os=$1 n=${2:-100}; OUT=$DIR/$os/results; mkdir -p "$OUT"
    VM_CPUS=${VM_CPUS:-$(nproc)} VM_MEMORY=${VM_MEMORY:-6144} prepare "$os" "$(package "$os")" || return 1
    wait_for "$os" 3600 "python3 load.py $n > /root/load.log 2>&1"
    echo "cat /root/load.log" | run "$os" > "$OUT/load.log"
    [ -n "${KEEP:-}" ] || stop "$os"
    judge "$OUT/load.log"
}

signed() {   # OS 署名つきの RPM 公開鍵。手引きの手順どおりに動くことを、公開の前に確かめる
    local os=$1 rpm=$2 key=$3; OUT=$DIR/$os/results; mkdir -p "$OUT"
    [ -e "$rpm" ] && [ -e "$key" ] || { echo "署名つきの RPM と公開鍵を指定してください"; return 1; }
    start "$os"
    put "$os" "$rpm" /root/signed.rpm; put "$os" "$key" /root/KEY
    # 署名は同じファイルに付くので、比較用の署名なしは別に渡せるようにする (UNSIGNED)
    put "$os" "${UNSIGNED:-$(package "$os")}" /root/unsigned.rpm
    say "$os: 署名の確認を始めます"
    echo 'echo nameserver 10.0.2.3 > /etc/resolv.conf
D="dnf install -y --disablerepo=* --setopt=localpkg_gpgcheck=1"
try() { $D "$1" > /tmp/s.log 2>&1; rc=$?; rpm -e monban_vpn > /dev/null 2>&1
  grep -qiE "GPG check FAILED" /tmp/s.log && echo "rc=$rc 拒否" || echo "rc=$rc 通過"; }
echo "鍵なし署名つき: $(try /root/signed.rpm)"
echo "鍵なし署名なし: $(try /root/unsigned.rpm)"
rpm --import /root/KEY
echo "鍵あり署名つき: $(try /root/signed.rpm)"
echo "鍵あり署名なし: $(try /root/unsigned.rpm)"
echo "鍵の SHA-256: $(sha256sum /root/KEY | cut -d" " -f1)"' | run "$os" | tee "$OUT/signed.log"
    [ -n "${KEEP:-}" ] || stop "$os"
    local want="鍵なし署名つき: rc=1 拒否|鍵なし署名なし: rc=1 拒否|鍵あり署名つき: rc=0 通過|鍵あり署名なし: rc=1 拒否"
    local bad=0 line
    while IFS= read -r line; do grep -qF "$line" "$OUT/signed.log" || { echo "期待と違います: $line"; bad=1; }; done <<< "${want//|/$'\n'}"
    [ $bad = 0 ] && echo "署名の確認: すべて期待どおり" || echo "署名の確認: 失敗"
    return $bad
}

test_all() {
    local os pids=() bad=0 rc; for os in "$@"; do kind "$os" >/dev/null; mkdir -p "$DIR/$os"; done
    podman build -q -t localhost/monbanvpn-qemu -f "$HERE/Containerfile.qemu" "$HERE" >/dev/null
    for os in "$@"; do ( rc=0; suites "$os" || rc=1; upgrade "$os" || rc=1; exit $rc ) > "$DIR/$os/summary.txt" 2>&1 & pids+=($!); done
    for os in "$@"; do rc=0; wait "${pids[0]}" || rc=1; pids=("${pids[@]:1}"); echo "== $os ($V)"; cat "$DIR/$os/summary.txt"; [ $rc = 0 ] || bad=1; done
    [ $bad = 0 ] && echo "すべて成功" || echo "失敗あり"; return $bad
}

CMD=${1:-}; shift || true
case $CMD in
    test) [ $# -gt 0 ] || set -- $ALL; test_all "$@";;
    signed) [ $# = 3 ] || { echo "使い方: vm.sh signed OS 署名つきRPM 公開鍵"; exit 2; }; signed "$@";;
    build|start|stop|run|put|suites|upgrade|load) [ $# -gt 0 ] || { echo "OS を指定してください: $ALL"; exit 2; }; "$CMD" "$@";;
    *) sed -n '2,11s/^# \{0,1\}//p' "$0"; exit 2;;
esac
