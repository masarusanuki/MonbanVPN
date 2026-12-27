import sys

sys.path.insert(0, "/usr/share/vpngate_secure/python")
from vpngate_secure import config as _config     # gunicorn の設定名 "config" と衝突させない  # noqa: E402

bind = f"0.0.0.0:{_config.load().admin_port}"
certfile = "/etc/vpngate_secure/tls/admin.crt"
keyfile = "/etc/vpngate_secure/tls/admin.key"
control_socket_disable = True       # gunicorn 25 の遠隔操作の口。使わない (古い版は無視する)
