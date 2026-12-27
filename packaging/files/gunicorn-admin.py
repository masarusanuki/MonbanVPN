import sys

sys.path.insert(0, "/usr/share/secure_gate/python")
from secure_gate import config as _config     # gunicorn の設定名 "config" と衝突させない  # noqa: E402

bind = f"0.0.0.0:{_config.load().admin_port}"
certfile = "/etc/secure_gate/tls/admin.crt"
keyfile = "/etc/secure_gate/tls/admin.key"
control_socket_disable = True       # gunicorn 25 の遠隔操作の口。使わない (古い版は無視する)
