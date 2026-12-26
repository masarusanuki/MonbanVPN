from vpngate import config as _config     # gunicorn の設定名 "config" と衝突させない

bind = f"0.0.0.0:{_config.load().admin_port}"
certfile = "/etc/vpngate/tls/admin.crt"
keyfile = "/etc/vpngate/tls/admin.key"
