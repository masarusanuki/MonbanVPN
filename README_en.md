# MonbanVPN

[日本語](README_ja.md)

A remote-access VPN server that people can use with **nothing but the VPN clients built into Windows and macOS**. It is meant to replace the L2TP/IPsec function of a Yamaha RTX router.
Users connect with a shared phrase, a user name and a password, then enter a code sent by e-mail. Everything is configured in a web console.

Multi-factor authentication is hard to do with an RTX alone, so **an ordinary Linux server placed behind the RTX** takes over that job. Switching over takes only a change to the NAT settings of the RTX, and the settings on users' devices stay the same. Multi-factor authentication can be turned on or off for each account.

Router firmware updates tend to be put off because they interrupt the whole network. With the Internet-facing VPN moved to a server, **the VPN can be updated with `dnf` or `apt` without taking the office network down**. The RTX remains as the router, so it still needs its own updates.

![Network diagram](docs/images/topology.svg)

- Protocol: L2TP/IPsec (IKEv1, pre-shared key, MS-CHAPv2)
- Supported systems: Rocky Linux, AlmaLinux, RHEL and other EL10 systems (with EPEL), and Ubuntu Server 24.04 and 26.04 LTS. The packages work on any CPU type. SELinux or AppArmor stays on and confines the parts that run as root. Fedora is not supported because it does not ship xl2tpd
- Built on strongSwan, xl2tpd, pppd, nftables and Squid

Besides remote access for staff, it can serve as a maintenance line for outside contractors: one account per person, enabled only while work is under way, with connections and destinations logged. Allowed destinations are shared by all users, so use a separate server if contractors must be kept apart from staff.

**The web console, the sign-in page and the detailed guides are in Japanese only.** This page gives the Japanese names of the screens where you need them.

- [Installation and configuration guide](docs/install.md) (Japanese, for administrators)
- [Worked example](docs/example.md) (Japanese, with a network diagram and commands with sample IP addresses)
- [How to connect](docs/connect.md) (Japanese, for users)
- [Security assurance](docs/security.md) (Japanese; the attacks assumed and the test that checks each defence)
- [Changelog](CHANGELOG.md) (Japanese and English)

Named after the Japanese word for gatekeeper (monban). Formerly `secure_gate` and `vpngate_secure`. This project is not related to the University of Tsukuba's "VPN Gate". Services and commands start with `monban_vpn_`.

## Installation

Download the [latest RPM](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm), or the [latest deb](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb) for Ubuntu.

Rocky Linux and AlmaLinux:

```bash
sudo dnf upgrade && sudo reboot                 # keep the kernel and its L2TP modules in step
sudo dnf install epel-release                   # provides strongSwan, xl2tpd and others
curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm
sudo rpm --import https://raw.githubusercontent.com/masarusanuki/MonbanVPN/main/packaging/RPM-GPG-KEY-MonbanVPN   # public key for checking the signature
sudo dnf install --setopt=localpkg_gpgcheck=1 ./monban_vpn-latest.el10.noarch.rpm
sudo monban_vpn_setup --admin ADMIN_NAME --email ADMIN_EMAIL
```

On RHEL itself, `epel-release` is not in the standard repositories; follow the [EPEL instructions](https://docs.fedoraproject.org/en-US/epel/getting-started/).

Ubuntu:

```bash
sudo apt update && sudo apt upgrade && sudo reboot
curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb
sudo apt install ./monban-vpn-latest_all.deb
sudo monban_vpn_setup --admin ADMIN_NAME --email ADMIN_EMAIL
```

1. Open the URL that the command prints (`https://server:8443/`). The browser warns you at first because the server created its own certificate.
2. Until mail is configured, sign in with the code from `sudo monban_vpn_ctl admin-code ADMIN_NAME`.
3. On 「アドレス」 (Addresses), set the server address and the DNS servers. On 「メール」 (Mail), set the outgoing mail server. Then add users on 「ユーザー」 (Users).
   Without a browser, use the commands instead: `sudo monban_vpn_ctl set network server_address=HOST dns1=DNS_SERVER`, then `sudo monban_vpn_ctl user-add NAME EMAIL`. Add `--mfa off` if mail is not configured; the user then connects with only the password.
4. On 「端末の設定」 (Device setup), download the Windows setup package (a ZIP: users extract it and double-click `setup.cmd`) and the macOS profile for your users. The shared phrase is shown when you add a user and on 「設定」 (Settings).

If the server is behind a router, forward **UDP 500 and UDP 4500** to it. Do not forward UDP 1701. Enter the router's global IP on 「アドレス」 so that Windows can connect without extra settings.

The kernel's L2TP modules are required. On EL10, `kernel-modules-extra` must match the running kernel. On Ubuntu, use the standard kernel (`linux-image-generic`); the small cloud kernels may lack the modules. `monban_vpn_setup` checks this.

## Connecting from a device

Users need the server address, the shared phrase, their user name and their password. They also need to be able to read their e-mail without the VPN.

| | Windows 10 / 11 | macOS |
|---|---|---|
| Where | Settings › Network & internet › VPN › Add VPN | System Settings › VPN › Add VPN Configuration |
| Type | L2TP/IPsec with pre-shared key | L2TP over IPSec |
| Shared phrase | Pre-shared key | Shared Secret |
| Also | | In Options, turn on "Send all traffic over VPN connection" |

The names may differ slightly between OS versions. The downloaded script or profile fills in these settings.

1. Connect from the VPN screen of the operating system.
2. At this point the internal network cannot be reached. The internet can, so the e-mail with the code can be read on the same device. (You can also block everything.)
3. The sign-in page opens. Enter the 8-character code from the e-mail.
4. The connection is ready. Users who do not need a code are done after step 1.

The page opens by itself on devices where the script was installed. On others it appears when the user opens an `http://` page. `https://` pages cannot be redirected and show a connection error; open `http://10.99.0.1/` instead.

## The web console

| Screen | What it does |
|---|---|
| 接続状況 (Status) | Connected users, where they connect from, current speed and volume, forced disconnection |
| ユーザー (Users) | Welcome mail, department, e-mail code on or off, enable or disable, fixed IP, number of devices, last sign-in, logs per user and device |
| アドレス (Addresses) | Addresses issued by this server or by DHCP on the LAN, DNS, allowed destinations, MTU |
| アクセス制限 (Access) | Limits which IP addresses may use the VPN and the console |
| 接続履歴 (History) | Who connected, when, from where, and how much they transferred (CSV) |
| 通信量 (Traffic volume) | Upload and download per user, device and day (CSV) |
| 通信記録 (Traffic records) | Which IP addresses and protocols each user contacted through the VPN (CSV) |
| Web 記録 (Web records) | Sites recorded by the proxy (CSV) |
| ログ (Logs) | Audit log of sign-ins and administration, with tamper check (CSV) |
| 端末の設定 (Device setup) | Windows script and macOS profile |
| メール (Mail) | Mail server, sender, alert recipients, administrators, test mail |
| 設定 (Settings) | VPN name, time limits, syslog forwarding, shared phrase, backup |

### Access restrictions

Two kinds of origin can be limited on 「アクセス制限」.

- **VPN connections**: lists of allowed and denied addresses. Denials take priority and apply before the shared phrase is checked.
- **The console**: a list of allowed addresses. If it is empty, `admin_networks` in `config.toml` applies.
- **Users who may open the console over the VPN**: `*`, the default, means everyone. List user names to allow only them, or leave it empty to allow no one.

The console refuses a restriction that would shut out the address you are using. If your address changes and you can no longer open the console, run `sudo monban_vpn_ctl access-reset` on the server. This clears both restrictions.

### Addresses from DHCP

Devices get addresses on the LAN, and the server answers ARP for them. To give someone a particular address, reserve it on the DHCP server using the MAC address shown on the user's page. A DHCP server running on the same machine cannot be used.

### Traffic records

Permitted traffic through the VPN is recorded by destination address, protocol and port. This is on by default. Only the start of each flow is recorded, so it does not slow traffic down. Records are kept for 90 days unless you change this on 「設定」.

Contents are never recorded. Users are told about the recording on the sign-in page.

### Web proxy

The proxy is optional and **off by default**. When it is on, web traffic on TCP 80 and 443 cannot bypass it.

- **Record destinations**: site name, time and volume. HTTPS is not decrypted.
- **Decrypt HTTPS too**: full URLs are recorded. Each device needs a special certificate; without it, HTTPS pages do not open.

Neither mode records contents, form input, passwords, cookies or the part of a URL after `?`. Users see a notice when they connect, and their consent is recorded before traffic is allowed. Viewing the records is itself logged. Announce the recording in your rules or policies before you turn it on.

## Security

- 3DES, DH group 2 and Aggressive Mode are not accepted.
- L2TP that did not come through IPsec is blocked, as are spoofed source addresses and traffic between users.
- Five wrong passwords from one address lock that user out from there for 15 minutes. Wrong codes count too.
- A code is valid for 5 minutes, works once, and only for the connection it was issued for.
- VPN passwords are stored as NT hashes encrypted with AES-256-GCM. The key is `/etc/monban_vpn/master.key`.
- The console opens only from permitted networks and from VPN devices that have finished signing in (which you can limit to certain users or turn off). It needs a password and an e-mail code. Changing users or settings asks for the password again.
- The web pages and the proxy run as separate unprivileged users and can ask core only for specific operations.
- Audit log entries are chained, so changes and deletions can be detected. Forward them to a syslog server as well, in case someone gains root.

### Limits of this design

The shared phrase cannot differ per user. With the built-in clients, the server has to choose the phrase before it learns the user name. Individuals are told apart by their password and e-mail code.

Because everyone shares the phrase, anyone who knows it could set up a fake server and then try to crack MS-CHAPv2 passwords offline. Use long passwords, and change the phrase when someone leaves. IKEv2 with certificates is stronger but cannot be used with a shared phrase.

The parts that run as root (core, xl2tpd and pppd) are confined by dedicated SELinux or AppArmor policies to the files and programs they use. This makes it harder for a takeover to spread to the rest of the server, but it does not protect the VPN itself, because core handles user data and the firewall. Turning SELinux or AppArmor off removes this protection. Keep the server dedicated to the VPN, with no accounts for anyone but administrators.

IPv6 does not go through the VPN. If a device has IPv6, that traffic leaves directly, outside the VPN.

## Operation

```bash
sudo monban_vpn_ctl admin-set NAME EMAIL        # add an administrator or reset a password
sudo monban_vpn_ctl admin-code NAME             # sign-in code when mail is down
sudo monban_vpn_ctl access-reset                # clear the IP address restrictions
sudo monban_vpn_ctl user-add NAME EMAIL         # add a user and print what to hand over, including the shared phrase
sudo monban_vpn_ctl psk-show                    # show the shared phrase
sudo monban_vpn_ctl --help                      # all commands (help is in Japanese)
sudo journalctl -u 'monban_vpn_*' -u strongswan # service logs
sudo journalctl -k -g monban_vpn_               # blocked traffic
```

### Backup

Settings, users, logs and keys can be saved to one file encrypted with a passphrase, either on 「設定」 or with these commands. This also works for moving to another server: install the package and run `monban_vpn_setup` there first, then restore. You can move between EL10 and Ubuntu.

```bash
sudo monban_vpn_ctl backup /root/monban_vpn.backup
sudo monban_vpn_ctl restore /root/monban_vpn.backup    # disconnects connected users
```

A backup cannot be restored without its passphrase. Traffic records and web records are not included.

### Update and removal

Install the latest package with `sudo dnf install --setopt=localpkg_gpgcheck=1 ./monban_vpn-latest.el10.noarch.rpm`, or `sudo apt install ./monban-vpn-latest_all.deb` on Ubuntu. Settings, users and logs are kept. Read the [changelog](CHANGELOG.md) and make a backup first.

`sudo dnf remove monban_vpn` or `sudo apt remove monban-vpn` leaves settings, users, logs, keys and the opened firewall ports in place.

## Development

```bash
packaging/build-rpm.sh                  # build the RPM into dist/ (works anywhere with podman)
packaging/build-deb.sh                  # build the Ubuntu package into dist/ (same)
python3 -m unittest discover -s tests   # unit tests (as root with nft and squid, configs are checked too)
pip install -r tests/requirements-check.txt && mypy && ruff check   # type and static checks
```

Every function in `monban_vpn/` must have type annotations. CI fails if they are missing or do not match.

`tests/e2e/` makes real IPsec connections inside a throwaway VM, and `tests/e2e/load.py` connects 100 devices at once. They rewrite the network and firewall, so **never run them directly on your own machine**; `tests/vm/vm.sh test` builds a throwaway VM for each OS and runs them there (podman is all you need), as GitHub does on every change. [docs/security.md](docs/security.md) (Japanese) says which test checks which defence. See [docs/architecture.md](docs/architecture.md) (Japanese) for the design and [docs/HISTORY.md](docs/HISTORY.md) (Japanese and English) for the history.

Versions follow Semantic Versioning. Published packages are never replaced; fixes always get a new number.

## License

[MIT](LICENSE). Use, modify and redistribute it freely, as long as the copyright notice (© 2026 Masaru Sanuki, University of Tsukuba) is kept. There is no warranty.
