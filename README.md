# ZLMK Tunnel

## Quick setup

Run once as root on the Iran server. Both machines need Linux amd64 or arm64, systemd (Ubuntu 22.04+ or Debian 12+), and direct IPv4 connectivity. Quick setup installs a persistent service on **both** machines. Use only servers you administer.

```bash
curl -fL https://raw.githubusercontent.com/zulaclash4260-dot/tunnel/7513d5d0e1774e2e987df9ff3c67eb53fa352a97/zlmk.sh -o /root/zlmk.sh && bash /root/zlmk.sh
```

1. Choose **1) Iran**.
2. Enter the **foreign server's IPv4 address**. Installation starts immediately.

SSH may ask for the peer host key confirmation or root password. Verify the fingerprint before accepting. A configured root SSH key avoids password entry. The installer uses port 22, transfers the bundled application and pairing data over SSH, and reads the connecting address from SSH_CONNECTION. It never copies your SSH key. The foreign server connects back to Iran on TCP 8445. If starting on the foreign machine instead, choose **2) Foreign** and enter Iran's IP. In that case Iran connects to the foreign machine on TCP 8445.

| Setting | Default |
|---|---|
| Iran relay on all interfaces | 30666 TCP and UDP |
| Foreign service | 127.0.0.1:36056 TCP and UDP |
| Tunnel | TLS, TCP 8445 on the first machine |
| Local status API | First available loopback port between 9090 and 9189 |

Restrict the Iran relay to authorized clients and TCP 8445 to the peer in your firewall. The installer does not change firewall rules. The target application must already listen on the foreign server. The automatic round trip checks the tunnel independently of that application.

## Optional settings

Override ports before a fresh install if needed.

```bash
ZLMK_SSH_PORT=22 ZLMK_CARRIER=8445 ZLMK_PORTS='30666=36056/both' bash /root/zlmk.sh
```

Mappings use Iran port=foreign port with /tcp, /udp or /both. Separate multiple mappings with commas. For independent installation without SSH, choose **3) Manual** on both machines. Set up the listener first, then transfer the private pairing code to the connecting machine. Keep pairing codes and /etc/zlmk-link private.

## Management

The current installer creates a dedicated non-login account and service named `zlmk-link`. It keeps older `zlmk-tunnel` installations untouched. Check that older services do not occupy the requested relay or tunnel ports. The service account remains after removal.

Run `zlmk-link` as root. Available commands are `test`, `status`, `logs`, `restart`, `stop`, `start`, `code` and `remove`. Run `zlmk-link test` on Iran for a tunnel round trip. Management and removal affect only the current host. Existing installs are never overwritten. If SSH fails, check both machines for partial installation before retrying.

## Verification and builds

Run `bash zlmk.sh selftest` without root for five local TCP and UDP checks. On Linux amd64, `python3 test_setup.py` tests both quick setup paths with simulated SSH and systemd and real local tunnel processes. Rebuild the portable installer with `python3 build-installer.py` using Go 1.23+ and Python 3. No Go installation is needed on either server.
