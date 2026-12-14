# Lab setup and reproduction

Run only on an authorized VM. Keep the UTM console available when modifying firewall rules. The original VM used Ubuntu Server ARM64, 4 GiB RAM, two CPU cores, a 25 GiB disk, and UTM shared networking. IP addresses may differ on a new machine. Verify them before using these commands. The examples are for the original lab; never scan unrelated addresses.

## Ubuntu console

```bash
sudo apt update
sudo apt install ufw tcpdump curl python3 openssh-server
ip -br addr
mkdir -p ~/sentinel-lab/{public,internal}
printf '<h1>SENTINEL Security Lab</h1>\n' > ~/sentinel-lab/public/index.html
printf '<h1>Internal test resource</h1>\n' > ~/sentinel-lab/internal/index.html
```

The original services used systemd to avoid dependency on SSH sessions. For each unit in `/etc/systemd/system/`, set User=analyst, WorkingDirectory to the corresponding lab directory, and ExecStart to `/usr/bin/python3 -m http.server PORT --bind 192.168.64.2`. Use After=network-online.target, Wants=network-online.target, Restart=on-failure, and WantedBy=multi-user.target. Example unit files are in `firewall/`. Enable with `sudo systemctl daemon-reload` and `sudo systemctl enable --now sentinel-public sentinel-internal`. Confirm with `systemctl status sentinel-public sentinel-internal --no-pager`.

## macOS evidence collection

Find the interface: `route -n get 192.168.64.2`. Use Wireshark on the returned interface (bridge100 in this lab). Baseline capture filter: `host 192.168.64.2 and tcp port 8080`. Generate a test request with `curl http://192.168.64.2:8080/`. Stop and save the capture. For port tests use `host 192.168.64.2 and tcp and not port 22`; save the capture before and after separately. Keep captures free of unrelated traffic.

```bash
nmap -sT -p 22,80,443,8080,9090 192.168.64.2 -oN before.txt
```

## UFW policy (Ubuntu console)

Check existing rules first. Apply only in this disposable VM, not an existing production system. Preserve console access.

```bash
sudo ufw status verbose
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.64.1 to any port 22 proto tcp
sudo ufw allow 8080/tcp
sudo ufw deny log 9090/tcp
sudo ufw logging medium
sudo ufw enable
sudo ufw status verbose
```

## macOS verification

```bash
nmap -Pn -sT -p 22,80,443,8080,9090 192.168.64.2 -oN after.txt
curl --max-time 5 http://192.168.64.2:8080/
curl --max-time 5 http://192.168.64.2:9090/
```

Expected: 22 and 8080 open, 80/443/9090 filtered, 8080 returns content, 9090 times out. Use `tcp.port == 9090` as a Wireshark display filter. The absence of replies alone is not definitive proof of firewall action, so confirm UFW BLOCK records on Ubuntu.

```bash
sudo journalctl -k -b -o short-iso --no-pager | grep UFW | grep SRC=192.168.64.1 | grep DST=192.168.64.2 > ~/sentinel_firewall.log
sudo ufw status verbose > ~/sentinel_firewall_policy.txt
```

Transfer files over SCP. Normalize timestamps to UTC for analysis. Keep the original captures and logs private until reviewed. Run `scripts/export_packets.sh` on macOS from the project directory to create CSVs from the local captures. The script intentionally excludes SSH and unrelated IPv4 endpoints.
