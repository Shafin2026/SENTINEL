# Network defense investigation

**Scope:** Authorized virtual lab · December 13, 2026 CST / December 14 UTC

## Executive summary

A controlled experiment evaluated host-based firewall enforcement on an Ubuntu server at `192.168.64.2` from a macOS client at `192.168.64.1`. Five TCP ports were tested. UFW reduced the observed open ports from three to two, blocked external access to the simulated internal service, and preserved SSH and the permitted HTTP service.

## Finding SENTINEL-001 — Plaintext HTTP

**Status:** Open; TLS not implemented. The baseline 11-packet capture shows a successful TCP handshake, an HTTP GET, and a 200 response. Follow TCP Stream exposed readable application headers and the test HTML. No sensitive information was transmitted in the lab. In a real environment, plaintext could expose confidential data to an observer. Recommended remediation: TLS and appropriate service authentication. Risk depends on actual data and network exposure.

## Finding SENTINEL-002 — Unnecessary internal service exposure

**Status:** Mitigated from the tested client. Port 9090 was open before the firewall and filtered afterward. The same test client could still access port 8080. Two curl tests of 9090 timed out. UFW was set to default-deny incoming, allow outgoing, allow SSH from the MacBook, allow 8080 and explicitly deny/log 9090. Nmap's five tested port states matched policy expectations. This does not establish a network-wide security guarantee.

| Port | Before | After |
|---|---|---|
| 22 | open | open |
| 80 | closed | filtered |
| 443 | closed | filtered |
| 8080 | open | open |
| 9090 | open | filtered |

## Packet and log evidence

The post-firewall export contains 58 packet records, 55 SYN-without-ACK records (including retries), and 44 flagged retransmissions. Six records target port 9090: two initial attempts and four retransmissions; no response appears in the saved capture. The port 8080 trace includes a completed three-way handshake and Nmap's reset. The firewall journal contains 41 BLOCK and 20 AUDIT records. BLOCK destinations: 80 (7), 443 (6), 9090 (28). AUDIT events are not additional confirmed blocks. Ten AUDIT records concern another port; they are retained as context, not classified as attacks.

At a two-second tolerance, the post-firewall capture yields 13 ambiguous candidate associations and 28 unmatched BLOCK entries. No one-to-one candidate was found. The later port 9090 curl tests were logged after the scan capture ended. Source/destination tuple and timestamp proximity support correlation but cannot uniquely establish packet identity when retransmissions share a tuple.

## Troubleshooting and next steps

The initial macOS Nmap executable was incompatible with the CPU; a Homebrew installation resolved it. Closing SSH terminal windows interrupted foreground services, so systemd units were installed. Nmap host discovery failed after filtering was enabled; `-Pn` permitted a direct scan of the known lab host. UFW per-rule logging and medium logging helped collect additional evidence. Next steps: TLS, a dedicated isolated lab network, SSH key authentication, more controlled captures, and a precise capture/log timing experiment.

## Evidence handling

Public-oriented log copies redact MAC addresses and local personal paths. Original PCAPNGs are retained locally; only reviewed evidence should be published. No incident or malicious actor is alleged: all traffic was generated in a controlled test.
