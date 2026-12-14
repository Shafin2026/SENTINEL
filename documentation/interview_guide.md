# Interview guide

## 60-second project explanation

I built an authorized network-defense lab with an Ubuntu VM on macOS. I captured normal HTTP traffic in Wireshark, examined the TCP handshake and plaintext stream, then used Nmap to establish a five-port exposure baseline. I implemented UFW's default-deny inbound policy, preserved authorized SSH and HTTP access, and blocked a simulated internal application on port 9090. I verified the change using Nmap, curl, packet captures and firewall logs. I also built a Python/Streamlit evidence dashboard with AI assistance to analyze and compare the collected data. Three observed open ports became two, and all five tested port states matched my intended policy.

## Technical questions

**What is a three-way handshake?** SYN initiates a TCP connection; SYN-ACK acknowledges it and provides the server's sequence information; ACK completes the handshake.

**Why were some packets red?** Wireshark's coloring rules highlight resets. Closed ports returned RST-ACK; Nmap also reset completed test connections. Red is not inherently malicious.

**How do you distinguish a closed from a filtered port?** A closed TCP port normally responds with a reset; a filtered port has no definitive response or reports filtering. The firewall journal corroborated packet drops.

**Why use `-Pn`?** Default host discovery received no useful reply after the firewall change. It skips discovery for the known authorized host, not the firewall itself.

**Why use systemd?** Foreground HTTP processes were tied to SSH sessions. Persistent systemd services decoupled service lifetime from terminal sessions and enabled automatic startup.

**How did you validate the firewall?** I compared Nmap reports, checked that the authorized website responded and the restricted service timed out, observed SYN retries, and collected UFW BLOCK entries.

**Why aren't 41 BLOCK records 41 attacks?** They are packet log entries; repeated probes and retransmissions can belong to one connection. The traffic is controlled lab activity.

**How does event correlation work?** Match source and destination IPs, source and destination ports, protocol, and time proximity. Several retransmissions can share a tuple. Later logs may lack a matching capture; ambiguous and unmatched records are reported separately.

**Does UFW fix HTTP plaintext?** No. UFW controls network access, whereas TLS protects confidentiality and integrity of data in transit. TLS is an outstanding finding.

**Is this network segmentation?** It is host-based service exposure control on a shared virtual network, not a separate routed subnet or VLAN architecture.

**What's next?** Add TLS, SSH key authentication, a more isolated network, and tighter synchronized capture/log testing.

## Résumé wording

- Implemented and tested a UFW firewall in a virtualized Ubuntu network-defense lab, reducing observed open ports from three to two across five tested TCP ports while preserving authorized access.
- Investigated TCP handshakes, retransmissions and plaintext HTTP using Wireshark; corroborated firewall enforcement with Nmap, curl and UFW journal evidence.
- Developed an offline Python/Streamlit security evidence dashboard with AI assistance, including packet analysis, port-state comparisons and time-aware candidate correlation.
