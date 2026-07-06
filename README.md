# pcap-network-forensics-analyser
A Python tool that parses raw network packet captures (.pcap files) from scratch, no external packet-parsing libraries  to extract forensic insights from traffic, including DHCP activity, DNS queries, and signs of port scanning. Built as coursework for a module.


## Features
- **Raw packet parsing** — reads and decodes the PCAP global header and individual packet frames byte-by-byte, manually unpacking Ethernet and IP headers
- **DHCP frame analysis** — identifies and analyses DHCP traffic within a capture to reveal device/network configuration events
- **DNS & search query extraction** — extracts DNS queries from traffic and identifies search-engine queries made during the capture window
- **Top domains report** — aggregates and ranks the most frequently contacted domains in a capture
- **Port scan detection** — flags likely reconnaissance activity by detecting a threshold number of distinct ports accessed from a single source within the traffic

## Tech Stack
Python 

## How it works
The tool reads a .pcap file's global header to confirm format and byte order, then iterates through each packet frame, manually unpacking Ethernet and IP layers to access payload data. From there, separate analysis passes extract DHCP events, resolve DNS/search queries, tally contacted domains into a ranked report, and scan for port-access patterns.
Flagging any source IP that touches more than a set threshold of distinct ports as a potential scan.
