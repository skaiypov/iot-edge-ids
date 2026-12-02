# Initial Network Traffic Capture Test

## Date

2026-12-02

## Objective

Verify the ability of Orange Pi Zero 3 to capture
and store controlled network traffic.

## Test Environment

- Orange Pi Zero 3, 1 GB RAM
- Debian 12, ARM64
- Windows laptop as a traffic source
- Wi-Fi network
- Python HTTP server
- tcpdump 4.99.3
- libpcap 1.10.3
- Snapshot length: 128 bytes

## Results

| Metric | Value |
|---|---:|
| Captured packets | 10 |
| Packets received by filter | 10 |
| Kernel-dropped packets | 0 |
| PCAP file size | 970 bytes |
| HTTP response status | 200 OK |
| Observed flow duration | 28.407 ms |

## Conclusion

The initial test confirms that the target hardware
can capture and store its incoming and outgoing
network traffic.

## Limitations

- Only one benign HTTP connection was tested.
- Network-wide passive monitoring was not tested.
- Attack detection has not been implemented.
- Sustained traffic performance has not been measured.
- Packet capture was limited to 128 bytes per packet.
