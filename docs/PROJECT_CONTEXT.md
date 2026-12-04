# IoT Edge IDS — Project Context

## Diploma Topic

Development of a Machine Learning-Based System for
Detecting Cyber Attacks on Smart Home IoT Devices.

## Research Directions

- Resource-efficient intrusion detection
- Device-aware intrusion detection
- Detection of previously unseen attack types

## Hardware

Edge:
- Orange Pi Zero 3
- ARM Cortex-A53, 4 cores
- 1 GB RAM
- Debian 12 ARM64
- Python 3.11.2

Training:
- Intel Core i3-1220P
- 16 GB RAM
- Ubuntu 26.04 LTS
- Python 3.11.18
- Dedicated 78.1 GiB dataset partition

## Implemented Components

- Network packet capture using tcpdump
- PCAP parsing using dpkt
- Bidirectional flow aggregation
- Automated dataset builder
- Exploratory data analysis

## Dataset

- CICIoT2023
- 9 source PCAP files
- 450000 sampled packets
- 437212 processed packets
- 12788 skipped packets
- 212210 flow records
- 25163 benign records
- 187047 attack-labeled records
- 15 candidate ML features
- 5-second aggregation window

## Preliminary Edge Measurements

Packet Reader:
- Peak RSS: 15.37 MiB
- Execution time: 0.53 seconds

Flow Aggregator:
- Peak RSS: 11.51 MiB
- Execution time: 0.32 seconds

Measurements were obtained using a 10-packet PCAP.
They are functional tests, not throughput benchmarks.

## Known Limitations

- Capture-scenario labels may introduce label noise.
- Significant class imbalance.
- 188650 repeated feature rows.
- 79 feature vectors have conflicting labels.
- Initial packet sampling is not representative
  of complete capture sessions.
- Flow table overflow observed at 4096 entries.
- Maximum observed flows per window: 27904.
- Only Ethernet IPv4 TCP/UDP traffic is supported.
- Live network-wide monitoring is not implemented.
- Capture independence has not been established.

## Next Steps

1. Train a pilot Decision Tree classifier.
2. Deploy and verify inference on Orange Pi.
3. Improve dataset sampling and feature extraction.
4. Compare lightweight ML models.
5. Implement continuous traffic processing.
6. Evaluate device-aware detection.
7. Evaluate unseen attack detection.
8. Implement dashboard and event logging.
9. Conduct final experimental evaluation.

## Methodological Principles

- Avoid random row-level dataset splitting.
- Exclude identifiers from ML features.
- Use consistent training and inference features.
- Record hardware and software configurations.
- Report actual experimental results and limitations.

## Pilot Model Audit — 2026-12-04

- Pilot Decision Tree accuracy: 99.8985%.
- Train/test feature overlap: 64.0493%.
- UDP Flood test feature overlap: 99.9477%.
- TCP Flood test feature overlap: 0.0242%.
- Maximum packet size importance: 92.03%.
- Maximum packet size-only accuracy: 99.7544%.
- F1-score without maximum packet size: 79.9910%.
- FPR without all packet size features: 43.4564%.

The audit identified a substantial risk of
dataset-specific shortcut learning.

No direct target leakage has been identified.
Capture independence and external generalization
remain unverified.

The pilot test set is now considered diagnostic
and must not serve as the final untouched test set.

## Revised Research Priorities

1. Improve temporal dataset sampling.
2. Investigate packet size distributions.
3. Introduce contextual traffic features.
4. Establish independent evaluation splits.
5. Compare lightweight ML models.
6. Evaluate previously unseen attacks.
7. Perform external validation where feasible.

## Preliminary Edge Benchmark

Orange Pi Zero 3, 84702 verification records:

Standard inference, batch size 1:
- Peak RSS: 106780 KiB
- Mean inference: 764.314 us
- Throughput: 1224.88 records/s

Lightweight inference, batch size 1:
- Peak RSS: 11756 KiB
- Mean inference: 38.791 us
- Throughput: 11847.84 records/s

Standard inference, batch size 256:
- Peak RSS: 107704 KiB
- Mean inference: 11.065 us
- Throughput: 19459.81 records/s

Lightweight inference, batch size 256:
- Peak RSS: 12596 KiB
- Mean inference: 34.454 us
- Throughput: 13937.24 records/s

All four configurations produced identical predictions.
Results are based on single benchmark runs.
