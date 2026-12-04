# IoT Edge IDS

Machine Learning-Based Cyber Attack Detection
for Smart Home IoT Devices.

## Overview

A bachelor's research project focused on
resource-efficient network intrusion detection
on constrained edge hardware.

Target platform: Orange Pi Zero 3 (1 GB RAM).

Current version: Offline research prototype v0.1.

## Architecture

    Network Traffic (PCAP)
              |
        Packet Reader
              |
       Flow Aggregator
              |
      Feature Extraction
              |
       Decision Tree
              |
      Detection Report

## Technology Stack

| Component | Technology |
|---|---|
| Edge hardware | Orange Pi Zero 3 |
| Operating system | Debian 12 |
| Programming language | Python 3.11 |
| Packet capture | tcpdump / libpcap |
| Packet parsing | dpkt |
| Machine learning | Scikit-learn |
| Edge inference | Pure Python |
| Model format | JSON |
| Dataset | CICIoT2023 |

## Implemented Features

- PCAP packet metadata extraction
- Bidirectional flow aggregation
- Automated dataset preparation
- Machine learning model training
- Lightweight Decision Tree inference
- ARM64 deployment
- Offline traffic analysis
- HTML detection reports
- Model integrity and feature leakage audit

## Preliminary Resource Evaluation

Orange Pi Zero 3, batch size = 1,
84,702 verification records.

| Metric | Standard | Lightweight |
|---|---:|---:|
| Peak RSS | 104.28 MiB | 11.48 MiB |
| Model size | 11,031 B | 4,663 B |
| Initialization | 2.568 s | 0.010 s |
| Mean inference | 764.314 us | 38.791 us |
| Throughput | 1,225 records/s | 11,848 records/s |

Prediction agreement: 100%.

These results are based on single benchmark runs.

## Running the Offline Prototype

    python -m src.detection.offline_mvp \
        --model models/pilot_decision_tree.json \
        --capture "Benign Traffic" data/raw/demo/benign.pcap \
        --capture "DoS UDP Flood" data/raw/demo/attack.pcap \
        --output data/processed/mvp

The trained model and input captures must be
prepared separately.

Results are generated as HTML and JSON reports.

## Research Limitations

- The initial classifier is a pilot model.
- Dataset-specific shortcut learning was identified.
- Capture-level labels may contain label noise.
- Capture independence has not been established.
- External validation remains pending.
- Continuous live traffic monitoring is not implemented.

Pilot classification results must not be interpreted
as real-world detection performance.

## Roadmap

- [x] Hardware preparation
- [x] Packet capture and parsing
- [x] Flow aggregation
- [x] Pilot dataset preparation
- [x] Decision Tree training
- [x] Lightweight edge inference
- [x] Preliminary resource benchmarking
- [x] Offline IDS prototype
- [ ] Improved dataset preparation
- [ ] Behavioral feature extraction
- [ ] ML model comparison
- [ ] External validation
- [ ] Device-aware detection
- [ ] Unseen attack detection
- [ ] Live monitoring
- [ ] Final experimental evaluation

## Documentation

- [Project context](docs/PROJECT_CONTEXT.md)
- [Experimental results](docs/experiments/)

## Project Status

Under development as a bachelor's diploma project.
