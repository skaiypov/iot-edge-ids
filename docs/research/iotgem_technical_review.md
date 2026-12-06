# IoTGeM technical review for V4

Date: 2026-12-06

Status: targeted static source review; not an experimental reproduction.

Reference: Kahraman Kostas, Mike Just, and Michael A. Lones, *IoTGeM: Generalisable Models for Behaviour-Based IoT Attack Detection*, https://arxiv.org/abs/2401.01343. Repository: https://github.com/kahramankostas/IoTGeM. Reviewed commit: `e7394ae106bfc64f4afb1507aafafc60d62bac20`. Evidence: exported code and Markdown from 23 notebooks, README, LICENSE and featurelist.md (12,954 lines). Line references below refer to `v4_iotgem_source_audit.txt`, not to notebook JSON line numbers.

## Relevant methodology

IoTGeM combines individual packet features, packet-count sliding windows, expanding statistics and external-feedback feature selection. It evaluates individual attack-specific models under within-session, cross-session and cross-dataset conditions. Its README describes a feature voting rule based on positive Cohen's kappa: a cross-dataset vote plus at least one other vote. A subsequent genetic algorithm evaluates feature masks using macro F1 on a development validation dataset. RandomizedSearchCV with PredefinedSplit is used for hyperparameter selection. These methods motivate V4 experiments but are not a directly comparable benchmark for a binary five-second flow-window IDS.

## Findings and V4 decisions

| ID | Source observation | V4 response |
|---|---|---|
| R01 | Rolling mean/std fill early missing values using the first complete future window (lines 2307–2342). Short groups are assigned zero for all sliding statistics (2459–2478). | Causal partial windows, explicit support counts and defined missing values; prefix-invariance tests. |
| R02 | History is grouped by directional Wireshark source/destination pair, not a bidirectional transport five-tuple (2390–2414, 2459–2488). | Compare transport-flow history with directional endpoint/device history, rather than equating their semantics. |
| R03 | Timestamp statistics are calculated from elapsed time since the first group packet; `ts_diff` is a difference of elapsed values (2463–2470). | Use explicit inter-arrival intervals, integer timestamp units, session resets and auditable handling of timestamp anomalies. |
| R04 | Address and port diversity are cumulative from capture start (2229–2288). Expanding history has no expiry in the reviewed window loop. | Compare bounded time horizons with session-limited expanding history; assess capture-age shortcuts. |
| R05 | Single-flag/cumulative-flag ratios differ from cumulative flag counts divided by all observed flag occurrences (2494–2520). | Specify denominators for every ratio, distinguish flag events from packet counts and test zero denominators. |
| R06 | The packet extractor reads `j.len` with a zero fallback, uses several different payload extraction branches and appends labels positionally (1648–1652, 2039–2054, 2177–2196). | Define original frame length, captured length, IP length and transport payload separately. Verify frame IDs and label cardinality; exclude unsupported measurements or record missingness. |
| R07 | Dataset-specific label rules are used, including inverse filters for normal packets (729–776); some nested flow-label conditions have incomplete branches (39–55). | Keep labels separate from features. Use authoritative scenario-specific evidence; preserve unknown/ambiguous labels and validate coverage and alignment. |
| R08 | Feature selection uses external feedback and kappa voting (6103–6154, 12685–12711). The exported window reduction notebook has a restricted nine-feature candidate list in one cell (5840). | Use development-only grouped and cross-domain ablations; do not assume the exported notebook alone regenerates every published feature list. |
| R09 | GA initializes 200 masks, retains 120 parents, uses 0.005 mutation probability and 25 generations. Crossover and mutation modify shared arrays; saved best masks may be mutated after scoring. The STD column logs the mean again; the selected generation maximizes population mean rather than best individual fitness (6233–6345). | Start with deterministic feature-family ablations and bounded search; if GA is justified, implement copy-safe masks, explicit seeds, best-mask/score consistency and tests. |
| R10 | Shuffled row-level KFold operates on precomputed features (11548–11569). Separate session and dataset evaluation paths also exist (11767–11777, 11817–11848). | Row-level CV is diagnostic only. Split by capture/session/device or independent domain before feature engineering; prevent overlapping history and packet duplication across partitions. |
| R11 | HPO uses explicit development validation paths and PredefinedSplit, with macro F1 (8996–9053). | Retain explicit development splits; optimize performance under an FPR constraint, not aggregate F1 alone. |
| R12 | Some evaluation functions compute ROC AUC using predicted class labels and independently encode categorical targets (3536–3548, 3569–3582). | Compute ROC/PR curves from continuous scores; use fixed binary mapping; preserve undefined metrics rather than silently converting errors to zero. |
| R13 | Packet extraction uses Scapy rdpcap, editcap chunks and CSV merging (1580–1613, 1623–1649). | Use a streaming reader with bounded memory, preserve original frame identities and order, and test classic PCAP/PCAPNG parity. |

## Causality demonstration

For a two-packet window, the reviewed rolling-mean implementation produces first-row means of 15 and 105 for sequences [10, 20] and [10, 200], respectively. A causal partial-window mean produces 10 in both cases. This was reproduced using Pandas on synthetic inputs. It establishes a source-level look-ahead issue, not the magnitude of its effect on published results.

## Proposed V4 experiment design

- Retain B23 on five-second bidirectional flow windows as the comparison baseline. Recompute baseline and candidate features on identical eligible rows for controlled comparisons; frozen V3 results remain historical evidence.
- Add packet-count histories (candidate sizes 2, 6, 9), bounded time histories (candidate horizons 1, 5, 15, 60, 300 seconds) and endpoint/device-level diversity in separate feature families. Treat history scope and output unit as independent experimental choices.
- Exclude direct identifiers, raw absolute timestamps, capture IDs and labels from model inputs. Use identifiers only for grouping, provenance and ground truth. Audit indirect shortcuts including lengths, port classes and cumulative counters.
- Preserve raw captures. Quarantine Canary Camera from the primary UNSW experiments because capinfos reports a truncated packet. UNSW is a presumed-benign source, not verified attack-free ground truth.
- Reserve independent development, calibration and final test groups. Optimize features and models only on development groups. Freeze thresholds using calibration groups before final testing. Audit per-domain and per-device false positives, per-scenario attack recall, alert rates and detection latency; the initial FPR target is 1%, with 5% and 10% sensitivity analyses.
- Use the existing supervised models first; consider attack-specific, anomaly and hybrid variants after controlled baseline experiments. Edge resource optimization is deferred until quality is established.

## Remaining limitations

The supplied export omits notebook outputs and does not contain all underlying input datasets, prepared feature tables, label rule CSVs or execution provenance. The review is static and targeted; the full experimental pipeline was not executed, and published scores or complete split independence have not been independently reproduced. The repository license is MIT (lines 12553–12573); preserve required notices if substantial source code is reused. V4 should implement its own documented and tested feature calculations. Proposed feature horizons, FPR target and split design remain subject to protocol approval before training.
