# V4 research protocol: generalizable smart-home network IDS

Date: 2026-12-06  
Revision: 0.1 (prospective protocol; pending dataset, threat-model and feature-schema freeze)  
Project: Development of a Machine Learning-Based System for Detecting Cyber Attacks on Smart Home IoT Devices  
Parent research revision: `97eae7c` (`research-v4`)

## 1. Objective and scope

Develop and evaluate a network intrusion detection system that detects malicious IoT traffic in previously unseen network conditions while controlling false positives. Prioritize generalization and detection quality on the research laptop before edge compression and deployment optimization (V5). V4 is a passive network IDS, not a guarantee against every cyberattack. Attacks without observable network evidence, encrypted application semantics, and unavailable observation points are limitations. The initial comparable scope is Ethernet/IPv4 TCP/UDP traffic; extension to other protocols must be explicitly specified and evaluated separately rather than silently changing baseline coverage.

The primary outcome unit is a completed five-second bidirectional transport-flow window. Packet-level or device-level classifiers are separate candidate tracks; compare them at a common alert/event level or a predeclared common prediction unit, not by equating packet F1 with flow-window F1. A decision cannot use packets arriving after its declared decision time. No active blocking or execution of real malware is required.

## 2. Prior evidence and research questions

V1/V2 established a functional baseline but revealed severe external generalization limitations. V3 added diverse training traffic yet demonstrated a recall/false-positive tradeoff on development validation: the class-balanced Random Forest reached 97.84% IoT-23 recall with 24.46% FPR at its default decision rule; at a 1% per-domain validation FPR constraint its IoT-23 recall fell to zero. These are exploratory results, not independent final estimates. See `docs/experiments/v3_threshold_audit.json`. Preserve V1–V3 code and reports as historical baselines.

| ID | Hypothesis | Controlled comparison |
|---|---|---|
| H1 | Diverse benign traffic improves generalization to unseen devices. | B23 with versus without eligible UNSW development traffic. |
| H2 | Causal behavioral history improves cross-domain detection. | B23 versus B23 plus history families on common eligible rows. |
| H3 | Packet-count histories can reduce detection latency. | Packet-level track versus five-second windows, using common event definitions. |
| H4 | Development-only cross-domain feature selection improves robustness. | Full candidate schema versus selected families. |
| H5 | Device-aware context can reduce false positives. | Global versus device-aware scores with unseen-device fallback. |
| H6 | Anomaly or hybrid detection can improve recall on held-out attack families. | Supervised versus anomaly/hybrid tracks, calibrated to the same alert budget. |
| H7 | Controlled virtual-home variation reveals sensitivity to topology and benign workloads. | Fixed model across independent lab scenarios and configurations. |

Negative findings are valid outcomes. Hypotheses are not claims of achieved improvement.

## 3. Data sources and role boundaries

- CICIoT2023: existing benign and attack captures; verify scenario-specific labels and independent capture groups. Existing V2/V3 evaluated data remain development evidence, not a new blind external test.
- IoT-23: development captures from V3, including previously inspected external scenario 6; preserve reserved final scenarios 9, 36, 48 without feature/performance inspection for model selection. Development training includes benign Hue/Echo/Somfy and malware scenarios 1, 3, 8, 20, 33, 34; scenarios 21 and 42 have already been used for validation. Rebuild V4 data from continuous eligible intervals rather than sparsely sampled packets. Confirm assignments from the committed split manifest, and verify sample/hash relationships before use. Reserve scenarios are not automatically assigned to calibration or testing; duplicate malware instances (including pairs 7/36 and 17/33) must not cross roles where sample independence is required.
- UNSW-IoTraffic: presumed-benign device-specific captures from one laboratory. CRC verification of the extracted files does not prove that every packet is valid or benign. Quarantine Canary Camera from primary evaluation pending a separate documented recovery audit. Investigate timestamps, truncation, shared frames and device/session boundaries before assigning eligible captures. Reserve independent device groups for development, calibration and final benign evaluation. Do not interpret a benign-only dataset as evidence of attack recall or balanced accuracy.
- Virtual Smart Home Lab: isolated local environments with varied device behaviors, topology, workload, seeds and sessions. Record scenario ground truth independently of model outputs. Separate benign and labeled attack events without real malware or traffic directed at third-party networks. Reserve entire lab configurations/runs for final testing. Synthetic evidence complements, but does not replace, real-world evidence.

No additional large public dataset is required for the initial V4 pipeline. A new source may be added if a documented gap justifies it; if used for tuning, it cannot subsequently be described as unseen.

## 4. Data quality and provenance gate

Keep raw captures immutable. Maintain a machine-readable manifest with source/version, relative file path, SHA-256, format, link type, frame count, timestamp range/precision, capture completeness, truncation counts, scenario/device/sample group, label provenance, split role, and exclusion reasons. Preserve source frame indices when filtering/reordering. A transformed capture has its own checksum and a reference to its source.

- Measure timestamp anomalies before any correction; distinguish timestamp inversions, implausible dates and actual idle intervals. Do not invent replacement timestamps. Define admissible time ranges, quarantine rules and deterministic tie ordering before model fitting. Offline chronological reconstruction is not equivalent to online arrival order; document and evaluate the distinction.
- Distinguish original frame length, captured length, IP length and transport payload length. Missing or truncated fields must not silently become valid zero-length measurements.
- Validate label alignment and coverage. Maintain benign, attack and unknown/ambiguous states. Do not infer benign merely because an attack rule did not match unless scenario evidence supports that inference. Define mixed-label window aggregation in the feature/label schema; report excluded unknowns and coverage by source.
- Detect identical or overlapping capture content across candidate roles. Group dependent devices, captures, sessions, overlapping windows and repeated malware samples as appropriate. Shared broadcast/multicast frames may invalidate a naive device-only split; do not claim independence until checked.
- Record unsupported protocols and malformed records. No silent dropping or skipping errors. Do not discard difficult cases based on model predictions.

Metadata-only quality auditing of candidate final captures is allowed to determine eligibility, with rules applied uniformly; final label/feature distribution exploration and performance feedback are not allowed for model selection. Report every exclusion and the resulting scope.

## 5. Split and information boundaries

Use three disjoint roles:

1. **Development:** fitting, grouped validation, feature selection, model family selection and hyperparameter search. Use capture/session/device/sample grouping and leave-one-domain-out diagnostics where feasible. Fit scalers, imputers, encoders, sampling and any learned preprocessing only on the fitting portion of each development fold. Random row splits are diagnostic only and never primary evidence of transfer.
2. **Calibration:** freeze model and feature configuration before accessing calibration scores. Choose score thresholds using only these separate groups, under the rule in section 8. No tuning of model weights, features or hyperparameters in response to calibration outcomes. A failed calibration is reported; redesign requires a fresh independent calibration plan or an explicitly exploratory phase, not reuse disguised as independent evidence.
3. **Final test:** reserve whole independent captures/devices/scenarios/lab runs as applicable. Evaluate only after protocol, data manifest, model selection, thresholds and alert policy are frozen. Evaluate the predeclared candidate(s) and baseline once; do not choose a winner based on final test results and claim it was selected independently. Later redesign requires a new untouched test set or explicit disclosure of exploratory reuse.

The exact calibration/final UNSW assignments and eligible attack calibration groups remain open until the dataset plan is frozen. V3 validation groups have already influenced design and must not become V4 independent calibration or final test groups. All previously used groups are marked in the manifest. When available independent groups are insufficient, narrow the claim or collect additional independent lab runs rather than randomly splitting dependent windows.

Use an explicit development seed registry (initial seed 42; optional robustness seeds 7 and 2026). Group assignment manifests, not random seeds alone, are the authoritative split record. Reset state at independent capture/session boundaries and never carry training history into another split. Use only causal warm-up inside a role, with warm-up exclusion rules fixed in advance. If a chronological split within a capture is unavoidable, document dependency, purge overlapping history and use a separate truly independent test for external claims.

## 6. Feature and implementation contract

The historical B23 feature set is the reference. Recompute it and candidate families on identical eligible rows for controlled comparisons. Keep original V3 artifacts unchanged; report any semantics or coverage differences between historical and recomputed B23.

| Family | Candidate scope |
|---|---|
| B | B23 five-second flow baseline |
| P | Packet-count rolling statistics: 2, 6, 9 packets |
| T | Bounded causal history: 1, 5, 15, 60, 300 seconds |
| E | Endpoint-pair statistics and peer/port diversity |
| D | Device-level activity, direction and diversity |
| X | Session-limited expanding statistics (experimental) |
| L | Payload/header-derived features and length statistics (experimental; audit truncation and shortcut risk) |

Exact definitions, units, keys, denominators, missingness, history reset/expiry and emission time belong in `v4_feature_schema.md`. Window values are candidates, not selected hyperparameters. Device identity is for grouping, not a direct feature. Raw addresses, absolute timestamps, capture/file IDs, labels, row indices and raw port numbers are excluded from the primary model input. Protocol categories, port classes, length features and cumulative counts require shortcut audits; compare size-removed and history-removed variants. Do not assume these features are inherently invariant.

Read classic PCAP and PCAPNG in bounded-memory streams. Validate against independent metadata tools and synthetic fixtures. Required tests include parser parity, malformed/truncated input, timestamp ties and inversions, chunk-boundary invariance, session resets, no label/identity leakage, and prefix invariance (future input cannot change already emitted features). Compare offline replay and live-style incremental processing. Never execute untrusted dataset scripts or deserialize third-party models merely to inspect them.

## 7. Controlled experiment sequence

| ID | Experiment |
|---|---|
| E00 | Reproduce eligible B23 baseline and validate reader/labels on development data. |
| E01 | B23, same development groups and evaluation rows, existing supervised algorithms. |
| E02 | B23 plus diverse benign development training (UNSW); same evaluation groups as E01. |
| E03 | B23 plus causal history families, with E01 training sources. |
| E04 | Causal history plus UNSW; compare E01–E04 as a two-factor design. |
| E05 | Cross-domain stability and feature-family ablations, including size/identity shortcut diagnostics; independent development lab runs. |
| E06 | Bounded hyperparameter search of surviving supervised candidates. |
| E07 | Device-aware detection and fallback on previously unseen devices. |
| E08 | Optional attack-specific, anomaly and hybrid detection; compare under identical false-positive constraints. |
| E09 | Freeze selected model(s), calibrate scores/thresholds, and conduct predeclared independent final evaluation. |

Start with Decision Tree, Logistic Regression, Random Forest and LightGBM. Additional algorithms are justified by a documented development performance gap, not by model complexity. Use identical development splits, feature availability and search budgets for meaningful model comparisons. Before HPO, record parameter ranges, maximum trials, seeds, metric and tie-break policy; an initial proposed budget is 20 trials per retained family, revised only prospectively if necessary. Do not launch a large GA or neural search before establishing the controlled baseline. Record wall time, memory and model size descriptively. Final compression and hardware-specific optimization are V5 tasks.

## 8. Primary metric, thresholds and decision rules

Define attack as positive. Recall = TP/(TP+FN); FPR = FP/(FP+TN); balanced accuracy = (Recall + 1 - FPR)/2 where both classes exist. Undefined class-specific metrics remain NA. Use continuous scores for ROC/PR curves; weighted model scores are not automatically calibrated probabilities.

Primary development objective: maximize macro attack-scenario recall at a target empirical FPR of at most 1% in each eligible benign-containing development domain. Compute recall for each predeclared scenario with positive support; average scenarios equally, and report per-domain results and worst scenario. Report scenario support and separate estimates for known-family and held-out-family evaluation. Use 5% and 10% FPR caps as secondary sensitivity analyses. The primary constraint is per-domain, not pooled across domains and not a guarantee for every individual device. Report device/group FPR separately, including worst observed groups and macro rates. If a domain has no negative support, its FPR is NA; no claim of compliance for it. If validation lacks adequate support or independence, report the resulting limitation.

During development, estimate operating points within grouped development validation; where feasible use separate inner threshold-fitting and outer evaluation groups. Such scores guide selection only. In final calibration, use a single global score cutoff for each frozen candidate, with a strict `score > cutoff` decision (ties benign). For each eligible benign-containing calibration domain, choose the lowest threshold meeting the empirical FPR target; use the maximum of these domain cutoffs as the common threshold. Use the same threshold in all final domains; no per-test-domain tuning. Device-specific policies, if studied, are distinct candidates with explicitly frozen fallback thresholds and evaluated separately. Include the no-alert operating point if necessary to satisfy the cap; zero recall is a failure of utility, not evidence of a useful IDS. If final FPR exceeds the target, report it rather than retuning. Probability calibration, if studied, must use a separate development procedure; threshold calibration alone does not establish probability calibration.

Proposed research goals (not guaranteed): independent attack recall >=80% with FPR <=1% as the desired strict operating point; known-family recall >=90% and independent recall >=80% at a secondary 5% cap. Report actual tradeoffs if these goals are not met. Do not change targets after final results.

## 9. Secondary metrics and uncertainty

Report confusion matrices, recall, FPR, precision, F1, balanced accuracy, PR-AUC and ROC-AUC where defined; include per-domain, per-scenario and per-device support and micro/macro summaries. Report classification coverage, exclusion counts and unsupported traffic separately so high metrics cannot hide poor coverage. Accuracy and pooled F1 are descriptive only. Report false positive windows per observed device-hour, deduplicated false alerts per device-day/hour (with an alert grouping policy fixed before calibration), and event detection delay from ground-truth onset to first qualifying alert. Do not silently omit undetected attacks from latency reporting; report detection coverage and missed events. Normalize by observed time, not elapsed calendar spans containing unknown capture gaps. Benign-only sources provide FPR/alert-rate evidence, not recall.

Report uncertainty using independent capture/session/device groups as the resampling unit when support permits, with a fixed bootstrap seed and 95% intervals. Do not assume correlated windows are independent Bernoulli trials. If too few independent groups exist, report descriptive ranges and raw counts instead of falsely precise intervals. Compare paired models on the same eligible groups and rows. Report alert policies separately from window-level FPR.

## 10. Reproducibility and publication

Version protocol, threat model, dataset plan, feature schema, risk register, experiment configurations and compact aggregate reports in Git. Record exact commit, Python/package versions, raw input hashes, split manifest hash, seed, feature order, training parameters, threshold and output hashes for each run. Store raw captures, detailed packet records, model binaries and unreviewed logs outside the public repository. Do not publish credentials or private traffic. Review explicit paths before staging; do not use `git add .`. Retain previous results and document deviations with dates, reasons and whether any final data had been inspected. No claim of successful reproduction of IoTGeM is made.

## 11. Gates before training and final testing

- G1: threat model, dataset plan, risk register and versioned split manifest agreed; independent roles and data eligibility documented.
- G2: unified reader, quality checks, labels and feature semantics pass synthetic and development-pilot tests; coverage report available.
- G3: controlled baseline, feature ablations and development model selection completed; calibration and final data remain protected.
- G4: selected models and all decision/alert rules frozen; independent calibration completed and recorded.
- G5: final test executed with the frozen configuration, limitations and negative results reported.
- G6: decide whether evidence supports edge optimization and deployment testing; no unconditional real-world guarantee.

This revision sets prospective principles and candidate experiments. Exact split assignments, attack taxonomy, mixed-label policy, missingness, history/alert policy and minimum group support remain to be defined before fitting V4 models. Amendments before these gates are permitted with version history; final-test-driven changes are not independent confirmation.

## References

1. Kostas, K., Just, M., and Lones, M. A. (2025). IoTGeM: Generalizable models for behaviour-based IoT attack detection. *Computer Networks*. https://doi.org/10.1016/j.comnet.2025.111550. See also https://arxiv.org/abs/2401.01343 and the local `iotgem_technical_review.md` (source commit `e7394ae106bfc64f4afb1507aafafc60d62bac20`).
2. Arp, D., et al. (2022). Dos and Don'ts of Machine Learning in Computer Security. *31st USENIX Security Symposium*. https://www.usenix.org/conference/usenixsecurity22/presentation/arp.
3. UNSW IoT traffic data with packets, flows, and protocols. Dryad. https://doi.org/10.5061/dryad.w0vt4b94b. Dataset page: https://iotanalytics.unsw.edu.au/unsw-iotraffic.html.
