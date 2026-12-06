# V4 risk register (revision 0.1)

| ID | Risk | Mitigation / gate |
|---|---|---|
| R01 | Dataset/source shortcut | matched evaluation sets; domain diagnostics; add benign diversity without treating source as label |
| R02 | Duplicate or dependent captures across splits | capture/sample group manifest and shared-frame audit before freeze |
| R03 | Future leakage from history | causal updates; prefix invariance at feature emission |
| R04 | Timestamp anomalies and long gaps | metadata-only audit; explicit policy; no fabricated timestamps |
| R05 | Truncation/corrupt framing | distinct length fields; explicit error reporting; quarantine Canary |
| R06 | Label noise and mixed windows | separate label provenance; unknown state; count excluded events |
| R07 | Imbalanced devices/scenarios | report macro and worst group results, support and weighting ablations |
| R08 | Threshold overfitting | development threshold estimates separate from frozen final calibration; no test retuning |
| R09 | Unrealistic lab workload | diverse benign behaviors; independent lab configurations; do not substitute synthetic results for real-world evidence |
| R10 | Coverage blind spots | report unsupported traffic and observation limits; do not claim universal detection |
| R11 | RAM/disk exhaustion | bounded streaming, small pilots, immutable sources, monitor storage |
| R12 | Non-reproducibility | explicit commits, seeds, manifest hashes and configuration |
| R13 | Private or dangerous artifacts | no raw captures, secrets or model binaries in public Git; no untrusted code execution; isolated lab |
| R14 | Data loss on single SSD | Git for reviewed research code; independent backup of irreplaceable local work when possible |
| R15 | Parser incompatibility | independent Capinfos comparison and synthetic fixtures; unsupported formats fail explicitly |

All risks remain open until evidence supports closure. The initial reader is a framing reader, not a full protocol decoder, and its tests do not establish ML or timestamp-cleaning correctness. No final-test metrics may be used to revise this design and still be called independent.
