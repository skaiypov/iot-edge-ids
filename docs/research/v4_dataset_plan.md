# V4 dataset plan (revision 0.1, split pending)

Keep raw sources immutable and maintain manifest entries with capture checksum, format, quality, label provenance, group and role. Do not publish capture contents or device identifiers unnecessarily. Existing V1–V3 inputs and reports remain unchanged.

| Source | Role proposal | Constraints |
|---|---|---|
| CICIoT2023 | development baseline | previously evaluated; audit capture-level independence and labels |
| IoT-23 | development, separate calibration candidates, reserved final attack groups | preserve scenarios 9, 36, 48; do not tune against them; 21 and 42 already development; honor repeated sample groups 7/36 and 17/33 |
| UNSW-IoTraffic | presumed-benign development, calibration and held-out device groups | 27 captures; quarantine Canary; shared frames and dependence must be audited before assignment |
| Virtual lab | separate development/calibration/final runs | hold out configuration and seed groups; record event ground truth independently |

## Immediate quality work
1. Read all UNSW capture records in file order, without payload export, and compare packet counts, SHA256 and strict time order with the earlier Capinfos report. Canary is an expected read error; retain the original and exclude from primary runs.
2. Count inversions, ties, truncated frame lengths and date outliers. The provisional screening interval [2016-01-01, 2018-01-01) UTC is deliberately broad and is a diagnostic only, not a deletion rule. Inversion thresholds of 1 ms and 1 s and gaps >300 s are descriptive bins. Determine actual valid intervals using source provenance and development evidence; no invented timestamps.
3. Investigate overlapping frames between device-specific captures before split assignment. A shared capture source can invalidate a device-only split. Design a bounded-memory duplicate audit separately; no cross-role independence claim yet.
4. Freeze a role manifest before feature selection. Keep a separate development inner validation for threshold estimation; calibration/final scores remain inaccessible during model selection. Metadata-only eligibility audits are allowed uniformly across candidate roles.
5. Rebuild from continuous time blocks. Preserve original frame indices, label evidence and history warm-up. Do not equate unlabelled with benign unless source evidence supports that convention. Mixed labels, unsupported traffic and unknown coverage are reported.

No extra large dataset required now. Exact device assignments, calibration malware groups, duplicate policy and cleaning rules are pending measured quality results; this draft does not satisfy G1 yet.
