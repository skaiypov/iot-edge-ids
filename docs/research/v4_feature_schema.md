# V4 candidate feature schema (revision 0.1)

Initial emission unit: completed epoch-aligned five-second bidirectional transport-flow window. Feature time is no later than the window decision time. Preserve the B23 baseline as a separate configuration; compare its historical implementation on development fixtures before claiming parity. Direction for B23 follows first observed packet in the window; device-relative direction is a separate family. Use canonical endpoint tuples internally, but exclude identifiers from model input.

| Family | Proposed features | Candidate history |
|---|---|---|
| B | Original B23 counts, sizes, rates, duration, interarrival, flags, ratios | current 5 s window |
| P | size, interarrival and TCP flag statistics; history count | last 2/6/9 observed packets per flow or endpoint pair |
| T | counts, bytes, rates, interarrival mean/std, TCP flag proportions | trailing 1/5/15/60/300 s |
| E | distinct peers and destination ports, new peer count, direction balance | bounded trailing windows |
| D | device activity, active flow count, peer diversity, incoming/outgoing fractions | bounded trailing windows |
| X | cumulative counts/means and history age | independent session only; experimental |
| L | payload length, entropy, header fields | optional; audit truncation and shortcut risk |

## Semantics to implement and test
- Use integer nanoseconds for capture framing. Store original and captured frame length separately; IP length and transport payload length are decoded separately. Missing/truncated measurements are not valid zero values.
- Rolling history uses only observed packets up to the decision time. Trailing time interval proposed as (t-W,t]; ties use original frame order. Packet histories include the current packet at packet processing time. For partial histories use available observations, a count and explicit missingness; do not backfill from future packets. Population standard deviation for comparable B23 statistics; missingness of new ratios/intervals explicitly defined before training.
- Reset state between independent capture/session groups and at declared discontinuities. Do not infer a session break solely from a long gap before quality investigation. Feature chunking must not reset history accidentally. Offline sorting is separate from live arrival semantics and must preserve frame identity.
- Candidate ratios use explicit denominators (e.g. TCP flag share among eligible TCP packets); baseline definitions remain historical. Zero denominators yield missing values for new features. Learned imputation fits training folds only. Avoid raw IP/MAC, raw port values, absolute timestamps, filenames, row indices and labels as model inputs.
- Labels are metadata; do not feed them into state or feature calculations. Proposed conservative window label: attack if an independently confirmed attack packet occurs; benign only if all eligible packets are confirmed benign; otherwise unknown. Document ambiguity and compare alternate aggregation in development only.

This is a design candidate, not a frozen column registry. Exact names, per-key expiry, aggregation from packet to window, feature order and null conventions require implementation fixtures. Required tests: prefix and chunk invariance, baseline parity, session isolation, timestamp policy, label alignment, and offline/live parity.
