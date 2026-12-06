# V4 threat model (revision 0.1)

Companion to `v4_research_protocol.md`. Scope: passive network IDS, not host protection or automatic blocking. Research laptop first; deployment constraints are measured but not optimized until V5.

## Assets and observation
Protect availability and network integrity of consumer IoT devices, hub, gateway and local services. The IDS observes a gateway or mirrored LAN interface; routed traffic is visible only when crossing that observation point. Same-switch traffic, isolated wireless clients, encrypted application contents, host-only compromise and non-IP radio protocols may be invisible. A gateway outside NAT cannot reliably identify internal devices. The lab must explicitly record observation point, device identity mapping, topology and capture loss. IP/MAC addresses may be used for grouping, not as raw model features. Device identity in real deployments may change; unknown devices require a global fallback.

## Threat categories and evidence
| Category | Observable evidence to investigate | V4 scope |
|---|---|---|
| TCP/UDP flooding | rates, directional asymmetry, flags, timing | primary initial scope |
| Reconnaissance | connection/peer diversity, short flows, failed responses | candidate if labels support it |
| Botnet/C2 | periodicity, peer changes, connection behavior | candidate; encrypted C2 may be indistinguishable from benign traffic |
| Authentication abuse | repeated connections and timing | indirect evidence only; no claim to see encrypted login failures |
| ARP spoofing / L2 manipulation | address mapping changes | separate extension, not covered by initial IPv4 TCP/UDP baseline |
| Data exfiltration | unusual volume and direction | exploratory; volume alone is not proof |

Benign video streams, firmware updates, discovery bursts, cloud reconnections, sleeping devices, congestion and normal topology changes are important hard negatives. Attacker may alter rates, packet sizes, timing and endpoints; no robustness guarantee is assumed. Evaluate known families separately from held-out families. No real malware execution or third-party targeting. The virtual lab is isolated, with synthetic services and recorded ground truth; simulations do not prove real-home generalization.

## Output and limits
Window-level attack score, timestamp, local device/group identifier if known, and deduplicated alert. Report coverage, unsupported traffic and failures. No automatic firewall rule changes. Initial comparison uses five-second Ethernet/IPv4 TCP/UDP windows. Extensions to IPv6, ARP, ICMP and packet-level classification are separate tracks. Exact alert aggregation and event matching must be frozen before calibration.
