# LTE security assessment: test the policy, not the protocol

LTE fixed the security embarrassments of 2G and 3G: mutual authentication between UE and network via EPS-AKA, mandatory U-plane integrity protection, no more trivially faked air interface at GSM's level. My thesis from assessing LTE/EPC networks: the modern attack surface did not shrink -- it migrated. The radio link became respectable, and in exchange the entire authentication and mobility decision logic now runs on IP-reachable network functions exchanging Diameter and S1AP over networks that often still trust segregation as their only control. An LTE security assessment that starts at the eNB and stops at the S1-MME interface answers the wrong question. The real assessment is: who can reach MME, HSS, PCRF, and SGW, and what does a well-formed message from there accomplish.

## The eNB is an exposed, under-patched Linux host with core privileges

Start at the base station because it is the least supervised asset in the network. An eNB is a general-purpose computing platform -- typically Linux -- with a management plane (SSH, HTTPS, SNMP, sometimes TR-069), an IPsec or GRE backhaul, and core-side reachability. Historically the backhaul protection was optional and, where deployed, often terminated sloppily: shared pre-shared keys across sites, IPsec tunnels that authenticate the site but not the operator, and management VLANs that turn out to be routable from the aggregation network. The second-order meaning is that a single compromised or resold-decommissioned eNB is a launching point into the core: from a core-side vantage, an attacker can craft or replay S1AP and Diameter traffic that a firewall built for the interconnect never sees. Assessment items that pay: firmware currency and vendor security bulletin tracking per element, management-plane exposure mapping from the aggregation network, and credential hygiene across the fleet. The credential finding is the most reliable one in the estate:

```
# fleet credential hygiene, measured not assumed
nmap -sU -p161 --script snmp-brute <site-range>/24   # shared communities?
nxc ssh <mgmt-range>/24 -u <list> -p <list> --continue-on-success | sort -u
# one community string / one local admin password across hundreds of
# sites is the common answer, because per-site credentials were
# operationally inconvenient -- that is a finding about process, not admins
```

I have assessed networks where hundreds of sites shared one SNMP community string and one local admin password. The remediation is credential architecture (per-site credentials or certificate-based device identity), and the second-order justification is that the fleet is the network's largest unmonitored keyboard.

## Core interfaces: the four messages worth memorizing

The EPC's decision points are a short list of interfaces, and the assessment lives in their messages:

| Interface | Protocol | Critical messages | Abuse when unauthorized |
|---|---|---|---|
| S1-MME | S1AP | Initial UE Message, NAS transport, HandoverRequired | paging/mobility disruption, NAS replay |
| S6a | Diameter | AIR/AIA (Authentication-Information), ULR/ULA (Update-Location) | auth-vector theft; attacker node registered as serving MME |
| Gx | Diameter | CCR/CCA (Credit-Control-Request) | QoS/charging rule manipulation |
| S8/S10 | GTP-C v2 | Create Session, Modify Bearer, Create Forwarding Tunnel | bearer manipulation, session injection |

S6a's Update-Location is the LTE successor of the classic UpdateGprsLocation abuse from the SS7 era and the mechanism behind location-tracking and interception research against LTE cores: a well-formed ULR with attacker-chosen Origin-Host/Realm and a victim IMSI, answered by an HSS that does not validate who may ask. Every message I craft in these tests is well-formed; the finding is always about authorization, never about parsing. The discipline that separates a serious assessment from a vendor checklist is testing whether the signaling firewall and route policy distinguish who may ask what -- from peers, from partners' cores, and from your own elements.

## Two interconnects: the contractual one and the internal one

LTE roaming made core-to-core adjacency permanent: your MME speaks Diameter to foreign networks through the IPX, using the same S6a mechanics as your internal elements. GSMA IR.88 defines which Diameter operations a visiting network may perform, and enforcement lives in your Diameter Edge Agent and signaling firewall. An assessment must treat the interconnect edge as an active policy boundary, not a route: can a visiting network's MME issue requests beyond IR.88 scope, do you validate origin beyond the adjacent hop, is per-hop TLS or IPsec actually deployed on every interconnect leg. The internal mirror image matters equally: many EPC deployments flattened VLANs for operational convenience, leaving HSS reachable from management subnets that thousands of elements and OEM remote-access accounts can touch. The second-order insight: LTE has two interconnects -- the contractual one to partners and the implicit one between your own domains -- and both need the same policy discipline. The second is usually the softer target, because it has no firewall product and no IR.88 document telling it what to refuse.

## Assessment mechanics: testing a revenue-critical network without breaking it

LTE assessment has an operational constraint that shapes methodology: a malformed message can tear down real subscriber sessions. The working approach uses a dedicated test subscription and test line, coordinates windows with network operations, and prefers read-shaped probes (queries, information requests) over state-changing operations except in tightly controlled, pre-agreed cases. Every test message is uniquely marked -- test IMSI/MSISDN ranges, distinctive parameters -- so its effect can be traced through logs and distinguished from real traffic if anything misbehaves:

```
# marking and capture discipline for a test-window probe
tshark -i <tap> -Y "diam || gtpv2 || s1ap" -w lte-window.pcap
# every crafted message carries the test IMSI block and a distinctive
# Origin-Host suffix (e.g. "-sec-test"), so ops can grep it out of any log
```

Evidence discipline matters as much as safety: capture the full signaling trace for each test, correlate what was sent with what was answered, and preserve the routing path so a finding can name not just the gap but the element and interface where policy should have applied. The second-order benefit is credibility with the operator's own engineers: a finding backed by a trace they can replay themselves gets fixed; a claim without a trace gets debated. In my experience the trace is the difference between a finding and an opinion.

## Blind spots: the air interface and the roaming path

Two classic LTE assessment blind spots deserve their own accounting. First, the air interface still has real issues where in scope: IMSI catchers exploiting LTE's un-encrypted initial identity request (the Identity Request before ciphering is established -- the gap 5G's SUCI/subscription concealed identifier design closes), and tracking-area-based location inference. These are geometry-dependent, but "LTE fixed the fake base station problem" is a claim I have disproven with commercial hardware in test environments. Second, the roaming subscriber's exposure: GTP-C on S8 and the S10 MME-to-MME path carry their own injection and replay families, and GSMA's GTP-C hardening guidance is routinely under-implemented -- Create Session requests accepted without PLMN-scope checks being the canonical one. A methodology that covers S1AP, S6a, Gx, S8/S10, the eNB management plane, and the interconnect edge covers the LTE attack surface I have actually seen exploited; a methodology that checks "3GPP security features" as a box does not. For the defenders, the telemetry that survives when the attacks succeed: Diameter edge logs keyed by Origin-Host/Realm with per-peer operation baselines (a foreign MME asking Update-Location for a subscriber it has no roaming relationship with), GTP-C session-establishment anomalies on S8/S10 (unexpected Create Session sources), eNB fleet credential-change audit trails, and S1AP paging/mobility anomalies by tracking area. A field note that recurred across my EPC assessments: the single most common finding was not any exotic message -- it was that the management plane of the core's most sensitive elements shared a routing domain with the least monitored part of the network, and the diagram said otherwise. Trust the routing table over the diagram, every time.

The takeaway I will put my name on: LTE's security is decided not by the strength of EPS-AKA but by who is authorized to send which Diameter or S1AP message to your core -- so assess the authorization layer with well-formed messages, and assume every interface is reachable by whoever your peers trust.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
