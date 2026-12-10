# LTE security assessment: test the policy, not the protocol

LTE fixed the security embarrassments of 2G and 3G: mutual authentication between UE and network via EPS-AKA, mandatory U-plane integrity protection, no more trivially faked air interface at GSM's level. My thesis from assessing LTE/EPC networks: the attack surface did not shrink -- it migrated. The radio link became respectable, and in exchange the entire authentication and mobility decision logic now runs on IP-reachable network functions exchanging Diameter and S1AP over networks that often still treat segregation as their only control. An assessment that starts at the eNB and stops at the S1-MME interface answers the wrong question. The real questions are blunter. Who can reach MME, HSS, PCRF, and SGW? And what does one well-formed message from there accomplish?

## The eNB is an exposed, under-patched Linux host with core privileges

Start at the base station because it is the least supervised asset in the network. An eNB is a general-purpose computing platform -- typically Linux -- with a management plane (SSH, HTTPS, SNMP, sometimes TR-069), an IPsec or GRE backhaul, and core-side reachability. Backhaul protection was historically optional and, where deployed, often terminated sloppily: shared pre-shared keys across sites, IPsec tunnels that authenticate the site but not the operator, and management VLANs that turn out to be routable from the aggregation network. The consequence is direct. A single compromised or resold-decommissioned eNB becomes a launching point into the core: from a core-side vantage, an attacker can craft or replay S1AP and Diameter traffic that a firewall built for the interconnect never sees. Assessment items that pay: firmware currency and vendor bulletin tracking, management-plane exposure mapping from the aggregation network, and credential hygiene across the fleet. The credential finding is the most reliable one in the estate:

```
# fleet credential hygiene, measured not assumed
nmap -sU -p161 --script snmp-brute <site-range>/24   # shared communities?
nxc ssh <mgmt-range>/24 -u <list> -p <list> --continue-on-success | sort -u
# one community string / one local admin password across hundreds of
# sites is the common answer, because per-site credentials were
# operationally inconvenient -- that is a finding about process, not admins
```

I have assessed networks where hundreds of sites shared one SNMP community string and one local admin password. The remediation is credential architecture -- per-site credentials or certificate-based device identity. The justification is simpler than any compliance argument: the fleet is the network's largest unmonitored keyboard.

## Four messages worth memorizing

The EPC's decision points are a short list of interfaces, and the assessment lives in their messages:

| Interface | Protocol | Critical messages | Abuse when unauthorized |
|---|---|---|---|
| S1-MME | S1AP | Initial UE Message, NAS transport, HandoverRequired | paging/mobility disruption, NAS replay |
| S6a | Diameter | AIR/AIA (Authentication-Information), ULR/ULA (Update-Location) | auth-vector theft; attacker node registered as serving MME |
| Gx | Diameter | CCR/CCA (Credit-Control-Request) | QoS/charging rule manipulation |
| S8/S10 | GTP-C v2 | Create Session, Modify Bearer, Create Forwarding Tunnel | bearer manipulation, session injection |

S6a's Update-Location is the LTE successor of the classic UpdateGprsLocation abuse from the SS7 era and the mechanism behind location-tracking and interception research against LTE cores: a well-formed ULR with attacker-chosen Origin-Host/Realm and a victim IMSI, answered by an HSS that does not validate who may ask. Every message I craft in these tests is well-formed; the finding is always about authorization, never about parsing. What separates a serious assessment from a vendor checklist? Testing whether the signaling firewall and route policy distinguish who may ask what -- from peers, from partners' cores, and from your own elements.

## The two-interconnect ledger: a mental model for where LTE actually breaks

The frame that organizes the whole assessment for me is **the two-interconnect ledger**: every LTE core runs two interconnects simultaneously -- the contractual one to partner networks through the IPX, and the implicit one inside the operator between its own domains -- and the implicit one is almost always the softer target precisely because nobody wrote it a contract. For the external interconnect, the questions have owners: the DEA enforces IR.88 scope, the signaling firewall filters Category operations, roaming agreements name what a visiting network may ask. For the internal one, the questions usually have nobody: can a management VLAN reach the HSS's Diameter port, can an element's O&M segment open S1AP toward the MME, do vendor support tunnels terminate where the diagram says -- and the honest answer in most reviews is that no policy document exists for any of these, because the traffic was always there and worked. The ledger's payoff is asymmetry awareness: the external interconnect gets a firewall product, a policy team, and an audit trail, while the internal one gets VLAN convenience and a routing table -- and in every EPC review I have run, the more consequential finding came from the internal side. It also prices remediation correctly: external-edge hardening is procurement and policy, while internal-edge hardening is an argument with operations about flows that carry live traffic, which is why internal findings age so slowly -- and why the assessment should test the internal paths first, while the clock is fresh.

## Two interconnects, one discipline

LTE roaming made core-to-core adjacency permanent: your MME speaks Diameter to foreign networks through the IPX, using the same S6a mechanics as your internal elements. GSMA IR.88 defines which Diameter operations a visiting network may perform, and enforcement lives in your Diameter Edge Agent and signaling firewall. Treat the interconnect edge as an active policy boundary, not a route: can a visiting network's MME issue requests beyond IR.88 scope, do you validate origin beyond the adjacent hop, is per-hop TLS or IPsec deployed on every interconnect leg.

The internal mirror image matters equally. Many EPC deployments flattened VLANs for operational convenience, leaving HSS reachable from management subnets that thousands of elements and OEM remote-access accounts can touch. So LTE has two interconnects -- the contractual one to partners and the implicit one between your own domains -- and both need the same policy discipline. The second is usually the softer target: no firewall product and no IR.88 document telling it what to refuse, and in every EPC review the internal path produced the more consequential finding. Ask the routing question for both interconnects and you have covered the majority of the LTE attack surface before touching a single protocol fuzzing case.

## The operator's decision path: testing a revenue-critical network safely

The decision tree starts at test design, and the first fork separates professionals from vandals. **Fork one: which subscriber identities can the probes touch?** The tempting move is to use real subscriber IMSIs -- they exercise the real path, and the messages are read-shaped anyway. Wrong turn: a well-formed Update-Location against a live subscriber redirects that person's service, and "read-shaped" stops being true the moment any state changes; one wrong assumption about a message's side effects and the test has detached a customer mid-call. The right path is a dedicated test IMSI/MSISDN range, provisioned with the operator's help, plus marking conventions that make every probe greppable in any log. **Fork two: the probes get answers that look like findings -- on the first hour.** The tempting move is to escalate probe volume and push toward state-changing operations to size the finding. Wrong turn: volume on a revenue-critical core is how a finding becomes an incident, and a finding you caused an outage demonstrating is one the client will spend the debrief disputing instead of fixing. The right move is one confirmed cooperative answer per finding class, fully captured, with the impact argument made from protocol semantics rather than demonstrated damage. **Fork three: the internal segmentation tests -- how aggressive?** The tempting move is to skip them since they are "just internal." Wrong turn twice over: the internal paths are where the consequential findings live, and a reachability probe between two internal segments is the least disruptive test in the engagement. The right move is to run routing-table reads, TCP connects, and benign protocol handshakes from each claimed zone, in agreed windows, before any external-facing test at all -- the internal matrix usually rewrites the external test plan, because if the HSS answers from the management zone, the interconnect story changes.

## Testing a revenue-critical network without breaking it

LTE assessment has an operational constraint that shapes methodology: a malformed message can tear down real subscriber sessions. The working approach uses a dedicated test subscription and test line, coordinates windows with network operations, and prefers read-shaped probes over state-changing operations except in tightly controlled, pre-agreed cases. Every test message is uniquely marked -- test IMSI/MSISDN ranges, distinctive parameters -- so its effect can be traced through logs if anything misbehaves:

```
# marking and capture discipline for a test-window probe
tshark -i <tap> -Y "diam || gtpv2 || s1ap" -w lte-window.pcap
# every crafted message carries the test IMSI block and a distinctive
# Origin-Host suffix (e.g. "-sec-test"), so ops can grep it out of any log
```

Evidence discipline matters as much as safety. Capture the full signaling trace for each test, correlate what was sent with what was answered, and preserve the routing path so a finding can name not just the gap but the element and interface where policy should have applied. There is a credibility payoff too: a finding backed by a trace the operator's own engineers can replay gets fixed; a claim without a trace gets debated. The trace is the difference between a finding and an opinion.

## The arithmetic of vector theft and fleet exposure

Some honest numbers size the domain's risks better than adjectives. EPS-AKA hands out authentication vectors (RAND, AUTN, XRES, K_asme) in batches -- the MME typically requests one at a time, but nothing structural prevents a compromised node from harvesting vectors through repeated AIR requests, and each vector is a complete answer to one run of the subscriber's authentication challenge: raw material for impersonation research, not a reusable credential, but close enough to the boundary that per-peer AIR volume monitoring is a control and not a nicety. The fleet arithmetic is blunter. A mid-size operator runs thousands to tens of thousands of sites; at fifteen minutes per element to check SNMP community and local-admin hygiene, a full manual audit is 250 to 5,000 hours -- which is exactly why one shared credential across the fleet happens: not negligence, but the arithmetic of per-site administration without automation. Inverted, the same arithmetic cuts the defender's way: automated per-site credential provisioning and certificate-based device identity collapse the audit to a database query. The update-location math from the SS7 world carries over at LTE speeds: one sustained foreign-origin ULR per second is 86,400 location datapoints a day on whichever subscriber the attacker chose, against an OTP window measured in minutes -- the timing asymmetry between attack execution and detection latency is the whole argument for per-peer Diameter baselines.

## Where assessments go blind

The air interface still has real issues where in scope. IMSI catchers exploit LTE's un-encrypted initial identity request -- the Identity Request before ciphering is established, the exact gap 5G's SUCI design closes -- and tracking-area-based location inference remains workable. These are geometry-dependent, but "LTE fixed the fake base station problem" is a claim I have disproven with commercial hardware.

The roaming subscriber's exposure is the second blind spot. GTP-C on S8 and the S10 MME-to-MME path carry their own injection and replay families, and GSMA's GTP-C hardening guidance is routinely under-implemented -- Create Session requests accepted without PLMN-scope checks being the canonical one. A methodology covering S1AP, S6a, Gx, S8/S10, the eNB management plane, and the interconnect edge covers the LTE attack surface I have actually seen exploited. One that checks "3GPP security features" as a box does not.

## Where the test steps fail, and the recovery that preserves both evidence and the network

Failure in LTE testing is expensive to misread, because the wrong recovery is either a false clean bill or a real outage. **Probes time out everywhere -- even against endpoints you can ping.** You notice in the first window. Wrong recovery: conclude the policy layer works. Right recovery: verify the harness -- SCTP association state, GT/routing configuration, the test subscription's provisioning -- because in EPC testing a broken probe path and a hardened core look identical from the outside, and only the harness check tells you which you are looking at. **A probe gets an answer on a path the diagram says is impossible.** You notice when the trace contradicts the architecture. Wrong recovery: re-run it once, shrug, and file it low. Right recovery: capture everything, name the interface and element in the finding, and treat the diagram-versus-wire conflict as the primary finding -- the routing table is the network's testimony and the diagram is an opinion, and every control claim built on that diagram inherits the doubt. **Network operations reports subscriber impact during your window.** Wrong recovery: keep testing to finish the planned cases. Right recovery: stop immediately, correlate the marked messages against the impact report, hand ops the capture, and resume only after the joint read-out -- the engagement's license to operate rests on that reflex, and it is how you learn whether the impact was yours (your marking makes that answerable in minutes). **The findings list comes back short -- the core answered nothing it should not have.** Wrong recovery: pad the report with configuration observations. Right recovery: verify the test vantage points before believing the short list; the most common cause of a clean external result is that the probes never transited the path a real peer would use, and the honest report says what was tested from where rather than implying the whole perimeter was proven.

For the defenders, the telemetry that survives when attacks succeed: Diameter edge logs keyed by Origin-Host/Realm with per-peer operation baselines (a foreign MME asking Update-Location for a subscriber it has no roaming relationship with), GTP-C session-establishment anomalies on S8/S10 (unexpected Create Session sources), eNB fleet credential-change audit trails, and S1AP paging/mobility anomalies by tracking area. One pattern recurred across my EPC assessments more than any exotic message: the management plane of the core's most sensitive elements shared a routing domain with the least monitored part of the network, and the diagram said otherwise. Trust the routing table over the diagram, every time.

LTE's security is decided not by the strength of EPS-AKA but by who is authorized to send which Diameter or S1AP message to your core. Assess the authorization layer with well-formed messages, and assume every interface is reachable by whoever your peers trust.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
