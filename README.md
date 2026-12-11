# LTE security assessment: test the policy, not the protocol

LTE fixed the embarrassments of 2G and 3G: mutual authentication via EPS-AKA, mandatory U-plane integrity protection, no more trivially faked air interface at GSM's level. My thesis from assessing LTE/EPC networks: the attack surface did not shrink -- it migrated. The radio link became respectable, and in exchange the entire authentication and mobility decision logic runs on IP-reachable functions exchanging Diameter and S1AP over networks that often treat segregation as their only control. An assessment that starts at the eNB and stops at S1-MME answers the wrong question. The blunter questions: who can reach MME, HSS, PCRF, and SGW -- and what does one well-formed message from there accomplish?

## The eNB is an exposed, under-patched Linux host with core privileges

Start at the base station: the least supervised asset in the network. An eNB is a general-purpose Linux platform: management plane (SSH, HTTPS, SNMP, sometimes TR-069), IPsec or GRE backhaul, core-side reachability. Backhaul protection was historically optional and, where deployed, often sloppy: shared PSKs across sites, tunnels authenticating the site but not the operator, management VLANs routable from aggregation. The consequence is direct: one compromised or resold eNB becomes a launching point into the core -- from a core-side vantage, an attacker crafts or replays S1AP and Diameter traffic an interconnect firewall never sees. Assessment items that pay: firmware currency, management-plane exposure mapping from aggregation, credential hygiene across the fleet. The credential finding is the most reliable in the estate:

```
# fleet credential hygiene, measured not assumed
nmap -sU -p161 --script snmp-brute <site-range>/24   # shared communities?
nxc ssh <mgmt-range>/24 -u <list> -p <list> --continue-on-success | sort -u
# one community string / one local admin password across hundreds of
# sites is the common answer, because per-site credentials were
# operationally inconvenient -- that is a finding about process, not admins
```

I have assessed networks where hundreds of sites shared one SNMP community and one local admin password. Remediation is credential architecture -- per-site credentials or certificate-based device identity. The justification beats any compliance argument: the fleet is the network's largest unmonitored keyboard.

## Four messages worth memorizing

The EPC's decision points are a short list of interfaces, and the assessment lives in their messages:

| Interface | Protocol | Critical messages | Abuse when unauthorized |
|---|---|---|---|
| S1-MME | S1AP | Initial UE Message, NAS transport, HandoverRequired | paging/mobility disruption, NAS replay |
| S6a | Diameter | AIR/AIA (Authentication-Information), ULR/ULA (Update-Location) | auth-vector theft; attacker node registered as serving MME |
| Gx | Diameter | CCR/CCA (Credit-Control-Request) | QoS/charging rule manipulation |
| S8/S10 | GTP-C v2 | Create Session, Modify Bearer, Create Forwarding Tunnel | bearer manipulation, session injection |

S6a's Update-Location is the LTE successor of SS7-era UpdateGprsLocation abuse and the mechanism behind location-tracking and interception research against LTE cores: a well-formed ULR with attacker-chosen Origin-Host/Realm and a victim IMSI, answered by an HSS that never asked who was asking. Every message crafted is well-formed; the finding is always authorization, never parsing. What separates a serious assessment from a vendor checklist? Whether the signaling firewall and route policy distinguish who may ask what -- from peers, from partners' cores, from your own elements.

## The two-interconnect ledger: a mental model for where LTE actually breaks

The frame is **the two-interconnect ledger**: every LTE core runs two interconnects -- contractual to partners through the IPX, implicit between its own domains -- and the implicit one is almost always softer because nobody wrote it a contract. For the external interconnect, the questions have owners: the DEA enforces IR.88 scope, the firewall filters Category operations, roaming agreements name what a visitor may ask. For the internal one, the questions usually have nobody: can a management VLAN reach the HSS's Diameter port, can an O&M segment open S1AP toward the MME, do vendor support tunnels terminate where the diagram says -- and in most reviews no policy document exists for any of these -- the traffic was always there and worked. The payoff is asymmetry: the external interconnect gets a firewall product, a policy team, an audit trail; the internal one gets VLAN convenience and a routing table -- and in every EPC review I have run, the more consequential finding came from inside. It also prices remediation: external-edge hardening is procurement and policy; internal-edge hardening is an argument with operations about live-traffic flows -- which is why internal findings age slowly, and why the assessment tests internal paths first.

## Two interconnects, one discipline

LTE roaming made core-to-core adjacency permanent: your MME speaks Diameter to foreign networks through the IPX, using the same S6a mechanics as internal elements. GSMA IR.88 defines what a visiting network may perform; enforcement lives in your Diameter Edge Agent and signaling firewall. Treat the edge as an active policy boundary, not a route: can a visiting MME issue requests beyond IR.88 scope, do you validate origin beyond the adjacent hop, is per-hop TLS or IPsec on every leg.

The internal mirror matters equally. Many EPC deployments flattened VLANs for convenience, leaving the HSS reachable from management subnets thousands of elements and OEM accounts can touch. So LTE has two interconnects -- contractual, implicit -- and both need the same policy discipline. The second is usually softer: no firewall product, no IR.88 document telling it what to refuse -- and in every review the internal path produced the more consequential finding. Ask the routing question for both and you have covered most of the attack surface before a single fuzzing case.

## The operator's decision path: testing a revenue-critical network safely

The decision tree starts at test design; the first fork separates professionals from vandals. **Fork one: which subscriber identities can the probes touch?** The tempting move is real subscriber IMSIs -- they exercise the real path, and the messages look read-shaped. Wrong turn: a well-formed Update-Location against a live subscriber redirects that person's service, "read-shaped" stops being true the moment state changes, and one wrong assumption detaches a customer mid-call. Right path: a dedicated test IMSI/MSISDN range provisioned with the operator's help, plus marking conventions making every probe greppable. **Fork two: the probes get answers that look like findings in the first hour.** The tempting move is escalating volume and pushing toward state-changing operations. Wrong turn: volume on a revenue-critical core is how a finding becomes an incident, and a finding demonstrated by causing an outage is one the client spends the debrief disputing instead of fixing. Right move: one confirmed cooperative answer per finding class, fully captured, impact argued from protocol semantics, not demonstrated damage. **Fork three: the internal segmentation tests -- how aggressive?** The tempting move is skipping them as "just internal." Wrong twice over: the internal paths hold the consequential findings, and a reachability probe between two segments is the least disruptive test in the engagement. Right move: routing-table reads, TCP connects, and benign handshakes from each claimed zone, in agreed windows, before any external test -- the internal matrix usually rewrites the plan -- if the HSS answers from the management zone, the interconnect story changes.

## Testing a revenue-critical network without breaking it

LTE assessment has one operational constraint: a malformed message can tear down real subscriber sessions. The working approach: dedicated test subscription and line, windows coordinated with operations, read-shaped probes except in pre-agreed controlled cases. Every test message is uniquely marked -- test IMSI/MSISDN ranges, distinctive parameters -- so effects are traceable if anything misbehaves:

```
# marking and capture discipline for a test-window probe
tshark -i <tap> -Y "diam || gtpv2 || s1ap" -w lte-window.pcap
# every crafted message carries the test IMSI block and a distinctive
# Origin-Host suffix (e.g. "-sec-test"), so ops can grep it out of any log
```

Evidence discipline matters as much as safety. Capture the full trace per test, correlate sent with answered, and preserve the routing path so a finding names the gap plus the element and interface where policy should have applied. The payoff: a finding backed by a replayable trace gets fixed; a claim without a trace gets debated. 
## The arithmetic of vector theft and fleet exposure

Honest numbers size the risk better than adjectives. Inverted, the same arithmetic cuts the defender's way: automated per-site provisioning and certificate-based device identity collapse the audit to a query. 
## Where assessments go blind

The air interface still has real issues in scope: IMSI catchers exploit LTE's un-encrypted initial Identity Request before ciphering -- the exact gap 5G's SUCI closes -- and tracking-area location inference remains workable. These are geometry-dependent, but "LTE fixed the fake base station problem" is a claim I have disproven with commercial hardware.

Roaming subscriber exposure is the second blind spot: GTP-C on S8 and the S10 MME-to-MME path carry their own injection and replay families, and GSMA's GTP-C hardening guidance is routinely under-implemented -- Create Session accepted without PLMN-scope checks being canonical. A methodology covering S1AP, S6a, Gx, S8/S10, the eNB management plane, and the interconnect edge covers the surface I have seen exploited; one checking "3GPP security features" as a box does not.

## Where the test steps fail, and the recovery that preserves both evidence and the network

Failure in LTE testing is expensive to misread: the wrong recovery is a false clean bill or a real outage. **Probes time out everywhere -- even against endpoints you can ping.** Wrong recovery: conclude the policy layer works. Right recovery: verify the harness -- SCTP state, GT/routing configuration, test subscription provisioning -- because a broken probe path and a hardened core look identical from outside; only the harness check tells you which you are looking at. **A probe gets an answer on a path the diagram says is impossible.** Wrong recovery: re-run once, shrug, file it low. Right recovery: capture everything, name the interface and element, and treat the diagram-versus-wire conflict as the primary finding -- the routing table is the network's testimony, the diagram an opinion, and every claim built on it inherits the doubt. **Network operations reports subscriber impact during your window.** Wrong recovery: keep testing to finish the planned cases. Right recovery: stop immediately, correlate the marked messages against the impact report, hand ops the capture, resume after the joint read-out -- the engagement's license to operate rests on that reflex, and your marking makes "was it ours" answerable in minutes. **The findings list comes back short -- the core answered nothing it should not have.** Wrong recovery: pad the report with configuration observations. Right recovery: verify the test vantage points before believing the short list; the usual cause of a clean external result is probes never transiting the path a real peer would use -- the honest report says what was tested from where.

For defenders, the telemetry that survives when attacks succeed: Diameter edge logs keyed by Origin-Host/Realm with per-peer baselines (a foreign MME asking Update-Location for a subscriber with no roaming relationship), GTP-C session-establishment anomalies on S8/S10, eNB credential-change audit trails, S1AP paging/mobility anomalies by tracking area. One pattern recurred across my EPC assessments more than any exotic message: the management plane of the most sensitive elements shared a routing domain with the least monitored part of the network, and the diagram said otherwise. Trust the routing table over the diagram, every time.

LTE's security is decided not by EPS-AKA's strength but by who is authorized to send which message to your core. 

## The dialectic: protocol testing or architecture testing

Assessment teams genuinely disagree, and both sides are half right. The protocol-testing position: the vulnerabilities that matter are in message semantics -- vector harvesting via repeated AIRs, ULR abuse, GTP-C injection families -- so the assessment must exercise the protocols, or it is a port scan wearing a lab coat. The architecture position answers: the semantics are public and the vendor knows them; what decides real incidents is whether an unauthorized sender can reach the interface at all -- sound segmentation blunts every protocol attack, while a flat core makes every documented abuse trivially reachable. Both are correct for different cores, so the resolution is sequenced: architecture first -- the internal reachability matrix is cheap, quiet, and rewrites the test plan; protocol second, aimed only at interfaces an attacker could actually touch. A protocol finding on an unreachable interface is a lab result; an architecture finding on a reachable interface is the incident that has not happened yet. Teams that start with fuzzing spend their window discovering what the routing table already knew.

## End-to-end trace: the management VLAN that answered for the HSS

One review shows the ledger earning its keep. Intake: a mid-size EPC, IPX interconnect with two roaming partners, the client confident because a firewall vendor assessment passed the year before. Phase one, external: per IR.88, cooperative probes from the test IMSI -- the DEA refuses out-of-scope operations, the firewall drops malformed Categories. The external story is genuinely clean. Phase two, the internal ledger, before any external test: routing-table reads and TCP connects from the eNB O&M zone in an agreed window -- the O&M segment reaches the HSS's Diameter port directly, no DEA in the path, management VLANs flattened during a capacity project two years earlier. Phase three, confirmation with the test subscription: a well-formed ULR with the marked Origin-Host suffix from the O&M vantage, answered with a ULA -- one cooperative answer, fully captured, the finding priced by semantics: any compromised element on that VLAN is a serving MME for any subscriber. Phase four, the fleet: SNMP brute across a site sample shows one community across 380 eNBs, confirming the O&M zone's compromise economics. Phase five, the trace: the chain replayed from the pcap in front of the client's engineers, routing table on screen. External findings: zero. Internal: two, both more consequential than anything the interconnect could have produced. Seat time: two days, one window.

## Actor tiers and the reachability each one needs

The same core looks different by adversary, and each tier's prerequisite is a specific reachability. Tier one, the opportunist: scans management ranges from the internet, finds exposed eNB HTTPS or TR-069 -- defeated by management-plane isolation, worth testing because resold and decommissioned units keep leaking core-side credentials. Tier two, the credential intruder with a fleet foothold: one shared SNMP community or admin password turns the eNB estate into a launching platform -- the credential-architecture finding separates this tier from tier one. Tier three, the insider or support-channel abuser: vendor remote-access accounts and O&M jump paths -- the tier the flattened management VLAN serves without any exploitation, which is why the internal matrix matters more than any exploit library. Tier four, the state-aligned signaling actor: operates from the IPX like SS7-era adversaries, harvesting locations and vectors through cooperative-looking Diameter -- met by the external ledger's per-peer baselines and IR.88 enforcement. The question per tier: which path does the tier's cheapest attack use, and does any control sit on it? On most EPCs I have reviewed, tiers one through three funnel through the same answer -- the internal management plane -- and the external firewall product the organization bought addresses only tier four.

## Detection engineering: Diameter and GTP baselines that actually fire

The findings translate directly into telemetry requirements, one observable each. The core pair:

```
# Foreign-origin ULR for a subscriber with no roaming relationship
index=diameter msg_type="ULR" 
| lookup roaming_partners origin_realm OUTPUT allowed
| where isnull(allowed) OR allowed="false"
| stats count by origin_host, origin_realm, imsi_prefix

# AIR volume per peer -- vector harvesting tripwire
index=diameter msg_type="AIR" 
| bin _span=1h | stats count by origin_host 
| where count > 50
```

In prose: per-peer ULR monitoring keyed by Origin-Host/Realm against the roaming table catches location tracking at the first request, not the 86,400th; AIR volume per peer catches vector harvesting, since a legitimate MME requests vectors once per attach and a harvesting node shows a distribution no attach pattern explains; GTP-C Create Session source baselining on S8/S10 catches unexpected PLMNs; and eNB credential-change audit trails are the fleet-compromise tripwire -- a fleet on one shared credential is silent; a fleet suddenly changing per-site credentials is either remediation or an attacker resetting access. Each rule is validated against the trace, replaying the captured pcap into the pipeline: the ULR rule fires on the marked test Origin-Host, proving the marking convention works. A suite that cannot see its own test traffic will not see anyone else's.

## What I would hunt next

The review closes with a queue, each item one quiet session. First, the O&M zone inventory from the routing tables of every core element -- not the diagram: wherever the least monitored segment meets the most sensitive element is where the next review starts, and the answer differs from the architecture deck more often than anyone admits. Second, the vendor remote-access census: every OEM support tunnel, its termination point, who can open it -- support channels are the standing exception every segmentation claim contains. Third, the eNB credential-architecture pilot: per-site credentials on the ten most exposed sites, then measure the operational friction -- the argument that kills credential architecture is always "operationally inconvenient," and a measured pilot answers it with data. Fourth, GTP-C PLMN-scope verification on S8: cooperative Create Session probes from the test range against both interconnects -- the canonical under-implementation is checkable in one window. Fifth, the DPI replay: feed the captured traces to the firewall's detection mode and confirm it alarms on the marked ULR -- most operators have never verified their own product against their own traffic, and the ones who do are consistently surprised. Each item produces one artifact the client keeps, none touches live subscriber state, and all five run on the assessment's principle: trust the routing table, test the authorization layer, let the trace do the arguing.

## Proof of concept

`v5-poc/lte-security-assessment-poc.py` is the two-interconnect ledger as code: it reads a Diameter message log and a routing-table export and fires the three findings the playbook prices highest -- per-peer AIR bursts signaling vector harvesting, Update-Location requests from peers with no roaming relationship, and a management-zone route to the HSS that skips the DEA. On the selftest fixture it exits 0 with:

```
[AIR-BURST]  peer mme-foreign-02: 8 AIR in 60s for 1 IMSI (baseline 2)
[ULR-NO-ROAM] ULR from peer mme-foreign-02 for IMSI 999999999999999 -- no roaming relationship
[MGMT-REACH] 10.40.0.0/21 (O&M) routes to 10.9.1.10:3868 (HSS) -- no DEA in path
verdict: 3 findings; trust the routing table over the diagram
```

Point it at a real S6a export plus `ip route` output from any core element and the same three checks run.

## The lab

`v5-lab/lte-security-assessment-lab.yml` stands up four freeDiameter peers in docker -- HSS, an in-scope MME, a foreign MME, and the DEA edge agent. Lab exercises: harvest AIRs from the foreign peer, send an out-of-scope ULR, then attach the foreign netns to the O&M subnet so its route bypasses the DEA. The POC fires on each; fix the route and the baseline, re-run, expect zero findings.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
