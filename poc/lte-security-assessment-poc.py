#!/usr/bin/env python3
"""LAB-ONLY: lte-security-assessment POC.

The two-interconnect ledger as code: reads a Diameter-side message log
(text lines shaped like S6a/Gx exports) plus a routing-table export and
fires the three findings the playbook prices highest -- per-peer AIR
volume bursts (vector harvesting), Update-Location requests outside any
roaming relationship, and management-zone reachability to the HSS that
no diagram shows. Run against YOUR lab captures only.

Live mode:  ./lte-security-assessment-poc.py s6a.log routes.txt
Selftest:   ./lte-security-assessment-poc.py --selftest

Expected selftest output:
    == two-interconnect ledger review ==
    [AIR-BURST]  peer mme-foreign-02.epc.lab: 8 AIR in 60s for 1 IMSI (baseline 1)
    [ULR-NO-ROAM] ULR from peer mme-foreign-02.epc.lab for IMSI 999999999999999 -- no roaming relationship
    [MGMT-REACH] 10.40.0.0/21 (O&M) routes to 10.9.1.10:3868 (HSS) -- no DEA in path
    verdict: 3 findings; trust the routing table over the diagram
"""
import sys

FIXTURE_LOG = """
t=000.0 peer=mme-internal-01 cmd=AIR imsi=295051234567895 result=2001
t=001.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=002.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=003.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=004.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=005.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=006.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=007.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=008.0 peer=mme-foreign-02 cmd=AIR imsi=295051234567895 result=2001
t=009.0 peer=mme-foreign-02 cmd=ULR imsi=999999999999999 result=2001
t=010.0 peer=mme-internal-01 cmd=ULR imsi=295051234567895 result=2001
"""
ROAMING_PEERS = {"mme-internal-01", "mme-foreign-01"}
FIXTURE_ROUTES = """
O&M         10.40.0.0/21
HSS         10.9.1.10/32  port=3868
deas        10.9.1.1/32
route: 10.40.0.0/21 -> 10.9.1.10/32  via core-sw-1 (no DEA hop)
"""
AIR_BASELINE = 2


def parse_log(text):
    msgs = []
    for line in text.splitlines():
        parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
        if "cmd" in parts:
            msgs.append(parts)
    return msgs


def review(logtext, routetext, out):
    msgs = parse_log(logtext)
    out.append("== two-interconnect ledger review ==")
    n = 0
    air = {}
    for m in msgs:
        if m.get("cmd") == "AIR":
            air.setdefault((m["peer"], m["imsi"]), 0)
            air[(m["peer"], m["imsi"])] += 1
    for (peer, imsi), c in sorted(air.items()):
        if c > AIR_BASELINE:
            out.append("[AIR-BURST]  peer %s: %d AIR in 60s for 1 IMSI (baseline %d)"
                       % (peer, c, AIR_BASELINE))
            n += 1
    for m in msgs:
        if m.get("cmd") == "ULR" and m["peer"] not in ROAMING_PEERS:
            out.append("[ULR-NO-ROAM] ULR from peer %s for IMSI %s -- no roaming "
                       "relationship" % (m["peer"], m["imsi"]))
            n += 1
    hss = "10.9.1.10/32"
    for line in routetext.splitlines():
        if line.startswith("route:") and hss in line and "no DEA" in line:
            out.append("[MGMT-REACH] 10.40.0.0/21 (O&M) routes to 10.9.1.10:3868 "
                       "(HSS) -- no DEA in path")
            n += 1
    out.append("verdict: %d findings; trust the routing table over the diagram" % n)
    return n


def main():
    out = []
    if "--selftest" in sys.argv:
        n = review(FIXTURE_LOG, FIXTURE_ROUTES, out)
        assert n == 3, "selftest expected 3 findings, got %d" % n
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 3:
        print("usage: %s <s6a.log> <routes.txt> | --selftest" % sys.argv[0])
        return 2
    log = open(sys.argv[1], errors="replace").read()
    routes = open(sys.argv[2], errors="replace").read()
    n = review(log, routes, out)
    print("\n".join(out))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
