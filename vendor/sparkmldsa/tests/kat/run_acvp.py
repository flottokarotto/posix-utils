#!/usr/bin/env python3
"""
Run official NIST ACVP FIPS 204 test vectors against SPARKMLDSA:
  - ML-DSA-keyGen-FIPS204 (ML-DSA-44, 65, 87)
  - ML-DSA-sigGen-FIPS204 (internal, external pure, external-mu; deterministic & hedged)
  - ML-DSA-sigVer-FIPS204 (internal, external pure, external-mu; positive & negative)
"""

import json
import os
import subprocess
import sys

DIR = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(DIR, "bin", "mldsa_tests")
VEC = os.path.join(DIR, "vectors")

PS_MAP = {
    "ML-DSA-44": "44",
    "ML-DSA-65": "65",
    "ML-DSA-87": "87",
}


def run_batch(cmds: list[str]) -> list[str]:
    if not cmds:
        return []
    proc = subprocess.run(
        [BIN, "--batch"],
        input="\n".join(cmds) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    return [l.strip() for l in proc.stdout.splitlines() if l.strip()]


def h(val: str) -> str:
    return val.lower() if val else "-"


def test_keygen() -> int:
    data = json.load(open(os.path.join(VEC, "acvp_keygen.json")))
    cmds = []
    expected = []
    for grp in data["testGroups"]:
        ps = PS_MAP[grp["parameterSet"]]
        for tc in grp["tests"]:
            cmds.append(f"KEYGEN {ps} {h(tc['seed'])}")
            expected.append((tc["tcId"], grp["parameterSet"], tc["pk"].lower(), tc["sk"].lower()))
    outs = run_batch(cmds)
    assert len(outs) == len(expected)
    for out, (tcid, pname, exp_pk, exp_sk) in zip(outs, expected):
        got_pk, got_sk = out.split()
        assert got_pk == exp_pk, f"keyGen tc {tcid} ({pname}): PK mismatch"
        assert got_sk == exp_sk, f"keyGen tc {tcid} ({pname}): SK mismatch"
    print(f"PASS: ACVP ML-DSA-keyGen-FIPS204 ({len(expected)} vectors)")
    return len(expected)


def test_siggen() -> int:
    data = json.load(open(os.path.join(VEC, "acvp_siggen.json")))
    cmds = []
    expected = []
    skipped_prehash = 0
    for grp in data["testGroups"]:
        ps = PS_MAP[grp["parameterSet"]]
        iface = grp.get("signatureInterface", "internal")
        prehash = grp.get("preHash", "pure")
        ext_mu = grp.get("externalMu", False)
        det = grp.get("deterministic", False)
        if prehash == "preHash":
            skipped_prehash += len(grp["tests"])
            continue
        for tc in grp["tests"]:
            rnd = "00" * 32 if det else tc["rnd"].lower()
            sk = tc["sk"].lower()
            if ext_mu:
                cmds.append(f"SIGN_MU {ps} {sk} {h(tc['mu'])} {rnd}")
            elif iface == "internal":
                cmds.append(f"SIGN_INT {ps} {sk} {h(tc['message'])} {rnd}")
            else:
                ctx = tc.get("context", "")
                cmds.append(f"SIGN_EXT {ps} {sk} {h(tc['message'])} {h(ctx)} {rnd}")
            expected.append((tc["tcId"], grp["parameterSet"], iface, ext_mu, tc["signature"].lower()))
    outs = run_batch(cmds)
    assert len(outs) == len(expected)
    for out, (tcid, pname, iface, ext_mu, exp_sig) in zip(outs, expected):
        assert out == exp_sig, f"sigGen tc {tcid} ({pname}, {iface}, extMu={ext_mu}): sig mismatch"
    print(f"PASS: ACVP ML-DSA-sigGen-FIPS204 ({len(expected)} vectors; {skipped_prehash} HashML-DSA preHash skipped)")
    return len(expected)


def test_sigver() -> int:
    data = json.load(open(os.path.join(VEC, "acvp_sigver.json")))
    cmds = []
    expected = []
    skipped_prehash = 0
    for grp in data["testGroups"]:
        ps = PS_MAP[grp["parameterSet"]]
        iface = grp.get("signatureInterface", "internal")
        prehash = grp.get("preHash", "pure")
        ext_mu = grp.get("externalMu", False)
        if prehash == "preHash":
            skipped_prehash += len(grp["tests"])
            continue
        pk = grp.get("pk", "").lower()
        for tc in grp["tests"]:
            tc_pk = tc.get("pk", pk).lower()
            sig = tc["signature"].lower()
            if ext_mu:
                cmds.append(f"VERIFY_MU {ps} {tc_pk} {h(tc['mu'])} {sig}")
            elif iface == "internal":
                cmds.append(f"VERIFY_INT {ps} {tc_pk} {h(tc['message'])} {sig}")
            else:
                ctx = tc.get("context", "")
                cmds.append(f"VERIFY_EXT {ps} {tc_pk} {h(tc['message'])} {h(ctx)} {sig}")
            expected.append((tc["tcId"], grp["parameterSet"], iface, ext_mu, bool(tc["testPassed"])))
    outs = run_batch(cmds)
    assert len(outs) == len(expected)
    for out, (tcid, pname, iface, ext_mu, exp_pass) in zip(outs, expected):
        got_pass = (out == "1")
        assert got_pass == exp_pass, (
            f"sigVer tc {tcid} ({pname}, {iface}, extMu={ext_mu}): expected {exp_pass}, got {got_pass}"
        )
    print(f"PASS: ACVP ML-DSA-sigVer-FIPS204 ({len(expected)} vectors; {skipped_prehash} HashML-DSA preHash skipped)")
    return len(expected)


def main() -> int:
    total = test_keygen() + test_siggen() + test_sigver()
    print(f"ALL {total} OFFICIAL NIST ACVP FIPS 204 VECTORS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
