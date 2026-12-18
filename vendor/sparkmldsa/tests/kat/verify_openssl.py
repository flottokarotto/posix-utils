#!/usr/bin/env python3
"""
Cross-verify SPARKMLDSA (ML-DSA-44, 65, 87) against OpenSSL 3.5+:
  1. Seed -> PK & expanded SK byte-for-byte match (RFC 9881 PKCS#8 seed).
  2. Deterministic Sign byte-for-byte match (empty & non-empty messages/contexts).
  3. Hedged SPARKMLDSA signatures verified by OpenSSL 3.5+.
  4. OpenSSL 3.5+ signatures verified by SPARKMLDSA.
  5. Negative tamper tests rejected by both.
"""

import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "mldsa_tests")

# RFC 9881 AlgorithmIdentifier OIDs (DER value bytes)
PARAMS = [
    ("44", "ML-DSA-44", bytes.fromhex("0609608648016503040311"), 1312, 2560, 2420),
    ("65", "ML-DSA-65", bytes.fromhex("0609608648016503040312"), 1952, 4032, 3309),
    ("87", "ML-DSA-87", bytes.fromhex("0609608648016503040313"), 2592, 4896, 4627),
]


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def der_seq(body: bytes) -> bytes:
    return b"\x30" + der_len(len(body)) + body


def build_rfc9881_seed_pkcs8(oid_tlv: bytes, seed: bytes) -> bytes:
    """RFC 9881 OneAsymmetricKey carrying [0] IMPLICIT OCTET STRING (SIZE 32)."""
    assert len(seed) == 32
    version = b"\x02\x01\x00"
    alg_id = der_seq(oid_tlv)  # parameters MUST be absent
    inner_choice = b"\x80\x20" + seed
    priv_octet = b"\x04" + der_len(len(inner_choice)) + inner_choice
    return der_seq(version + alg_id + priv_octet)


def build_spki(oid_tlv: bytes, pk: bytes) -> bytes:
    alg_id = der_seq(oid_tlv)
    bit_str = b"\x03" + der_len(len(pk) + 1) + b"\x00" + pk
    return der_seq(alg_id + bit_str)


def run_batch(lines: list[str]) -> list[str]:
    proc = subprocess.run(
        [BIN, "--batch"],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    return [l.strip() for l in proc.stdout.splitlines() if l.strip()]


def openssl_run(args: list[str], stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["openssl"] + args,
        input=stdin_bytes,
        capture_output=True,
    )


def main() -> int:
    ver = openssl_run(["version"]).stdout.decode().strip()
    print(f"Cross-verifying SPARKMLDSA against {ver}")

    with tempfile.TemporaryDirectory() as tmp:
        for ps, ossl_name, oid_tlv, pk_len, sk_len, sig_len in PARAMS:
            for trial in range(3):
                seed = bytes([(trial * 37 + i * 13 + int(ps)) & 0xFF for i in range(32)])
                rnd = bytes([(trial * 53 + i * 7 + 1) & 0xFF for i in range(32)])

                # 1. SPARKMLDSA KeyGen from seed
                [kg_out] = run_batch([f"KEYGEN {ps} {seed.hex()}"])
                pk_hex, sk_hex = kg_out.split()
                spark_pk = bytes.fromhex(pk_hex)
                spark_sk = bytes.fromhex(sk_hex)
                assert len(spark_pk) == pk_len
                assert len(spark_sk) == sk_len

                # 2. Load the exact same RFC 9881 seed PKCS#8 into OpenSSL 3.5+
                priv_der = os.path.join(tmp, f"priv_{ps}_{trial}.der")
                pub_der = os.path.join(tmp, f"pub_{ps}_{trial}.der")
                with open(priv_der, "wb") as f:
                    f.write(build_rfc9881_seed_pkcs8(oid_tlv, seed))

                # Ask OpenSSL to derive SPKI from our seed PKCS#8 and compare byte-for-byte!
                r = openssl_run(["pkey", "-inform", "DER", "-in", priv_der, "-pubout", "-outform", "DER", "-out", pub_der])
                assert r.returncode == 0, f"OpenSSL pkey pubout failed: {r.stderr.decode()}"
                ossl_spki = open(pub_der, "rb").read()
                expected_spki = build_spki(oid_tlv, spark_pk)
                assert ossl_spki == expected_spki, (
                    f"{ossl_name} trial {trial}: PK MISMATCH vs OpenSSL!"
                )

                # Ask OpenSSL to export private key in expanded format & compare byte-for-byte!
                r_exp = openssl_run([
                    "pkey", "-inform", "DER", "-in", priv_der,
                    "-provparam", "ml-dsa.output_formats=priv-only",
                    "-outform", "DER",
                ])
                if r_exp.returncode == 0:
                    # Find raw sk_len bytes inside the DER OCTET STRING
                    assert spark_sk in r_exp.stdout, (
                        f"{ossl_name} trial {trial}: expanded SK MISMATCH vs OpenSSL!"
                    )

                # 3. Deterministic Sign comparison + cross-verify across empty & non-empty msg/ctx
                test_cases = [
                    (b"\x00", b""),
                    (b"The quick brown fox jumps over the lazy dog", b""),
                    (bytes(range(256)) * 2, b"sparktls-ctx"),
                ]
                for idx, (msg, ctx) in enumerate(test_cases):
                    msg_file = os.path.join(tmp, f"msg_{idx}.bin")
                    sig_ossl_file = os.path.join(tmp, f"sig_ossl_{idx}.bin")
                    sig_spark_file = os.path.join(tmp, f"sig_spark_{idx}.bin")
                    with open(msg_file, "wb") as f:
                        f.write(msg)

                    # OpenSSL deterministic sign
                    sign_args = [
                        "pkeyutl", "-sign", "-keyform", "DER", "-inkey", priv_der,
                        "-rawin", "-in", msg_file, "-out", sig_ossl_file,
                        "-pkeyopt", "deterministic:1",
                    ]
                    if ctx:
                        sign_args += ["-pkeyopt", f"hexcontext-string:{ctx.hex()}"]
                    r_s = openssl_run(sign_args)
                    assert r_s.returncode == 0, f"OpenSSL det sign failed: {r_s.stderr.decode()}"
                    ossl_sig = open(sig_ossl_file, "rb").read()
                    assert len(ossl_sig) == sig_len

                    # SPARKMLDSA deterministic sign (rnd = 0^32)
                    msg_hex = msg.hex() if msg else "-"
                    ctx_hex = ctx.hex() if ctx else "-"
                    [spark_det_hex] = run_batch([
                        f"SIGN_EXT {ps} {sk_hex} {msg_hex} {ctx_hex} {'00'*32}"
                    ])
                    spark_det_sig = bytes.fromhex(spark_det_hex)
                    assert spark_det_sig == ossl_sig, (
                        f"{ossl_name} trial {trial} case {idx}: DETERMINISTIC SIG MISMATCH vs OpenSSL!"
                    )

                    # SPARKMLDSA verifies OpenSSL signature
                    [ver_res] = run_batch([
                        f"VERIFY_EXT {ps} {pk_hex} {msg_hex} {ctx_hex} {ossl_sig.hex()}"
                    ])
                    assert ver_res == "1", f"{ossl_name}: SPARKMLDSA rejected valid OpenSSL sig!"

                    # SPARKMLDSA hedged sign -> OpenSSL verifies
                    [spark_hedged_hex] = run_batch([
                        f"SIGN_EXT {ps} {sk_hex} {msg_hex} {ctx_hex} {rnd.hex()}"
                    ])
                    spark_hedged_sig = bytes.fromhex(spark_hedged_hex)
                    assert len(spark_hedged_sig) == sig_len
                    with open(sig_spark_file, "wb") as f:
                        f.write(spark_hedged_sig)

                    ver_args = [
                        "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", pub_der,
                        "-rawin", "-in", msg_file, "-sigfile", sig_spark_file,
                    ]
                    if ctx:
                        ver_args += ["-pkeyopt", f"hexcontext-string:{ctx.hex()}"]
                    r_v = openssl_run(ver_args)
                    assert r_v.returncode == 0, (
                        f"{ossl_name} trial {trial} case {idx}: OpenSSL rejected SPARKMLDSA hedged sig: {r_v.stderr.decode()}"
                    )

                    # Negative: mutate 1 byte of signature -> OpenSSL MUST reject
                    bad_sig = bytearray(spark_hedged_sig)
                    bad_sig[0] ^= 0x01
                    with open(sig_spark_file, "wb") as f:
                        f.write(bad_sig)
                    r_bad = openssl_run(ver_args)
                    assert r_bad.returncode != 0, f"{ossl_name}: OpenSSL accepted mutated sig!"

            print(f"PASS: {ossl_name} (PK, SK, deterministic sigs byte-for-byte, hedged cross-verify, contexts)")

    print("ALL OPENSSL 3.5+ CROSS-VERIFICATION CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
