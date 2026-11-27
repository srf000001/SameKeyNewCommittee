"""Threshold KEM, Feldman commitments and partial-decryption proofs over BLS12-381."""

import base64
import hashlib
import json
import os

from blst_group import G1, ZR

GROUP_BACKEND = "pyblst"
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

Q = 52435875175126190479447740508185965837690552500527637822603658699938581184513
G = G1.hash(b"committee-resharing/generator/v1")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def fresh_scalar():
    # Rejection sampling from the operating system, no deterministic test seed.
    while True:
        x = int.from_bytes(os.urandom(32), "big")
        if 0 < x < Q:
            return ZR(x)


def gs(point):
    return bytes(point.__getstate__()).hex()


def gd(value):
    if not isinstance(value, str) or len(value) != 96:
        raise ValueError("group_encoding_length")
    raw = bytes.fromhex(value)
    point = G1()
    point.__setstate__(raw)
    if gs(point) != value.lower():
        raise ValueError("noncanonical_group_encoding")
    return point


def sd(value):
    if not isinstance(value, str) or len(value) > 78 or not value.isdigit():
        raise ValueError("scalar_encoding")
    x = int(value)
    if not 0 <= x < Q:
        raise ValueError("scalar_range")
    return ZR(x)


def evaluate(coeffs, x):
    answer = ZR(0)
    for c in reversed(coeffs):
        answer = answer * ZR(x) + c
    return answer


def evaluate_commit(coeffs, x):
    answer = G1.identity()
    power = ZR(1)
    for c in coeffs:
        answer = answer * (c**power)
        power = power * ZR(x)
    return answer


def lagrange(xs, at=0):
    if len(xs) != len(set(xs)) or 0 in xs:
        raise ValueError("invalid_evaluation_points")
    result = []
    for x in xs:
        v = ZR(1)
        for y in xs:
            if x != y:
                v = v * (ZR(at) - ZR(y)) / (ZR(x) - ZR(y))
        result.append(v)
    return result


def challenge(ctx, u, v, d, a, b):
    message = {
        "domain": "committee-resharing/dleq/v1",
        "context": ctx,
        "G": gs(G),
        "U": gs(u),
        "V": gs(v),
        "D": gs(d),
        "A": gs(a),
        "B": gs(b),
    }
    return ZR(int.from_bytes(hashlib.sha256(canonical(message)).digest(), "big") % Q)


def prove(secret, u, ctx):
    v, d, w = G**secret, u**secret, fresh_scalar()
    a, b = G**w, u**w
    c = challenge(ctx, u, v, d, a, b)
    return {"D": gs(d), "A": gs(a), "B": gs(b), "z": str(int(w + c * secret))}


def verify(v, u, proof, ctx):
    try:
        d, a, b, z = gd(proof["D"]), gd(proof["A"]), gd(proof["B"]), sd(proof["z"])
        if u == G1.identity():
            return False
        c = challenge(ctx, u, v, d, a, b)
        return G**z == a * (v**c) and u**z == b * (d**c)
    except (KeyError, ValueError, TypeError, OverflowError):
        return False


def b64(x):
    return base64.b64encode(x).decode("ascii")


def unb64(x):
    return base64.b64decode(x, validate=True)


def aead_encrypt(key, plain, aad):
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plain)
    return {"nonce": b64(nonce), "ciphertext": b64(ciphertext), "tag": b64(tag)}


def aead_decrypt(key, obj, aad):
    cipher = AES.new(key, AES.MODE_GCM, nonce=unb64(obj["nonce"]))
    cipher.update(aad)
    return cipher.decrypt_and_verify(unb64(obj["ciphertext"]), unb64(obj["tag"]))


def wrap_key(point, group, key_id):
    # Stable group/key ID only. Changing the serving epoch must not change KDF.
    return HKDF(
        bytes.fromhex(gs(point)),
        32,
        hashlib.sha256(b"committee-resharing/kem/v1").digest(),
        SHA256,
        context=canonical({"group": group, "key_id": key_id}),
    )


def encrypt_record(public_key, group, key_id, record_id, plaintext):
    x = gd(public_key)
    if x == G1.identity():
        raise ValueError("identity_public_key")
    r, dek = fresh_scalar(), os.urandom(32)
    u, shared = G**r, x**r
    aad = canonical({"group": group, "key_id": key_id, "record_id": record_id})
    return {
        "group": group,
        "key_id": key_id,
        "record_id": record_id,
        "U": gs(u),
        "wrapped_dek": aead_encrypt(wrap_key(shared, group, key_id), dek, aad),
        "payload": aead_encrypt(dek, plaintext, aad),
    }


def combine_and_unwrap(record, state, responses, minimum=None):
    threshold = state["threshold"] if minimum is None else minimum
    if threshold != state["threshold"]:
        raise ValueError("threshold_cannot_be_overridden")
    valid = {}
    u = gd(record["U"])
    for response in responses:
        node = response.get("node")
        if node not in state["members"] or node in valid:
            continue
        expected = {
            "group": state["group"],
            "epoch": state["epoch"],
            "state_digest": state["state_digest"],
            "record_digest": digest(record),
            "request_id": response.get("request_id"),
            "node": node,
        }
        if response.get("context") != expected or not isinstance(expected["request_id"], str):
            continue
        if verify(gd(state["verifiers"][node]), u, response.get("proof", {}), expected):
            valid[node] = gd(response["proof"]["D"])
    if len(valid) < threshold:
        raise ValueError("insufficient_valid_distinct_partials")
    selected = sorted(valid)[:threshold]
    xs = [state["members"].index(n) + 1 for n in selected]
    point = G1.identity()
    for node, coefficient in zip(selected, lagrange(xs)):
        point = point * (valid[node] ** coefficient)
    aad = canonical({k: record[k] for k in ["group", "key_id", "record_id"]})
    return aead_decrypt(
        wrap_key(point, record["group"], record["key_id"]), record["wrapped_dek"], aad
    )


def combine_and_decrypt(record, state, responses, minimum=None):
    dek = combine_and_unwrap(record, state, responses, minimum)
    # Preserve the original payload AAD when rotating only the DEK envelope.
    aad = canonical(
        {
            "group": record["group"],
            "record_id": record["record_id"],
            "key_id": record.get("payload_key_id", record["key_id"]),
        }
    )
    return aead_decrypt(dek, record["payload"], aad)


def rewrap_record(record, state, responses, new_public_key, new_key_id):
    import copy

    dek = combine_and_unwrap(record, state, responses)
    x, r = gd(new_public_key), fresh_scalar()
    if x == G1.identity():
        raise ValueError("identity_public_key")
    result = copy.deepcopy(record)
    result["payload_key_id"] = record.get("payload_key_id", record["key_id"])
    result["key_id"], result["U"] = new_key_id, gs(G**r)
    aad = canonical({k: result[k] for k in ["group", "key_id", "record_id"]})
    result["wrapped_dek"] = aead_encrypt(wrap_key(x**r, result["group"], new_key_id), dek, aad)
    return result
