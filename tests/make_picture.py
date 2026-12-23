# SPDX-FileCopyrightText: 2026 Peter Watkins
# SPDX-License-Identifier: Apache-2.0

"""A small PNG with a signed history, made from nothing with throwaway keys, for the tests.

Step 1: created by software. Step 2: published, signed by studio.example as creator (its credential is from firm.example)
and by its AI agent, helper.studio.example. Everything is dated 2020, so it all expired long ago by today's clock."""

import datetime as dt
import json
import struct
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import verify as v

DAY, T0 = 86400, 1_577_836_800
SIGNED = T0 + 10 * DAY
AGENT_ROLE = "org.example.delegated_agent.draft"
CONTEXT = {"Iptc4xmpExt": "http://iptc.org/std/Iptc4xmpExt/2008-02-29/", "xmp": "http://ns.adobe.com/xap/1.0/"}


# ---- DIDs and credentials


def key(n):
    return Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)


def mk(k):
    return "z" + v.b58(b"\xed\x01" + k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def enc(x):
    return v.b64u_enc(json.dumps(x).encode())


def jwt(k, header, payload):
    s = f"{enc(header)}.{enc(payload)}"
    return f"{s}.{v.b64u_enc(k.sign(s.encode()))}"


def entry(e, previous, n, k):
    e = dict(e)
    e["versionId"] = previous
    e["versionId"] = f"{n}-{v.multihash(v.jcs(e))}"
    proof = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "proofPurpose": "assertionMethod",
             "verificationMethod": f"did:key:{mk(k)}#{mk(k)}", "created": e["versionTime"]}
    value = "z" + v.b58(k.sign(v.sha256(v.jcs(proof)) + v.sha256(v.jcs(e))))
    return {**e, "proof": [{**proof, "proofValue": value}]}


def make_did(root, first, second, domain):
    """A DID whose key is `first`, then from T0 + 20 days `second`"""
    r1, r2 = key(root), key(root + 1)

    def state(did, k):
        return {"id": did, "alsoKnownAs": [f"https://{domain}"], "assertionMethod": ["#k"], "authentication": ["#k"],
                "verificationMethod": [{"id": f"{did}#k", "type": "Multikey", "publicKeyMultibase": mk(k)}]}

    e = {"versionId": "{SCID}", "versionTime": v.show(T0), "state": state(f"did:webvh:{{SCID}}:keys.{domain}", first),
         "parameters": {"method": "did:webvh:1.0", "scid": "{SCID}", "updateKeys": [mk(r1)],
                        "nextKeyHashes": [v.multihash(mk(r2).encode())]}}
    scid = v.multihash(v.jcs(e))
    e = json.loads(json.dumps(e).replace("{SCID}", scid))
    did = e["state"]["id"]
    one = entry(e, scid, 1, r1)
    two = entry({"versionTime": v.show(T0 + 20 * DAY), "state": state(did, second),
                 "parameters": {"updateKeys": [mk(r2)], "nextKeyHashes": []}}, one["versionId"], 2, r2)
    return did, [one, two]


def lines(log):
    return "".join(json.dumps(e) + "\n" for e in log)


def status_token(k, claims, bits=bytes(4)):
    lst = {"bits": 1, "lst": v.b64u_enc(zlib.compress(bits))}
    return jwt(k, {"alg": "EdDSA", "typ": "statuslist+jwt", "kid": "#k"}, {**claims, "status_list": lst})


# ---- C2PA: CBOR, JUMBF, certificates, time stamps


def cbor(x):
    if x is None or isinstance(x, bool):
        return {None: b"\xf6", True: b"\xf5", False: b"\xf4"}[x]
    if isinstance(x, int):
        return v.cbor_head(0, x) if x >= 0 else v.cbor_head(1, -1 - x)
    if isinstance(x, bytes):
        return v.cbor_bytes(x)
    if isinstance(x, str):
        return v.cbor_head(3, len(x.encode())) + x.encode()
    if isinstance(x, list):
        return v.cbor_head(4, len(x)) + b"".join(cbor(i) for i in x)
    if isinstance(x, dict):
        return v.cbor_head(5, len(x)) + b"".join(cbor(k) + cbor(i) for k, i in x.items())
    return v.cbor_head(6, x.n) + cbor(x.value)


def raw(kind, data):
    return struct.pack(">I4s", len(data) + 8, kind) + data


def box(kind, label, *content):
    return raw(b"jumb", raw(b"jumd", v.c2pa_kind(kind) + b"\x03" + label.encode() + b"\0") + b"".join(content))


def certificate(name, k, eku):
    n = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, name)])
    day = dt.datetime.fromtimestamp(T0, dt.timezone.utc)
    return (
        x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(77)
        .not_valid_before(day - dt.timedelta(days=30)).not_valid_after(day + dt.timedelta(days=300))
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=True)
        .sign(k, hashes.SHA256()).public_bytes(Encoding.DER)
    )


SEAL_KEY = ec.generate_private_key(ec.SECP256R1())
SEAL = certificate("Test Seal", SEAL_KEY, x509.ObjectIdentifier("1.3.6.1.5.5.7.3.4"))
CLOCK_KEY = rsa.generate_private_key(65537, 2048)
CLOCK = certificate("Test Clock", CLOCK_KEY, x509.oid.ExtendedKeyUsageOID.TIME_STAMPING)


def der(tag, *parts):
    b = b"".join(parts)
    n = len(b)
    size = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + b


def time_stamp(stamped, at=SIGNED):
    """An RFC 3161 token"""
    sha256 = der(0x30, der(6, next(k for k, x in v.OIDS.items() if x[0] == "sha256")))
    t = dt.datetime.fromtimestamp(at, dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode()
    info = der(0x30, der(2, b"\x01"), der(6, b"\x2a\x03"), der(0x30, sha256, der(4, v.sha256(stamped))),
               der(2, b"\x05"), der(0x18, t))
    content_type = der(0x30, der(6, bytes.fromhex("2a864886f70d010903")), der(0x31, der(6, v.TST_INFO)))
    attrs = content_type + der(0x30, der(6, v.MESSAGE_DIGEST), der(0x31, der(4, v.sha256(info))))
    sig = CLOCK_KEY.sign(der(0x31, attrs), padding.PKCS1v15(), hashes.SHA256())
    issuer = x509.load_der_x509_certificate(CLOCK).issuer.public_bytes()
    rsa_key = der(0x30, der(6, bytes.fromhex("2a864886f70d010101")), der(5))
    signer = der(0x30, der(2, b"\x01"), der(0x30, issuer, der(2, bytes([77]))), sha256, der(0xA0, attrs), rsa_key, der(4, sig))
    signed = der(0x30, der(2, b"\x03"), der(0x31, sha256), der(0x30, der(6, v.TST_INFO), der(0xA0, der(4, info))),
                 der(0xA0, CLOCK), der(0x31, signer))
    return der(0x30, der(6, v.SIGNED_DATA), der(0xA0, signed))


def manifest(label, claim, assertions, at=SIGNED):
    """A signed manifest of these (label, box) assertions"""
    refs = [{"url": f"self#jumbf=c2pa.assertions/{n}", "hash": v.sha256(b[8:])} for n, b in assertions]
    claim = cbor({**claim, "alg": "sha256", "signature": f"self#jumbf=/c2pa/{label}/c2pa.signature",
                  "claim_generator_info": {"name": "test"}, "instanceID": "xmp:iid:1", "created_assertions": refs})
    protected = cbor({1: -7, 33: SEAL})
    r, s = decode_dss_signature(SEAL_KEY.sign(v.cbor_array("Signature1", protected, b"", claim), ec.ECDSA(hashes.SHA256())))
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    token = time_stamp(v.cbor_array("CounterSignature", protected, b"", v.cbor_bytes(sig)), at)
    cose = cbor(v.Tag(18, [protected, {"sigTst2": {"tstTokens": [{"val": token}]}}, None, sig]))
    return box(b"c2ma", label, box(b"c2as", "c2pa.assertions", *(b for _, b in assertions)),
               box(b"c2cl", "c2pa.claim.v2", raw(b"cbor", claim)), box(b"c2cs", "c2pa.signature", raw(b"cbor", cose)))


def assertion(label, value):
    return label, box(b"cbor", label, raw(b"cbor", cbor(value)))


def json_assertion(label, value):
    return label, box(b"json", label, raw(b"json", json.dumps(value).encode()))


# ---- The picture


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


HEAD = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
ROWS = b"".join(b"\0" + bytes((x * y * 7 + x) % 256 for x in range(64 * 3)) for y in range(64))
TAIL = chunk(b"IDAT", zlib.compress(ROWS)) + chunk(b"IEND", b"")


def hard_binding(left_out):
    return assertion("c2pa.hash.data", {"exclusions": [{"start": len(HEAD), "length": left_out}], "alg": "sha256",
                                        "name": "jumbf manifest", "hash": v.sha256(HEAD + TAIL), "pad": bytes(8)})


def action(name, source=None, said=None, opened=None):
    a = {"action": name, "softwareAgent": {"name": "Test Software"}}
    a.update({"digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/" + source} if source else {})
    a.update({"description": said} if said else {})
    before = [{"action": "c2pa.opened", "parameters": {"ingredients": [opened]}}] if opened else []
    return assertion("c2pa.actions.v2", {"actions": before + [a]})


class Signers:
    """firm.example, studio.example and the studio's agent, helper, with their records"""

    def __init__(self):
        self.issuer, self.issuer_log = make_did(10, key(1), key(3), "firm.example")
        self.holder, self.holder_log = make_did(20, key(2), key(4), "studio.example")
        self.links = {"firm.example": self.issuer, "studio.example": self.holder}
        self.logs = {self.issuer: lines(self.issuer_log), self.holder: lines(self.holder_log)}
        self.uris = {self.issuer: "https://keys.firm.example/status/2", self.holder: "https://keys.studio.example/status/1"}

    def records(self):
        issuers = ((self.issuer, key(1)), (self.holder, key(2)))
        dates = {"iat": SIGNED - 3600, "exp": SIGNED + DAY}
        return {
            "did_logs": [{"did": did, "handle": d, "did_jsonl": self.logs[did]} for d, did in self.links.items()],
            "status_lists": [{"uri": self.uris[d], "token": status_token(k, {"iss": d, "sub": self.uris[d], **dates})}
                             for d, k in issuers],
        }

    def identity(self, label, role, refs):
        """A cawg.identity assertion over these assertions"""
        agent = role == AGENT_ROLE
        payload = {"referenced_assertions": refs, "sig_type": "org.example.sd_jwt_presentation", "role": [role]}
        entry_ = enc({"type": "urn:example:transaction-data:c2pa-asset", "credential_ids": ["c0"], "role": role,
                      "signer_payload_sha256": v.b64u_enc(v.sha256(cbor(payload)))})
        iss, k = (self.holder, key(2)) if agent else (self.issuer, key(1))
        hk = key(5) if agent else key(2)
        cred = {"iss": iss, "exp": SIGNED + DAY, "status": {"status_list": {"idx": 3, "uri": self.uris[iss]}},
                "vct": "https://firm.example/types/" + ("agent-badge" if agent else "work-order"),
                "cnf": {"kid": f"did:key:{mk(hk)}#{mk(hk)}" if agent else f"{self.holder}#k"}}
        cred.update({"agent": "helper"} if agent else {})
        shown = jwt(k, {"alg": "EdDSA", "typ": "dc+sd-jwt", "kid": "#k"}, cred) + "~"
        bound = {"iat": SIGNED - 60, "nonce": "n", "aud": "a", "sd_hash": v.b64u_enc(v.sha256(shown.encode())),
                 "transaction_data_hashes": [v.b64u_enc(v.sha256(entry_.encode()))], "transaction_data_hashes_alg": "sha-256"}
        signature = {"presentation": shown + jwt(hk, {"alg": "EdDSA", "typ": "kb+jwt"}, bound), "transaction_data": [entry_]}
        return assertion(label, {"signer_payload": payload, "signature": cbor(signature), "pad1": bytes(16)})


def make_picture():
    """The file's bytes, and its signers"""
    who = Signers()
    first = manifest("urn:c2pa:first", {"dc:title": "original.png"},
                     [action("c2pa.created", "digitalCreation"), hard_binding(0)], SIGNED - DAY)
    names = [{v.NAMES + "Name": "helper.studio.example", v.NAMES + "Role": [AGENT_ROLE]},
             {v.NAMES + "Name": "studio.example", v.NAMES + "Role": ["cawg.creator"], "xmp:Identifier": [who.holder]}]
    at = "self#jumbf=/c2pa/urn:c2pa:first"
    seal = v.Box(first[8:]).get("c2pa.signature").body
    ingredient = assertion("c2pa.ingredient.v3", {
        "dc:title": "original.png", "dc:format": "image/png", "relationship": "parentOf",
        "activeManifest": {"url": at, "hash": v.sha256(first[8:])},
        "claimSignature": {"url": f"{at}/c2pa.signature", "hash": v.sha256(seal)},
        "validationResults": {"activeManifest": {"success": [], "informational": [], "failure": []}},
    })
    opened = {"url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3", "hash": v.sha256(ingredient[1][8:])}
    size = 0
    while True:
        common = [
            ingredient,
            action("c2pa.published", said="Checked it and published it.", opened=opened),
            json_assertion("cawg.metadata", {"@context": CONTEXT, v.NAMES + "Contributor": names}),
            assertion("org.example.evidence", who.records()),
            hard_binding(size),
        ]
        refs = [{"url": f"self#jumbf=c2pa.assertions/{n}", "hash": v.sha256(b[8:])} for n, b in common]
        ids = [who.identity("cawg.identity", AGENT_ROLE, refs), who.identity("cawg.identity__1", "cawg.creator", refs)]
        last = manifest("urn:c2pa:last", {"dc:title": "final.png"}, common + ids)
        store = chunk(b"caBX", box(b"c2pa", "c2pa", first, last))
        if len(store) == size:
            return HEAD + store + TAIL, who
        size = len(store)
