#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Peter Watkins
# SPDX-License-Identifier: Apache-2.0

"""What is this picture, and who made it? Checks the Content Credentials (C2PA) in a PNG or JPEG.

    python3 verify.py picture.png             a report for a person, in Markdown
    python3 verify.py --online picture.png    also ask each domain whether the identity is really its own
    python3 verify.py --json picture.png      everything, as JSON

A PDF works too, if the signed picture is attached inside it: apps that convert pictures leave a PDF's attachments alone.

One file. It needs Python 3.9 or later and the `cryptography` package. It uses the network only with --online.
If the C2PA project's own library is installed (`pip install c2pa-python`), its answer is asked for as well.

Every rule here comes from a public specification; STANDARDS.md says which, and names the few labels that no
specification defines yet. The sections below follow the order of the checks:

    1  finding the manifest in the file        PNG, JPEG, JUMBF (ISO 19566-5), CBOR (RFC 8949)
    2  the C2PA manifest itself                hashes, COSE signature (RFC 9052), time stamp (RFC 3161)
    3  the DIDs of the signers                 did:webvh 1.0, W3C Data Integrity (eddsa-jcs-2022), JCS (RFC 8785)
    4  the signers' credentials                SD-JWT (RFC 9901), SD-JWT VC, Token Status List
    5  the CAWG identity assertions            CAWG Identity Assertion, OpenID4VP transaction data
    6  the domains, asked online               DNS and HTTPS
    7  the report

Exit code: 0 verified, 1 a check failed, 2 nothing failed but not everything could be checked.
"""

import argparse
import base64
import binascii
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import unicodedata
import urllib.parse
import urllib.request
import zlib

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
except ImportError:
    sys.exit("verify.py needs the `cryptography` package: pip install cryptography")

HERE = os.path.dirname(os.path.abspath(__file__))
# The C2PA list of who may sign, and the interim one it replaced (frozen on 2026-01-01, and still in use)
TRUST_LISTS = {"the C2PA trust list": "C2PA-TRUST-LIST.pem", "the interim C2PA trust list": "INTERIM-TRUST-LIST.pem"}
MAX_FILE = 200 * 1024 * 1024


class Bad(Exception):
    """A check that failed, and why"""


def need(ok, why):
    if not ok:
        raise Bad(why)


def sha256(b):
    return hashlib.sha256(b).digest()


def b64u(s):
    """base64url without padding, strictly"""
    need(isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_-]*", s), "not base64url")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except binascii.Error:
        raise Bad("not base64url")


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load_json(s):
    """JSON in which no name is given twice"""

    def once(pairs):
        d = dict(pairs)
        need(len(d) == len(pairs), "JSON with a name given twice")
        return d

    try:
        return json.loads(s, object_pairs_hook=once)
    except (ValueError, RecursionError):
        raise Bad("not JSON")


def when(s):
    """An RFC 3339 time, as seconds"""
    try:
        t = dt.datetime.fromisoformat(re.sub(r"\.\d+", "", s).replace("Z", "+00:00"))
        need(t.tzinfo, f"{s} has no time zone")
        return int(t.timestamp())
    except (ValueError, TypeError):
        raise Bad(f"{s!r} isn't a time")


def show(t):
    try:
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError, TypeError):
        return str(t)


# ---------------------------------------------------------------- 1. finding the manifest in the file


def attached_picture(pdf):
    """The one PNG or JPEG attached inside a PDF, exactly as it was attached (ISO 32000, embedded file streams)"""
    need(not re.search(rb"/Encrypt\b", pdf), "the PDF is encrypted, so what's attached can't be read")
    found = []
    for m in re.finditer(rb"/Type\s*/EmbeddedFile\b", pdf):
        start = pdf.rfind(b" obj", 0, m.start())
        at = re.compile(rb"stream\r?\n").search(pdf, m.end())
        need(start >= 0 and at and at.start() - start < 4096, "the PDF's attachment can't be read")
        head = pdf[start : at.start()]
        need(b"endobj" not in head, "the PDF's attachment can't be read")
        # Its own length, not the one in /Params: a direct number, or else up to the stream's end
        size = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)\b", head)
        end = at.end() + int(size.group(1)) if size else pdf.find(b"endstream", at.end())
        need(at.end() <= end and re.match(rb"\s*endstream", pdf[end : end + 16]), "the PDF's attachment can't be read")
        body = pdf[at.end() : end]
        if b"/Filter" in head:
            need(re.search(rb"/Filter\s*\[?\s*/FlateDecode\s*\]?\s*[/>]", head) and b"/DecodeParms" not in head,
                 "the PDF's attachment is packed in a way this tool doesn't read")
            z = zlib.decompressobj()
            try:
                body = z.decompress(body, MAX_FILE)
            except zlib.error:
                raise Bad("the PDF's attachment can't be unpacked")
            need(z.eof, "the PDF's attachment is cut off or too large")
        if body[:8] == b"\x89PNG\r\n\x1a\n" or body[:2] == b"\xff\xd8":
            found.append(body)
    need(found, "this PDF has no PNG or JPEG attached inside it, and this tool doesn't read a PDF's own credentials")
    need(len(found) == 1, "the PDF has more than one picture attached, so it isn't clear which one is meant")
    return found[0]


def read_store(data):
    """The C2PA manifest store in a PNG or JPEG, and the byte ranges of the file it takes up"""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        p, found = 8, []
        while p + 12 <= len(data):
            n, kind = struct.unpack(">I4s", data[p : p + 8])
            if kind == b"caBX":
                found.append((data[p + 8 : p + 8 + n], (p, p + 12 + n)))
            p += 12 + n
        need(len(found) <= 1, "the PNG has more than one C2PA manifest store")
        return (found[0][0], [found[0][1]]) if found else (None, [])
    if data[:2] == b"\xff\xd8":
        p, parts, ranges = 2, {}, []
        while p + 4 <= len(data) and data[p] == 0xFF:
            marker = data[p + 1]
            if marker == 0xFF:
                p += 1
                continue
            if marker in (0xDA, 0xD9):
                break
            n = struct.unpack(">H", data[p + 2 : p + 4])[0]
            seg = data[p + 4 : p + 2 + n]
            # JPEG XT boxes in APP11: "JP", box instance, sequence number, then the box, whose header each part repeats
            if marker == 0xEB and seg[:2] == b"JP" and seg[12:16] == b"jumb":
                box, seq = struct.unpack(">HI", seg[2:8])
                parts.setdefault(box, {})[seq] = seg[8:]
                ranges.append((box, (p, p + 2 + n)))
            p += 2 + n
        stores = []
        for box, by_seq in parts.items():
            keys = sorted(by_seq)
            store = by_seq[keys[0]] + b"".join(by_seq[k][8:] for k in keys[1:])
            if b"c2pa\0" in store[:64]:
                stores.append((store, [r for b, r in ranges if b == box]))
        need(len(stores) <= 1, "the JPEG has more than one C2PA manifest store")
        return stores[0] if stores else (None, [])
    raise Bad("this tool reads a PNG, a JPEG, or a PDF with one attached, and this is none of them")


def remote_manifest(data):
    """The address of a manifest kept elsewhere, if the file's XMP gives one"""
    m = re.search(rb'dcterms:provenance[=>]\s*"?(https?://[^"<\s]{1,500})', data)
    return m.group(1).decode("ascii", "replace") if m else None


class Box:
    """A JUMBF superbox: its label, its content as hashed (all after its header), and the boxes in it"""

    def __init__(self, body, depth=0):
        need(depth < 8, "JUMBF nested too deep")
        self.body, self.label, self.kind, self.boxes, self.content = body, "", b"", [], []
        for kind, inner in Box.split(body):
            if kind == b"jumd":
                # Its flags: it can be asked for and has a label, and may have a salt. C2PA boxes use no others
                need(len(inner) > 17 and inner[16] in (0x03, 0x13), "a JUMBF box with odd flags")
                self.kind = inner[:16]
                if len(inner) > 17 and inner[16] & 2:
                    self.label = inner[17:].split(b"\0", 1)[0].decode("utf-8", "replace")
            elif kind == b"jumb":
                self.boxes.append(Box(inner, depth + 1))
            else:
                self.content.append((kind, inner))

    @staticmethod
    def split(b):
        p = 0
        while p + 8 <= len(b):
            n, kind = struct.unpack(">I4s", b[p : p + 8])
            head = 8
            if n == 1:
                need(p + 16 <= len(b), "a JUMBF box is cut off")
                n, head = struct.unpack(">Q", b[p + 8 : p + 16])[0], 16
            elif n == 0:
                n = len(b) - p
            need(n >= head and p + n <= len(b), "a JUMBF box is cut off")
            yield kind, b[p + head : p + n]
            p += n

    def get(self, label):
        found = [b for b in self.boxes if b.label == label]
        need(len(found) <= 1, f"{label} is there twice")
        return found[0] if found else None

    def first(self, kind):
        return next((c for k, c in self.content if k == kind), None)


# What C2PA boxes say they are: four letters, then the same twelve bytes
def c2pa_kind(letters):
    return letters + bytes.fromhex("00110010800000aa00389b71")


class Tag:
    def __init__(self, n, value):
        self.n, self.value = n, value


class Cbor:
    """A CBOR reader (RFC 8949). It keeps where each top-level map member's value lies, since some hashes are of the
    bytes as they were written"""

    def __init__(self, b):
        self.b, self.p, self.spans = b, 0, {}

    @classmethod
    def read(cls, b):
        try:
            c = cls(b)
            v = c.item(0)
        except (IndexError, struct.error, UnicodeDecodeError, TypeError, RecursionError):
            raise Bad("not CBOR")
        need(c.p == len(b), "bytes after the CBOR")
        c.value = v
        return c

    def take(self, n):
        need(self.p + n <= len(self.b), "the CBOR is cut off")
        self.p += n
        return self.b[self.p - n : self.p]

    def item(self, depth):
        need(depth < 64, "CBOR nested too deep")
        first = self.take(1)[0]
        major, low = first >> 5, first & 31
        if major == 7:
            if low in (20, 21, 22, 23):
                return {20: False, 21: True}.get(low)
            if low in (25, 26, 27):
                fmt = {25: ">e", 26: ">f", 27: ">d"}[low]
                return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]
            if low == 31:
                return StopIteration
            raise Bad("CBOR with a simple value this doesn't know")
        if low < 24:
            n = low
        elif low < 28:
            n = int.from_bytes(self.take(1 << (low - 24)), "big")
        else:
            need(low == 31 and major in (2, 3, 4, 5), "not CBOR")
            n = None
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major in (2, 3):
            if n is None:
                parts = []
                while (x := self.item(depth + 1)) is not StopIteration:
                    parts.append(x)
                return (b"" if major == 2 else "").join(parts)
            b = self.take(n)
            return b if major == 2 else b.decode()
        if major == 6:
            return Tag(n, self.item(depth + 1))
        out, i = ([] if major == 4 else {}), 0
        while n is None or i < n:
            i += 1
            k = self.item(depth + 1)
            if k is StopIteration:
                break
            if major == 4:
                out.append(k)
                continue
            start = self.p
            v = self.item(depth + 1)
            need(k not in out, "a CBOR map with a key given twice")
            out[k] = v
            if depth == 0:
                self.spans[k] = self.b[start : self.p]
        return out


# ---------------------------------------------------------------- 2. the C2PA manifest itself


def ref_label(url):
    return str(url).rsplit("/", 1)[-1]


HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def digest_of(alg, *parts):
    need(alg in HASHES, f"a hash this doesn't know: {alg}")
    h = HASHES[alg]()
    for p in parts:
        h.update(p)
    return h.digest()


def check_key(key, sig, signed, h, pss=False):
    """An RSA or ECDSA signature in the form certificates use"""
    if isinstance(key, rsa.RSAPublicKey):
        need(key.key_size >= 2048, "an RSA key that is too short")
        pad = padding.PSS(padding.MGF1(h), h.digest_size) if pss else padding.PKCS1v15()
        key.verify(sig, signed, pad, h)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(sig, signed, ec.ECDSA(h))
    else:
        raise Bad("a kind of key this doesn't know")


# COSE's names for the signatures C2PA allows (RFC 9053, RFC 8230)
COSE = {-7: hashes.SHA256(), -35: hashes.SHA384(), -36: hashes.SHA512()}
COSE_PSS = {-37: hashes.SHA256(), -38: hashes.SHA384(), -39: hashes.SHA512()}


def check_cose(alg, key, sig, signed):
    try:
        if alg in COSE and isinstance(key, ec.EllipticCurvePublicKey):
            half = len(sig) // 2
            need(half == (key.curve.key_size + 7) // 8, "a signature of the wrong length")
            r, s = int.from_bytes(sig[:half], "big"), int.from_bytes(sig[half:], "big")
            check_key(key, encode_dss_signature(r, s), signed, COSE[alg])
        elif alg in COSE_PSS and isinstance(key, rsa.RSAPublicKey):
            check_key(key, sig, signed, COSE_PSS[alg], pss=True)
        elif alg == -8 and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, signed)
        else:
            raise Bad(f"a signature this doesn't know: COSE algorithm {alg}")
    except InvalidSignature:
        raise Bad("the signature doesn't match")


def der(b):
    """The DER values in b, each (tag, content, whole)"""
    p, out = 0, []
    while p < len(b):
        need(p + 2 <= len(b), "the DER is cut off")
        start, tag, n = p, b[p], b[p + 1]
        p += 2
        if n & 0x80:
            k = n & 0x7F
            need(1 <= k <= 4, "DER with an odd length")
            n = int.from_bytes(b[p : p + k], "big")
            p += k
        need(p + n <= len(b), "the DER is cut off")
        out.append((tag, b[p : p + n], b[start : p + n]))
        p += n
    return out


OIDS = {
    bytes.fromhex("608648016503040201"): ("sha256", hashes.SHA256()),
    bytes.fromhex("608648016503040202"): ("sha384", hashes.SHA384()),
    bytes.fromhex("608648016503040203"): ("sha512", hashes.SHA512()),
}
SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
TST_INFO = bytes.fromhex("2a864886f70d0109100104")
MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")


def check_time_stamp(token, stamped):
    """An RFC 3161 token over these bytes: its time and who gave it. The authority's certificate is read from the
    token; it isn't checked against a list"""
    try:
        outer = der(der(token)[0][1])
        # The older form keeps the whole response: a status, then the token
        if outer[0][0] == 0x30:
            outer = der(outer[1][1])
        need(outer[0][1] == SIGNED_DATA, "the time stamp isn't signed data")
        sd = der(der(outer[1][1])[0][1])
        content = der(sd[2][1])
        need(content[0][1] == TST_INFO, "the time stamp isn't one")
        info = der(content[1][1])[0][1]
        tst = der(der(info)[0][1])
        imprint = der(tst[2][1])
        alg = OIDS[der(imprint[0][1])[0][1]][0]
        need(imprint[1][1] == digest_of(alg, stamped), "the time stamp is for something else")
        text = tst[4][1].decode()
        t = dt.datetime.strptime(re.sub(r"\.\d+", "", text), "%Y%m%d%H%M%SZ")
        t = int(t.replace(tzinfo=dt.timezone.utc).timestamp())
        certs = [x509.load_der_x509_certificate(c[2]) for f in sd if f[0] == 0xA0 for c in der(f[1]) if c[0] == 0x30]
        si = der(der(sd[-1][1])[0][1])
        serial = int.from_bytes(der(si[1][1])[-1][1], "big")
        name, h = OIDS[der(si[2][1])[0][1]]
        need(si[3][0] == 0xA0, "the time stamp signs no attributes")
        attrs = {der(a[1])[0][1]: der(der(a[1])[1][1])[0][1] for a in der(si[3][1])}
        need(attrs.get(MESSAGE_DIGEST) == digest_of(name, info), "the time stamp was changed")
        cert = next((c for c in certs if c.serial_number == serial), None)
        need(cert, "the time stamp's certificate isn't in it")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        need(x509.oid.ExtendedKeyUsageOID.TIME_STAMPING in eku, "the time stamp's certificate isn't for time stamps")
        need(cert_dates(cert)[0] <= t <= cert_dates(cert)[1], "the time stamp's certificate wasn't valid then")
        check_key(cert.public_key(), si[5][1], b"\x31" + si[3][2][1:], h)
        return t, cert_name(cert)
    except InvalidSignature:
        raise Bad("the time stamp's signature doesn't match")
    except (IndexError, KeyError, ValueError, TypeError, UnsupportedAlgorithm, x509.ExtensionNotFound):
        raise Bad("the time stamp can't be read")


def cert_name(cert):
    for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
        got = cert.subject.get_attributes_for_oid(oid)
        if got:
            return str(got[0].value)
    return "an unnamed signer"


def cert_dates(cert):
    def at(which):
        t = getattr(cert, which + "_utc", None) or getattr(cert, which).replace(tzinfo=dt.timezone.utc)
        return int(t.timestamp())

    return at("not_valid_before"), at("not_valid_after")


def trust_lists():
    out = {}
    for name, file in TRUST_LISTS.items():
        try:
            with open(os.path.join(HERE, "trust", file), "rb") as f:
                pems = re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", f.read(), re.S)
            out[name] = [x509.load_pem_x509_certificate(p) for p in pems]
        except OSError:
            pass
    return out


def trusted_by(chain, lists, at):
    """The trust list a certificate chain leads to; "" if none, or None if the lists aren't here"""
    return next((name for name, anchors in lists.items() if leads_to(chain, anchors, at)), "" if lists else None)


def leads_to(chain, anchors, at):
    raw = {a.fingerprint(hashes.SHA256()) for a in anchors}
    for i, cert in enumerate(chain):
        if not cert_dates(cert)[0] <= at <= cert_dates(cert)[1]:
            return False
        if cert.fingerprint(hashes.SHA256()) in raw:
            return i > 0
        for issuer in chain[i + 1 : i + 2] + anchors:
            try:
                cert.verify_directly_issued_by(issuer)
            except (ValueError, TypeError, InvalidSignature):
                continue
            if issuer.fingerprint(hashes.SHA256()) in raw:
                return True
            break
        else:
            return False
    return False


class Manifest:
    """One step of the file's history"""

    def __init__(self, box, lists):
        self.label, self.box = box.label, box
        self.problems, self.unchecked = [], []
        claim_box = box.get("c2pa.claim.v2") or box.get("c2pa.claim")
        need(claim_box and claim_box.first(b"cbor"), f"{self.label} has no claim")
        # An update manifest adds to an earlier one without touching the picture
        self.is_update = box.kind == c2pa_kind(b"c2um")
        need(self.is_update or box.kind == c2pa_kind(b"c2ma"), f"{self.label} isn't marked as a manifest")
        need(claim_box.kind == c2pa_kind(b"c2cl"), "the claim isn't marked as one")
        self.claim_bytes = claim_box.first(b"cbor")
        self.claim = Cbor.read(self.claim_bytes).value
        need(isinstance(self.claim, dict), "the claim isn't a map")
        self.alg = self.claim.get("alg", "sha256")
        self.title = self.claim.get("dc:title")
        store = box.get("c2pa.assertions")
        need(store and store.kind == c2pa_kind(b"c2as"), "the assertions aren't marked as such")
        self.assertions = {a.label: a for a in store.boxes}
        self.time = self.time_by = self.signer = self.trusted = None
        self.refs = {}
        self.guard("the claim's signature", lambda: self.check_signature(lists))
        self.guard("the assertions", self.check_assertions)

    def guard(self, what, f):
        try:
            f()
        except Bad as e:
            self.problems.append(f"{what}: {e}")
        except Exception as e:  # what a damaged file can do to a certificate has no end of names
            self.problems.append(f"{what}: can't be read ({type(e).__name__})")

    def check_signature(self, lists):
        sig_box = self.box.get("c2pa.signature")
        need(sig_box and sig_box.first(b"cbor") and sig_box.kind == c2pa_kind(b"c2cs"), "there is none")
        # The claim says where its signature is, and so which manifest it's the claim of
        where = str(self.claim.get("signature")).split("jumbf=")[-1]
        need(where in ("c2pa.signature", f"/c2pa/{self.label}/c2pa.signature"), "it's for another manifest")
        cose = Cbor.read(sig_box.first(b"cbor")).value
        cose = cose.value if isinstance(cose, Tag) else cose
        need(isinstance(cose, list) and len(cose) == 4, "it isn't a COSE signature")
        protected, loose, payload, sig = cose
        need(payload is None and isinstance(loose, dict) and isinstance(sig, bytes), "it isn't a COSE signature")
        head = Cbor.read(protected).value
        chain = head.get(33, head.get("x5chain", loose.get(33, loose.get("x5chain"))))
        chain = [chain] if isinstance(chain, bytes) else chain
        need(isinstance(chain, list) and chain, "it names no certificate")
        try:
            certs = [x509.load_der_x509_certificate(c) for c in chain]
            key = certs[0].public_key()
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise Bad("its certificate can't be read")
        self.signer = cert_name(certs[0])
        signed = cbor_array("Signature1", protected, b"", self.claim_bytes)
        check_cose(head.get(1), key, sig, signed)
        for name, stamped in (
            ("sigTst2", cbor_array("CounterSignature", protected, b"", cbor_bytes(sig))),
            ("sigTst", cbor_array("CounterSignature", protected, b"", self.claim_bytes)),
        ):
            tokens = (loose.get(name) or {}).get("tstTokens") or []
            if tokens:
                try:
                    self.time, self.time_by = check_time_stamp(tokens[0]["val"], stamped)
                except Bad as e:
                    self.unchecked.append(f"its time stamp isn't used: {e}")
                break
        at = self.time or int(dt.datetime.now(dt.timezone.utc).timestamp())
        first, last = cert_dates(certs[0])
        need(first <= at <= last, "its certificate wasn't valid when it was made")
        self.trusted = trusted_by(certs, lists, at)

    def check_assertions(self):
        listed = [
            r for k in ("created_assertions", "gathered_assertions", "assertions") for r in self.claim.get(k) or []
        ]
        redacted = {ref_label(u) for u in self.claim.get("redacted_assertions") or []}
        for r in listed:
            label = ref_label(r["url"])
            need(label not in self.refs, f"{label} is listed twice")
            self.refs[label] = r["hash"]
            a = self.assertions.get(label)
            if a is None and label in redacted:
                continue
            need(a, f"{label} is missing")
            need(digest_of(r.get("alg", self.alg), a.body) == r["hash"], f"{label} was changed after it was signed")
        extra = [a for a in self.assertions if a not in self.refs]
        need(not extra, f"{', '.join(extra)} isn't covered by the signature")

    def data(self, label):
        a = self.assertions.get(label)
        if a is None:
            return None
        raw, js = a.first(b"cbor"), a.first(b"json")
        return Cbor.read(raw).value if raw is not None else load_json(js) if js is not None else None

    def named(self, base):
        """Every assertion of this kind: `label`, `label__1`, …"""
        return [a for a in self.assertions if re.fullmatch(re.escape(base) + r"(__\d+)?", a)]

    def check_file(self, data, ranges):
        """The hard binding: the hash of the whole file but the manifest itself"""
        if self.is_update:
            self.unchecked.append("the picture itself: the last step is an update manifest, which this tool doesn't follow")
            return
        if "c2pa.hash.data" not in self.assertions:
            other = [a for a in self.assertions if a.startswith("c2pa.hash.")]
            need(other, "nothing ties the manifest to this file")
            self.unchecked.append(f"the picture itself: this tool doesn't read {other[0]}")
            return
        h = self.data("c2pa.hash.data")
        p, parts = 0, []
        for x in sorted(h.get("exclusions") or [], key=lambda x: x["start"]):
            start, end = x["start"], x["start"] + x["length"]
            need(start >= p and end <= len(data), "the hash leaves out an odd range")
            # Only the manifest may be left out: anything else would be a part of the picture no one vouches for
            covered = start
            for a, b in ranges:
                if a <= covered < b:
                    covered = b
            need(covered >= end, "the hash leaves out part of the picture")
            parts.append(data[p:start])
            p = end
        parts.append(data[p:])
        need(digest_of(h.get("alg", self.alg), *parts) == h["hash"], "the file was changed after it was signed")

    def ingredients(self):
        for base in ("c2pa.ingredient.v3", "c2pa.ingredient.v2", "c2pa.ingredient"):
            for label in self.named(base):
                i = self.data(label)
                yield i, i.get("activeManifest") or i.get("c2pa_manifest")

    def actions(self):
        out = []
        for base in ("c2pa.actions.v2", "c2pa.actions"):
            for label in self.named(base):
                out += (self.data(label) or {}).get("actions") or []
        return [a for a in out if isinstance(a, dict)]


def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    size = next(k for k in (1, 2, 4, 8) if n < 1 << (8 * k))
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[size]]) + n.to_bytes(size, "big")


def cbor_bytes(b):
    return cbor_head(2, len(b)) + b


def cbor_array(text, *byte_strings):
    return cbor_head(4, 1 + len(byte_strings)) + cbor_head(3, len(text)) + text.encode() + b"".join(
        cbor_bytes(b) for b in byte_strings
    )


# ---------------------------------------------------------------- 3. the DIDs of the signers

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(b):
    n, out = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def unb58(s):
    need(isinstance(s, str) and len(s) <= 200 and all(c in B58 for c in s), "not base58")
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return b"\0" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def multikey(mk):
    """An Ed25519 public key, as a Multikey (z6Mk…)"""
    need(isinstance(mk, str) and mk.startswith("z"), "not a base58btc key")
    b = unb58(mk[1:])
    need(len(b) == 34 and b[:2] == b"\xed\x01", f"{mk} isn't an Ed25519 key")
    return ed25519.Ed25519PublicKey.from_public_bytes(b[2:])


def ed_check(key, sig, signed, why):
    try:
        key.verify(sig, signed)
    except InvalidSignature:
        raise Bad(why)


def jcs(v):
    """RFC 8785. A number that isn't a plain integer is refused, not guessed at"""

    def ordered(x, depth=0):
        need(depth < 64, "JSON nested too deep")
        if isinstance(x, dict):
            keys = sorted(x, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
            return {k: ordered(x[k], depth + 1) for k in keys}
        if isinstance(x, list):
            return [ordered(i, depth + 1) for i in x]
        need(not isinstance(x, float), f"a number that isn't a plain integer: {x}")
        need(isinstance(x, (str, bool, type(None))) or abs(x) < 1 << 53, "a number too large")
        return x

    try:
        return json.dumps(ordered(v), ensure_ascii=False, separators=(",", ":")).encode()
    except UnicodeEncodeError:
        raise Bad("text that isn't Unicode")


def multihash(b):
    return b58(b"\x12\x20" + sha256(b))


def check_log(did_jsonl, did):
    """A did:webvh 1.0 log, checked from its first entry: each entry's hash and signature, the DID's own hash (its
    SCID), and that each new key was committed to before. Its entries, in order"""
    log = [load_json(line) for line in did_jsonl.splitlines() if line.strip()]
    need(1 <= len(log) <= 1000, f"{len(log)} entries")
    need(re.fullmatch(r"did:webvh:[^:]+:.+", did), f"{did} isn't a did:webvh")
    scid = did.split(":")[2]
    active, committed, portable, before, ended = [], [], False, None, False
    for n, e in enumerate(log, 1):
        need(isinstance(e, dict) and isinstance(e.get("parameters"), dict), f"entry {n} has no parameters")
        need(isinstance(e.get("state"), dict), f"entry {n} has no document")
        need(not ended, f"entry {n} comes after the log was ended")
        p, here, at = e["parameters"], e["state"].get("id"), when(e.get("versionTime"))
        need(p.get("method", None if n == 1 else "did:webvh:1.0") == "did:webvh:1.0", f"entry {n} isn't did:webvh 1.0")
        need(isinstance(here, str) and here.split(":")[2:3] == [scid], f"entry {n} is another DID's")
        for w in (p.get("witness"), p.get("witnesses")):
            need(not (w.get("witnesses") if isinstance(w, dict) else w), f"entry {n} names witnesses, not checked here")

        body = {k: v for k, v in e.items() if k != "proof"}
        if before is None:
            need(p.get("scid") == scid, "the log's SCID isn't the DID's")
            genesis = jcs({**body, "versionId": "{SCID}"}).replace(scid.encode(), b"{SCID}")
            need(multihash(genesis) == scid, "the DID isn't the hash of its first entry")
            previous = scid
        else:
            previous, last_at, last_did = before
            need(at >= last_at, f"entry {n} is dated before the one it follows")
            need(portable or last_did == here, f"entry {n} moves a DID that can't move")
        need(
            e.get("versionId") == f"{n}-{multihash(jcs({**body, 'versionId': previous}))}",
            f"entry {n}'s hash is wrong: the log was changed",
        )

        own = p.get("updateKeys")
        need(own is None or all(isinstance(k, str) for k in own), f"entry {n}'s keys can't be read")
        if n == 1:
            need(own, "the first entry names no key")
            keys = own
        elif committed:
            need("nextKeyHashes" in p, f"entry {n} leaves out its next keys")
            need(own, f"entry {n} names no key")
            need(
                all(multihash(k.encode()) in committed for k in own),
                f"entry {n} uses a key the one before didn't commit to",
            )
            keys = own
        else:
            keys = active
        proofs = e.get("proof")
        proofs = [proofs] if isinstance(proofs, dict) else proofs or []
        need(proofs and len(proofs) <= len(keys) <= 32, f"entry {n} isn't signed by its keys")
        seen = set()
        for proof in proofs:
            key = str(proof.get("verificationMethod")).split("#")[0].replace("did:key:", "", 1)
            need(
                proof.get("type") == "DataIntegrityProof"
                and proof.get("cryptosuite") == "eddsa-jcs-2022"
                and proof.get("proofPurpose") == "assertionMethod"
                and proof.get("verificationMethod") in (f"did:key:{key}", f"did:key:{key}#{key}")
                and key in keys
                and key not in seen,
                f"entry {n} isn't signed by a key that may",
            )
            seen.add(key)
            value = str(proof.get("proofValue"))
            need(value.startswith("z"), f"entry {n}'s signature can't be read")
            config = {k: v for k, v in proof.items() if k != "proofValue"}
            ed_check(
                multikey(key), unb58(value[1:]), sha256(jcs(config)) + sha256(jcs(body)), f"entry {n}'s signature is wrong"
            )

        # What the next entry is held to
        if n == 1:
            active, portable = keys, p.get("portable") is True
        elif "updateKeys" in p:
            active = own or []
            ended = not active
        if p.get("portable") is False:
            portable = False
        if n == 1 or "nextKeyHashes" in p:
            committed = p.get("nextKeyHashes") or []
        before = (e["versionId"], at, here)
    need(before[2] == did, "the log is now another DID's")
    return log


class Logs:
    """The DID logs a manifest carries, each checked once"""

    def __init__(self, records):
        self.raw, self.logs = {}, {}
        for r in records:
            did, text = r.get("did"), r.get("did_jsonl")
            if not isinstance(did, str) or not isinstance(text, str):
                continue
            self.raw[did] = text
            try:
                self.logs[did] = check_log(text, did)
            except Bad as e:
                self.logs[did] = str(e)

    def documents(self, did, at):
        """A DID's documents in force at a time: the last of an earlier second, and any of that very second"""
        log = self.logs.get(did)
        need(log is not None, f"the history of {did} isn't in the file")
        need(isinstance(log, list), f"the history of {did} doesn't verify: {log}")
        earlier = [e for e in log if when(e["versionTime"]) < at][-1:]
        found = earlier + [e for e in log if when(e["versionTime"]) == at]
        need(
            found and not any(e["parameters"].get("deactivated") is True for e in found),
            f"{did} didn't exist, or was deactivated, at {show(at)}",
        )
        return [e["state"] for e in found]

    def key(self, url, usage, at):
        """The Ed25519 key a DID URL names, for this use, at that time"""
        did, _, fragment = str(url).partition("#")
        need(fragment, "it names no key")
        if did.startswith("did:key:"):
            need(usage == "authentication" and did[8:] == fragment, f"{did} can't issue a credential")
            return multikey(fragment)

        def named(v):
            i = v.get("id") if isinstance(v, dict) else v
            return i in (url, "#" + fragment)

        for doc in self.documents(did, at):
            method = next((v for v in doc.get("verificationMethod") or [] if named(v)), None)
            if not method or not any(named(v) for v in doc.get(usage) or []):
                continue
            jwk = method.get("publicKeyJwk")
            if jwk:
                return jwk_key(jwk)
            return multikey(method.get("publicKeyMultibase"))
        raise Bad(f"{url} wasn't its {usage} key at {show(at)}")

    def names(self, did, domain, at):
        """Whether the DID says this domain is its own. The other half, whether the domain says so too, takes the
        network: anyone can write any domain into a DID of their own"""
        try:
            return any(f"https://{domain}" in (d.get("alsoKnownAs") or []) for d in self.documents(did, at))
        except Bad:
            return False


def jwk_key(jwk):
    need(jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519", "a key that isn't Ed25519")
    raw = b64u(jwk.get("x"))
    need(len(raw) == 32, "a key of the wrong length")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


# ---------------------------------------------------------------- 4. the signers' credentials

SKEW = 60
# A file is stamped once its last signer has signed, so an earlier signer may have signed up to this long before
MAX_SIGNING = 25 * 3600
# A status list with no expiry is taken only this long after it was issued
LIST_MAX_AGE = 7 * 24 * 3600
MAX_LIST = 16 * 1024 * 1024


class Jwt:
    def __init__(self, s):
        parts = s.split(".")
        need(len(parts) == 3, "not a JWT")
        self.header, self.payload = load_json(b64u(parts[0])), load_json(b64u(parts[1]))
        need(isinstance(self.header, dict) and isinstance(self.payload, dict), "not a JWT")
        self.signed, self.sig = f"{parts[0]}.{parts[1]}".encode(), b64u(parts[2])

    def verify(self, key):
        need(self.header.get("alg") in ("EdDSA", "Ed25519"), "its algorithm isn't EdDSA")
        ed_check(key, self.sig, self.signed, "its signature is wrong")


def own_key(kid, did):
    """`#key` or a full DID URL: a key of this DID, and no other's"""
    need(isinstance(kid, str), "it names no key")
    full = did + kid if kid.startswith("#") else kid
    need(full.split("#")[0] == did, f"{kid} isn't a key of {did}")
    return full


def key_purpose(url):
    """An issuer may keep a key for one job and say so in its name (`#email-1`). Such a key isn't taken for any other"""
    m = re.fullmatch(r"(attest|email|catalog|wake)-[1-9]\d{0,5}", str(url).split("#")[-1])
    return m.group(1) if m else None


def disclosed(payload, disclosures):
    """Every disclosure must be one the issuer signed the digest of, once. The top-level claims they show"""
    need(payload.get("_sd_alg", "sha-256") == "sha-256", "digests that aren't sha-256")

    def digests(v):
        if isinstance(v, dict):
            for k, x in v.items():
                if k == "_sd" and isinstance(x, list):
                    yield from (d for d in x if isinstance(d, str))
                elif k == "..." and isinstance(x, str):
                    yield x
                else:
                    yield from digests(x)
        elif isinstance(v, list):
            for x in v:
                yield from digests(x)

    top, known = set(payload.get("_sd") or []), list(digests(payload))
    left, claims = [(d, b64u_enc(sha256(d.encode()))) for d in disclosures], {}
    need(len({h for _, h in left}) == len(left), "one is there twice")
    while left:
        i = next((i for i, (_, h) in enumerate(left) if known.count(h) == 1), None)
        need(i is not None, "one isn't among the issuer's digests")
        d, h = left.pop(i)
        parts = load_json(b64u(d))
        need(isinstance(parts, list) and len(parts) in (2, 3), "one can't be read")
        if len(parts) == 3:
            name = parts[1]
            need(isinstance(name, str) and name not in ("_sd", "..."), "one has a reserved name")
            if h in top:
                need(name not in payload and name not in claims, f"{name} is given twice")
                claims[name] = parts[2]
        known += digests(parts[-1])
    return claims


def check_status(cred, iss, kid, lists, logs, at):
    """The credential's own entry in its issuer's signed Token Status List, as of then"""
    if "status" not in cred.payload:
        return "it has no status list, so its issuer can't revoke it"
    entry = (cred.payload["status"] or {}).get("status_list") or {}
    idx, uri = entry.get("idx"), entry.get("uri")
    need(isinstance(idx, int) and idx >= 0 and isinstance(uri, str), "its status isn't a status list entry")
    token = next((x.get("token") for x in lists if x.get("uri") == uri), None)
    need(isinstance(token, str), "its issuer's status list isn't in the file")
    lst = Jwt(token.strip())
    p = lst.payload
    need(
        lst.header.get("typ") == "statuslist+jwt" and p.get("iss", iss) == iss and p.get("sub") == uri,
        "the status list isn't this issuer's",
    )
    iat, exp = p.get("iat"), p.get("exp")
    need(isinstance(iat, int), "the status list has no date")
    need(iat <= at + SKEW, "the status list was issued after the file was signed")
    need(at <= (exp + SKEW if isinstance(exp, int) else iat + LIST_MAX_AGE), "the status list had expired")
    list_kid = own_key(lst.header.get("kid"), iss)
    need(key_purpose(list_kid) == key_purpose(kid), "the status list isn't signed by the same kind of key")
    lst.verify(logs.key(list_kid, "assertionMethod", at))
    bits = (p.get("status_list") or {}).get("bits")
    need(bits in (1, 2, 4, 8), "the status list has odd bits")
    try:
        raw = zlib.decompressobj().decompress(b64u(p["status_list"].get("lst")), MAX_LIST)
    except zlib.error:
        raise Bad("the status list can't be read")
    need(idx * bits // 8 < len(raw), "its status entry isn't in the list")
    value = raw[idx * bits // 8] >> (idx * bits % 8) & ((1 << bits) - 1)
    need(value != 1, "it had been revoked by its issuer")
    need(value != 2, "it had been suspended by its issuer")
    need(value == 0, f"its status is {value}, which has no meaning here")
    return f"by its issuer's signed list of {show(iat)}"


def check_credential(presentation, lists, logs, stamp):
    """One SD-JWT VC presentation, as of the file's time stamp or, without one, of the time its signer gives. Never as
    of now: a file stays checkable after its signers' credentials expire"""
    out = {"checks": [], "problem": None}

    def step(what, f):
        try:
            detail = f()
            out["checks"].append({"check": what, "ok": True, "detail": detail})
        except Bad as e:
            out["checks"].append({"check": what, "ok": False, "detail": str(e)})
            raise Bad(f"{what}: no, {e}")

    try:
        parts = presentation.split("~")
        need(len(parts) >= 2 and parts[-1], "it isn't an SD-JWT with a key binding")
        cred, kb = Jwt(parts[0]), Jwt(parts[-1])
        c, k = cred.payload, kb.payload
        iss, signed_at = str(c.get("iss")), k.get("iat")
        need(isinstance(signed_at, int), "its holder's signature has no date")
        at = stamp or signed_at
        out.update(
            as_of=show(at),
            as_of_source="the file's time stamp" if stamp else "the signer's own clock: the file has no time stamp",
            issuer=iss,
            type=c.get("vct"),
            expires=show(c["exp"]) if isinstance(c.get("exp"), int) else None,
        )

        def kinds():
            need(cred.header.get("typ") in ("dc+sd-jwt", "vc+sd-jwt") and kb.header.get("typ") == "kb+jwt", "wrong types")
            need(isinstance(c.get("vct"), str) and c["vct"], "it has no type")
            return c["vct"]

        step("it is a verifiable credential, presented by its holder", kinds)
        kid = own_key(cred.header.get("kid"), iss)

        def issued():
            purpose = key_purpose(kid)
            need(purpose is None or purpose == "email" and "email-attestation" in c["vct"], f"{kid} is for another job")
            cred.verify(logs.key(kid, "assertionMethod", at))
            return f"with {kid}"

        step("its issuer signed it", issued)

        def shown():
            out["claims"] = disclosed(c, [d for d in parts[1:-1] if d])
            out["withholds_details"] = bool(c.get("_sd")) and len(out["claims"]) < len(c["_sd"])
            return f"{len(out['claims'])} claim(s) disclosed" + (", others withheld" if out["withholds_details"] else "")

        step("what it shows is what its issuer signed", shown)

        def held():
            cnf = c.get("cnf") or {}
            need(cnf.get("jwk") or cnf.get("kid"), "it names no holder")
            kb.verify(jwk_key(cnf["jwk"]) if cnf.get("jwk") else logs.key(cnf["kid"], "authentication", at))
            before_kb = presentation[: len(presentation) - len(parts[-1])]
            need(k.get("sd_hash") == b64u_enc(sha256(before_kb.encode())), "the signature is for another presentation")
            need(signed_at <= at + SKEW, "it was signed after the file's time stamp")
            need(signed_at >= at - MAX_SIGNING, "it was signed too long before the file's time stamp")
            return f"at {show(signed_at)}"

        step("its holder signed", held)

        def dated():
            for claim in ("nbf", "exp"):
                need(isinstance(c.get(claim, 0), int), f"its {claim} isn't a time")
            need(at + SKEW >= c.get("nbf", 0), "it wasn't valid yet")
            need("exp" not in c or at <= c["exp"] + SKEW, "it had expired")
            return f"it expires {show(c['exp'])}" if "exp" in c else "it doesn't expire"

        step("it was in date", dated)
        step("it hadn't been revoked", lambda: check_status(cred, iss, kid, lists, logs, at))
    except Bad as e:
        out["problem"] = str(e)
    return out


# ---------------------------------------------------------------- 5. the CAWG identity assertions

# CAWG and C2PA have a maker of new labels begin them with its own domain name. These are known here by the rest of
# the label, so anyone's work, not only one maker's
SD_JWT_SIGNATURE = re.compile(r"[a-z0-9-]+(\.[a-z0-9_-]+)+\.sd_jwt_presentation")
RECORDS = re.compile(r"(?!c2pa\.|cawg\.)[a-z0-9-]+(\.[a-z0-9_-]+)+\.evidence")
ASSET_ENTRY = re.compile(r"urn:[a-z0-9-]+:transaction-data:c2pa-asset")
AGENT_ROLE = re.compile(r"[a-z0-9-]+(\.[a-z0-9_-]+)+\.delegated_agent\.draft")
NAMES = "Iptc4xmpExt:"


def check_identity(m, label, logs, lists):
    """One `cawg.identity` assertion: who signed, in which role, and whether it holds"""
    out = {"assertion": label, "name": None, "role": None, "checks": [], "problem": None, "verdict": "failed"}

    def tie(what, ok):
        out["checks"].append({"check": what, "ok": bool(ok)})
        need(ok, f"{what}: no")

    try:
        c = Cbor.read(m.assertions[label].first(b"cbor") or b"")
        a = c.value
        need(isinstance(a, dict) and isinstance(a.get("signer_payload"), dict), "it can't be read")
        sp, roles = a["signer_payload"], a["signer_payload"].get("role") or []
        out["sig_type"], out["role"] = sp.get("sig_type"), roles[0] if roles else None
        need(not any(a.get("pad1") or b"") and not any(a.get("pad2") or b""), "its padding isn't empty")
        refs = {ref_label(r["url"]): r["hash"] for r in sp["referenced_assertions"]}
        tie("it covers the manifest's own assertions", all(m.refs.get(k) == v for k, v in refs.items()))
        tie("it covers the picture itself (the hard binding)", any(k.startswith("c2pa.hash.") for k in refs))
        if not SD_JWT_SIGNATURE.fullmatch(str(sp.get("sig_type"))):
            out.update(verdict="not checked", problem=f"a kind of signature this tool doesn't check: {sp.get('sig_type')}")
            return out

        # The signature: an SD-JWT VC presentation, and the OpenID4VP transaction data entries its holder signed
        env = Cbor.read(a["signature"]).value
        presentation, entries = env["presentation"], env["transaction_data"]
        parts = presentation.split("~")
        need(len(parts) >= 2 and parts[-1], "it isn't an SD-JWT with a key binding")
        cred, kb = Jwt(parts[0]).payload, Jwt(parts[-1]).payload
        decoded = [load_json(b64u(e)) for e in entries]
        mine = [d for d in decoded if ASSET_ENTRY.fullmatch(str(d.get("type")))]
        tie("exactly one entry of what was signed is for a C2PA asset", len(mine) == 1)
        entry = mine[0]
        payload_hash = b64u_enc(sha256(c.spans["signer_payload"]))
        tie("that entry names this very manifest", entry.get("signer_payload_sha256") == payload_hash)
        tie("that entry names this one role", len(roles) == 1 and entry.get("role") == roles[0])
        tie("that entry is for one credential", len(entry.get("credential_ids") or []) == 1)
        tie(
            "the holder signed that entry, and nothing that isn't shown here",
            kb.get("transaction_data_hashes_alg", "sha-256") == "sha-256"
            and kb.get("transaction_data_hashes") == [b64u_enc(sha256(e.encode())) for e in entries],
        )
        out["statements"] = entry.get("statements")
        out["also_signed"] = [d.get("type") for d in decoded if d is not entry]

        # The name beside the role, and that it is this credential's holder
        agent = bool(AGENT_ROLE.fullmatch(roles[0]))
        out["is_agent"] = agent
        kid = (cred.get("cnf") or {}).get("kid")
        holder = kid.split("#")[0] if isinstance(kid, str) and kid.startswith("did:") else None
        out["did"], out["issuer"] = holder, cred.get("iss")
        people = [
            p for p in ((m.data("cawg.metadata") or {}).get(NAMES + "Contributor") or [])
            if (p.get(NAMES + "Role") or [None])[0] == roles[0]
        ]

        def is_holder(p):
            name, did = p.get(NAMES + "Name"), (p.get("xmp:Identifier") or [None])[0]
            if not isinstance(name, str) or did and did != holder:
                return False
            return name.split(".")[0] == cred.get("agent") if agent else bool(did)

        found = [p[NAMES + "Name"] for p in people if is_holder(p)]
        if people:
            tie("the name beside this role is the credential holder's", found)
            tie("the signature covers the names", "cawg.metadata" in refs)
            out["name"] = found[0]

        have = lambda d: not str(d).startswith("did:webvh:") or d in logs.raw
        uri = ((cred.get("status") or {}).get("status_list") or {}).get("uri")
        if not (have(cred.get("iss")) and have(holder) and (not uri or any(x.get("uri") == uri for x in lists))):
            out.update(verdict="not checked", problem="the file doesn't carry the records that checking this signer takes")
            return out
        out["credential"] = r = check_credential(presentation, lists, logs, m.time)
        need(not r["problem"], r["problem"])
        at = when(r["as_of"])
        # Whose domain the name is in: an agent is named under its principal's, and its principal issued its credential
        owner = cred.get("iss") if agent else holder
        domain = out["name"].split(".", 1)[-1] if agent and out["name"] else out["name"]
        if domain:
            tie(f"the identity says {domain} is its own domain", logs.names(owner, domain, at))
        out["links"] = [[domain, owner]] if domain else []
        issuer_name = next((d for d in logs.known.get(cred.get("iss"), []) if logs.names(cred["iss"], d, at)), None)
        out["issuer_name"] = issuer_name
        if issuer_name and [issuer_name, cred["iss"]] not in out["links"]:
            out["links"].append([issuer_name, cred["iss"]])
        out["verdict"] = "verified"
    except Bad as e:
        out["problem"] = str(e)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        out["problem"] = "it can't be read"
    return out


def check_identities(m, published=None):
    """The signers, checked against the DID histories the file carries or, for a DID in `published`, against that
    history instead"""
    records = next((m.data(a) for a in m.assertions if RECORDS.fullmatch(a)), None)
    records = records if isinstance(records, dict) else {}
    did_logs = [r for r in records.get("did_logs") or [] if isinstance(r, dict)]
    did_logs = [{**r, "did_jsonl": published[r.get("did")]} if r.get("did") in (published or {}) else r for r in did_logs]
    lists = [r for r in records.get("status_lists") or [] if isinstance(r, dict)]
    logs = Logs(did_logs)
    # The domain names the file gives for each DID: used only where the DID itself says the same
    logs.known = {}
    for r in did_logs:
        logs.known.setdefault(r.get("did"), []).append(r.get("handle"))
    return [check_identity(m, a, logs, lists) for a in m.named("cawg.identity")], logs


# ---------------------------------------------------------------- 6. the domains, asked online


def fetch(url, accept="*/*"):
    """A small GET. The addresses come from the file, so only public hosts over HTTPS, and no redirects"""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    need(u.scheme == "https" and not u.port and not u.username and re.fullmatch(r"([a-z0-9-]+\.)+[a-z][a-z0-9-]*", host),
         f"{url} isn't a plain https address")
    try:
        if not any(os.environ.get(p) for p in ("HTTPS_PROXY", "https_proxy")):
            for info in socket.getaddrinfo(host, 443):
                need(ipaddress.ip_address(info[4][0]).is_global, f"{host} isn't a public host")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None

        opener = urllib.request.build_opener(NoRedirect)
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "demotools-c2pa"})
        with opener.open(req, timeout=10) as r:
            return r.read(2 * 1024 * 1024).decode("utf-8", "replace")
    except (OSError, ValueError) as e:
        raise Bad(f"{host} didn't answer ({getattr(e, 'reason', None) or e})")


def did_of_domain(domain):
    """The DID a domain names as its own: a TXT record `did=…` at _did.<domain>, or /.well-known/did"""
    why = []
    try:
        q = urllib.parse.urlencode({"name": f"_did.{domain}", "type": "TXT"})
        answer = load_json(fetch(f"https://cloudflare-dns.com/dns-query?{q}", "application/dns-json"))
        texts = [str(a.get("data")).replace('" "', "").strip('"') for a in answer.get("Answer") or []]
        dids = {t[4:] for t in texts if t.startswith("did=")}
        need(len(dids) <= 1, f"{domain}'s DNS names more than one identity")
        if dids:
            return dids.pop(), f"DNS, _did.{domain}"
        why.append("no DNS record")
    except Bad as e:
        why.append(str(e))
    try:
        text = fetch(f"https://{domain}/.well-known/did", "text/plain").strip()
        if text.startswith("did:"):
            return text, f"https://{domain}/.well-known/did"
        why.append("no /.well-known/did")
    except Bad as e:
        why.append(str(e))
    return None, "; ".join(why)


def ask_domains(steps):
    """For each domain a signer goes by: does the domain name the same DID, and does the DID's published history agree
    with the file's? The file's copy may stop short of the published one, which is what a history that has grown since
    the signing looks like, but also one cut short to hide that a key had been replaced. So the signers are checked
    again against the published history, as of the time of signing. Each answer is True, False (it says otherwise) or
    None (no answer)"""
    out, published, rechecked = {}, {}, {}
    verified = {id(i) for s in steps for i in s["identities"] if i["verdict"] == "verified"}

    def history(did):
        """The DID's published history, checked: (its text, None, None), or (None, why not, False if that's a no and
        None if there was no answer)"""
        if did not in published:
            try:
                host = did.split(":")[3:]
                path = "/".join(host[1:]) if host[1:] else ".well-known"
                text = fetch(f"https://{host[0]}/{path}/did.jsonl")
            except Bad as e:
                published[did] = None, f"its history couldn't be fetched: {e}", None
                return published[did]
            try:
                check_log(text, did)
                published[did] = text, None, None
            except Bad as e:
                published[did] = None, f"the identity's published history doesn't verify: {e}", False
        return published[did]

    def agrees(n, s, did):
        """Whether the published history bears out step n's signers: (confirmed, detail), or None if it does"""
        text, why, answer = history(did)
        if text is None:
            return answer, why
        lines = lambda t: [x for x in t.splitlines() if x.strip()]
        now, then = lines(text), lines(s["logs"].raw.get(did) or "")
        if now[: len(then)] != then:
            return False, "the identity's published history isn't the one in the file"
        if len(now) == len(then):
            return None
        if (n, did) not in rechecked:
            rechecked[n, did] = s["recheck"]({did: text})
        failed = [(was, now_) for was, now_ in zip(s["identities"], rechecked[n, did])
                  if id(was) in verified and now_["verdict"] != "verified"]
        for was, now_ in failed:
            # The signer's own row says so too, not only the domain's
            was.update(verdict="failed", problem=f"by its identity's published history, {now_['problem']}")
        if failed:
            was, now_ = failed[0]
            who = clean(was["name"] or was.get("did") or "a signer")
            return False, (
                f"the identity's published history has entries the file leaves out, and by it {who} doesn't hold: "
                f"{now_['problem']}"
            )
        return None

    for n, s in enumerate(steps):
        for i in s["identities"]:
            for domain, did in i.get("links") or []:
                r = out.get((domain, did))
                if r is None:
                    r = out[(domain, did)] = {"domain": domain, "did": did, "confirmed": None, "detail": ""}
                    live, where = did_of_domain(domain)
                    if live is None:
                        r["detail"] = f"couldn't be asked: {where}"
                    elif live != did:
                        r.update(confirmed=False, detail=f"{domain} names another identity: {live}")
                    else:
                        r.update(confirmed=True, detail=f"by {where}")
                if r["confirmed"]:
                    answer = agrees(n, s, did)
                    if answer:
                        confirmed, why = answer
                        r.update(confirmed=confirmed, detail=why if confirmed is False else f"{domain} names it, but {why}")
    return list(out.values())


def lookups(r):
    """The names no domain has answered for yet, and where anyone with a browser can ask"""
    asked = {(d["domain"], d["did"]) for d in r.get("domains") or [] if d["confirmed"] is not None}
    links = dict.fromkeys(tuple(x) for s in r["steps"] for i in s["identities"] for x in i.get("links") or [])
    # They're shown as they are, to be compared letter by letter, so only what a name and a DID are made of
    return [
        {"domain": d, "did": did, "look_up": [f"https://dns.google/resolve?name=_did.{d}&type=TXT", f"https://{d}/.well-known/did"]}
        for d, did in links
        if (d, did) not in asked and re.fullmatch(r"([a-z0-9-]+\.)+[a-z][a-z0-9-]*", d) and re.fullmatch(r"[A-Za-z0-9:.%_-]+", did)
    ]


# ---------------------------------------------------------------- 7. the report


def second_opinion(path):
    """What the C2PA project's own library says, if it's installed"""
    try:
        import c2pa
    except Exception:
        return None
    try:
        with c2pa.Reader(path) as reader:
            r = json.loads(reader.json())
        results = r.get("validation_results") or {}
        sets = [results.get("activeManifest") or {}] + [
            d.get("validationDeltas") or {} for d in results.get("ingredientDeltas") or []
        ]
        failures = sorted({f["code"] for s in sets for f in s.get("failure") or []})
        # Not faults in the file: the library has no trust list, and no way to read these identity signatures
        def expected(code):
            return code.endswith(".untrusted") or code == "cawg.identity.sig_type.unknown"

        return {
            "library": f"c2pa-python (c2pa-rs {c2pa.sdk_version()})",
            "state": r.get("validation_state"),
            "failures": failures,
            "unexpected": [f for f in failures if not expected(f)],
        }
    except Exception as e:
        return {"library": "c2pa-python", "state": "Error", "failures": [], "unexpected": [clean(str(e))]}


def check(path, online=False):
    """Everything, as one dict"""
    need(os.path.getsize(path) <= MAX_FILE, "the file is too large")
    with open(path, "rb") as f:
        data = f.read()
    out = {"file": os.path.basename(path), "sha256": hashlib.sha256(data).hexdigest(), "steps": []}
    in_pdf = b"%PDF-" in data[:1024] and data[:4] != b"\x89PNG"
    if in_pdf:
        data = attached_picture(data)
        out["attached_picture_sha256"] = hashlib.sha256(data).hexdigest()
    store, ranges = read_store(data)
    if store is None:
        out.update(verdict="no credentials", problems=[], unchecked=[], linked_manifest=remote_manifest(data))
        return out
    trust, problems, unchecked = trust_lists(), [], []
    boxes = list(Box.split(store))
    need(boxes and boxes[0][0] == b"jumb", "the manifest store can't be read")
    root = Box(boxes[0][1])
    need(root.label == "c2pa" and root.kind == c2pa_kind(b"c2pa") and root.boxes, "the manifest store has no manifest")
    by_label = {b.label: b for b in root.boxes}
    need(len(by_label) == len(root.boxes), "two manifests have one label")

    # From the newest step back, through each file it was made from
    todo, seen, steps = [(root.boxes[-1].label, "final")], set(), []
    while todo:
        label, relation = todo.pop(0)
        if label in seen:
            continue
        seen.add(label)
        m = Manifest(by_label[label], trust)
        if relation == "final":
            m.guard("the picture", lambda: m.check_file(data, ranges))
        try:
            for ing, ref in m.ingredients():
                if not ref:
                    unchecked.append(f"{clean(ing.get('dc:title') or 'an earlier file')} carried no credentials")
                    continue
                older = next((p for p in reversed(ref["url"].split("/")) if p in by_label), None)
                if not older:
                    m.problems.append("an earlier step it names is missing")
                elif digest_of(ref.get("alg", m.alg), by_label[older].body) != ref["hash"]:
                    m.problems.append("the earlier step isn't the one it was made from")
                else:
                    todo.append((older, ing.get("relationship")))
        except (Bad, KeyError, TypeError, AttributeError) as e:
            m.problems.append(f"the earlier steps can't be read ({e})")
        try:
            identities, logs = check_identities(m)
            actions = m.actions()
        except (Bad, KeyError, TypeError, AttributeError) as e:
            m.problems.append(f"its assertions can't be read ({e})")
            identities, logs, actions = [], None, []
        name = clean(m.title) or ("this file" if relation == "final" else "the file before it")
        problems += [f"{name}: {p}" for p in m.problems]
        unchecked += [f"{name}: {u}" for u in m.unchecked]
        for i in identities:
            who = clean(i["name"] or i.get("did") or "a signer")
            if i["verdict"] == "failed":
                problems.append(f"{name}: {who}: {i['problem']}")
            elif i["verdict"] == "not checked":
                unchecked.append(f"{name}: {who}: {i['problem']}")
        if not m.trusted and not any(i["verdict"] == "verified" for i in identities):
            unchecked.append(f"{name}: signed by a certificate that isn't on the C2PA trust list, and vouched for by no one else")
        steps.append({
            "manifest": label, "title": m.title, "relationship": relation, "actions": actions,
            "sealed_by": m.signer, "seal_trusted_by": m.trusted,
            "time_stamp": show(m.time) if m.time else None, "time_stamp_by": m.time_by,
            "identities": identities, "problems": m.problems, "logs": logs,
            "recheck": lambda published, m=m: check_identities(m, published)[0],
        })
    steps.reverse()
    out["steps"] = steps
    if online:
        out["domains"] = ask_domains(steps)
        for d in out["domains"]:
            if d["confirmed"] is False:
                problems.append(f"{d['domain']}: {d['detail']}")
    links = {tuple(x) for s in steps for i in s["identities"] for x in i.get("links") or []}
    confirmed = {(d["domain"], d["did"]) for d in out.get("domains") or [] if d["confirmed"]}
    out["names_confirmed_online"] = None if not links else links <= confirmed
    # The library reads a file, and this tool writes none
    lib = None if in_pdf else second_opinion(path)
    out["names_to_look_up"] = lookups(out)
    out["c2pa_library"] = lib
    if lib and lib["unexpected"]:
        problems.append(f"the C2PA project's library reports {', '.join(lib['unexpected'])}")
    for s in steps:
        s.pop("logs")
        s.pop("recheck")
    out.update(problems=problems, unchecked=unchecked)
    out["verdict"] = "failed" if problems else "partly checked" if unchecked else "verified"
    return out


def clean(v, most=300):
    """Text from the file, made safe to show: one line, no invisible characters, no markup, not too long"""
    s = " ".join(str(v or "").split())
    s = "".join(c for c in s if unicodedata.category(c)[0] != "C")
    s = re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", s) if re.search(r"[`*\[\]<>|\\]", s) else s
    return s if len(s) <= most else s[:most] + "…"


VERBS = {
    "created": "Created", "edited": "Edited", "cropped": "Cropped", "resized": "Resized", "published": "Published",
    "color_adjustments": "Colours adjusted", "filtered": "Filtered", "placed": "Something was placed in it",
    "converted": "Converted", "transcoded": "Re-encoded", "repackaged": "Repackaged", "removed": "Something was removed",
    "drawing": "Drawn on", "orientation": "Rotated or flipped", "redacted": "Information was redacted",
    "translated": "Translated", "watermarked": "Watermarked", "edited.metadata": "Its metadata was edited",
    "unknown": "Something was done that isn't said",
}
SOURCES = {
    "trainedAlgorithmicMedia": "generated by AI",
    "compositeWithTrainedAlgorithmicMedia": "partly generated by AI",
    "digitalCapture": "taken with a camera", "computationalCapture": "taken with a camera, processed by software",
    "screenCapture": "a screen capture", "humanEdits": "edited by a person", "digitalCreation": "made digitally by a person",
    "algorithmicMedia": "generated by software, not AI", "composite": "put together from several files",
    "compositeCapture": "put together from several captures", "negativeFilm": "scanned from a negative",
    "positiveFilm": "scanned from a slide", "print": "scanned from a print",
}
ROLES = {
    "cawg.creator": "creator", "cawg.contributor": "contributor", "cawg.editor": "editor", "cawg.producer": "producer",
    "cawg.publisher": "publisher", "cawg.sponsor": "sponsor", "cawg.translator": "translator",
}


def role_of(i):
    return "AI agent" if i.get("is_agent") else ROLES.get(i["role"], clean(i["role"] or "no role given"))


def kind_of(vct):
    """A credential type in words: its last telling part"""
    parts = [p for p in re.split(r"[:/]", str(vct or "")) if p and not re.fullmatch(r"v?[\d.]+", p)]
    return clean(parts[-1].replace("-", " ").replace("_", " ")) if parts else "credential"


def text(r):
    """The report for a person, in Markdown. Words say everything that matters: no colour, no symbols alone"""
    o = [f"# {clean(r['file'])}", ""]
    if r.get("attached_picture_sha256"):
        o += ["This is about the **picture attached inside the PDF**, not the page the PDF shows. Nothing here vouches for the "
              "page: compare the two by eye.", ""]
    if r["verdict"] == "no credentials":
        o += ["**No Content Credentials were found in this file.**", ""]
        if r.get("linked_manifest"):
            o += [f"It links to credentials kept elsewhere, which this tool doesn't fetch: {clean(r['linked_manifest'])}", ""]
        o += [
            "That says nothing about whether the picture is real. Screenshots, chat apps, social networks and many editors "
            "remove credentials. If you were told it has them, ask for the original file, sent as a file.",
        ]
        return "\n".join(o)
    names = r["names_confirmed_online"]
    o += [{
        "failed": "**A CHECK FAILED. Don't rely on what this file says about itself.** The reasons are under Problems.",
        "partly checked": "**PARTLY CHECKED.** Nothing failed, but not everything could be checked. See Not checked.",
        "verified": "**VERIFIED.** The picture is unchanged since it was signed, and every signature in its history holds.",
    }[r["verdict"]]]
    if names is True:
        o += ["", "**Names confirmed.** Each domain below says the identity that signed is its own, and the signers hold "
              "against each identity's published history."]
        if any(s["identities"] and not s["time_stamp"] for s in r["steps"]):
            o += ["", "Some of it has no time stamp, so its keys were checked as of the date its signers gave. Someone "
                  "holding a key that has since been replaced could give an earlier date."]
    elif names is False:
        o += ["", "**Names not confirmed.** The domain names below are what the signers call themselves. Anyone can claim a "
              "domain in a file; run again with `--online` to ask the domains themselves, or see Names to look up. "
              "Without it, the file alone can't show whether its signers' identities have newer history it leaves out, "
              "such as a key replaced before the signing."
              if "domains" not in r else "**Names not all confirmed.** See Domains."]
    o += ["", "## What happened, oldest first", ""]
    for n, s in enumerate(r["steps"], 1):
        done = [a for a in s["actions"] if a.get("action") not in ("c2pa.opened", None)]
        heads = []
        for a in done:
            verb = str(a["action"])
            verb = VERBS.get(verb.replace("c2pa.", "", 1), clean(verb))
            source = SOURCES.get(str(a.get("digitalSourceType") or "").rsplit("/", 1)[-1])
            heads.append(verb + (f" ({source})" if source else ""))
        o += [f"### {n}. {'; '.join(heads) or 'Signed'}", ""]
        for a in done:
            tool = a.get("softwareAgent")
            tool = tool.get("name") if isinstance(tool, dict) else tool
            if tool:
                o.append(f"- With: {clean(tool)}")
            params = a.get("parameters")
            said = a.get("description") or (params.get("description") if isinstance(params, dict) else None)
            if said:
                o.append(f"- In the signers' words: \"{clean(said)}\"")
        by = s["seal_trusted_by"]
        below = ", so go by the signers below" if s["identities"] else ""
        seal = f"on {by}" if by else f"not on the C2PA trust list{below}" if by == "" else "not compared: the trust lists aren't here"
        o.append(f"- Sealed by: {clean(s['sealed_by'] or 'no one')} (its certificate is {seal})")
        o.append(f"- When: {s['time_stamp']}, time-stamped by {clean(s['time_stamp_by'])}" if s["time_stamp"] else "- When: no time stamp")
        if s["identities"]:
            o += ["", "| Who signed | As | Signature and credential | Credential | Vouched for by |", "|---|---|---|---|---|"]
            for i in s["identities"]:
                c = i.get("credential") or {}
                o.append("| " + " | ".join([
                    clean(i["name"] or i.get("did") or "unnamed"), role_of(i), i["verdict"].upper(),
                    kind_of(c.get("type")) if c else "-",
                    clean(i.get("issuer_name") or i.get("issuer") or "-"),
                ]) + " |")
        o.append("")
    if r["problems"]:
        o += ["## Problems", ""] + [f"- {p}" for p in r["problems"]] + [""]
    if r["unchecked"]:
        o += ["## Not checked", ""] + [f"- {u}" for u in r["unchecked"]] + [""]
    if r.get("domains"):
        said = {True: "CONFIRMED", False: "SAYS OTHERWISE", None: "NO ANSWER"}
        o += ["## Domains", ""] + [f"- {clean(d['domain'])}: {said[d['confirmed']]} ({clean(d['detail'])})" for d in r["domains"]] + [""]
    if r.get("names_to_look_up"):
        o += ["## Names to look up", "",
              "These domains haven't been asked yet. With a web browser, open the first address for each. If it has a `did=` "
              "record, that's the domain's answer; if not, open the second. The name is the domain's own only if the answer is "
              "the identity below, letter for letter.", ""]
        for x in r["names_to_look_up"]:
            o += [f"- {x['domain']}", f"  - In the file: `{x['did']}`"] + [f"  - Look up: {u}" for u in x["look_up"]]
        o.append("")
    o += ["## What this does and doesn't show", ""]
    o.append("- It shows who signed, what they said was done, and that nothing changed since. It doesn't show that what they said is true.")
    if len(r["steps"]) > 1:
        o.append("- Each step's signers vouch for the file as it was at that step. That a later step was made from an earlier one is the word of the later step's signers.")
    good = [i for s in r["steps"] for i in s["identities"] if i["verdict"] == "verified"]
    if any(i.get("is_agent") for i in good):
        o.append("- An AI agent's name rests on the credential its principal issued to it. Only the principal's domain is asked online.")
    if any((i.get("credential") or {}).get("withholds_details") for i in good):
        o.append("- Some credentials hold details that their holders chose not to show here. Their type is a name chosen by whoever issued them.")
    if good:
        o.append("- \"Vouched for by\" is who issued the signer's credential. Whether to trust that issuer is for the reader to decide.")
        o.append("- Credentials were checked as of when the file was signed, with the signed records it carries.")
    if any(s["seal_trusted_by"] == "" for s in r["steps"]):
        o.append("- A seal that isn't on the C2PA trust list still shows whether the file changed, but its name proves nothing. Rely on the signers in the table.")
    lib = r.get("c2pa_library")
    if lib:
        agrees = "found a problem" if lib["unexpected"] else "agrees that the file is intact"
        o.append(f"- Second opinion: the C2PA project's own library, {lib['library']}, {agrees}.")
    elif r["steps"]:
        why = "wasn't asked, since the picture is inside a PDF" if r.get("attached_picture_sha256") else "isn't installed"
        o.append(f"- No second opinion: the C2PA project's own library (c2pa-python) {why}.")
    return "\n".join(o)


def plain(x):
    """What JSON has no word for: CBOR's tagged values (dates) and bytes"""
    return x.value if isinstance(x, Tag) else b64u_enc(x) if isinstance(x, bytes) else str(x)


def main():
    ap = argparse.ArgumentParser(description="What is this picture, and who made it? Checks its Content Credentials (C2PA).")
    ap.add_argument("file", help="a PNG or JPEG, or a PDF with one attached: the original file, not a screenshot of it")
    ap.add_argument("--online", action="store_true", help="also ask each signer's domain whether the identity is its own")
    ap.add_argument("--json", action="store_true", help="print everything, as JSON")
    args = ap.parse_args()
    try:
        r = check(args.file, args.online)
    except Bad as e:
        r = {"file": os.path.basename(args.file), "verdict": "failed", "steps": [], "problems": [str(e)], "unchecked": [],
             "names_confirmed_online": None}
    except OSError as e:
        sys.exit(f"can't read the file: {e}")
    except Exception as e:  # a file made to confuse this tool doesn't get to look unchecked, let alone good
        r = {"file": os.path.basename(args.file), "verdict": "failed", "steps": [], "unchecked": [],
             "problems": [f"the credentials can't be read ({type(e).__name__})"], "names_confirmed_online": None}
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False, default=plain))
    else:
        print(text(r))
    sys.exit({"verified": 0, "failed": 1}.get(r["verdict"], 2))


if __name__ == "__main__":
    main()
