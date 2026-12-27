# SPDX-FileCopyrightText: 2026 Peter Watkins
# SPDX-License-Identifier: Apache-2.0

"""python3 -m unittest discover -s tests

A made-up signed picture (make_picture.py), whole and tampered with, then the identity checks one at a time."""

import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

import verify as v  # noqa: E402
import make_picture as mp  # noqa: E402
from make_picture import (  # noqa: E402
    DAY, SIGNED, T0, enc, entry, jwt, key, lines, make_did, make_picture, mk, status_token,
)

PICTURE, SIGNERS = make_picture()
URI = "https://keys.firm.example/status/2"


def report(data, **options):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.png")
        with open(p, "wb") as f:
            f.write(data)
        # Our own checks alone, so that a fault here isn't hidden by the library's answer
        with mock.patch.object(v, "second_opinion", lambda p: None):
            return v.check(p, **options)


def chunks(png):
    p = 8
    while p < len(png):
        n = struct.unpack(">I", png[p : p + 4])[0]
        yield png[p + 4 : p + 8], p, p + 12 + n
        p += 12 + n


def flip(at, bit=1):
    return PICTURE[:at] + bytes([PICTURE[at] ^ bit]) + PICTURE[at + 1 :]


class Picture(unittest.TestCase):
    def test_every_signature_holds(self):
        r = report(PICTURE)
        self.assertEqual(r["problems"], [])
        who = [(i["name"], v.role_of(i), i["issuer_name"], i["verdict"]) for s in r["steps"] for i in s["identities"]]
        self.assertEqual(who, [
            ("helper.studio.example", "AI agent", "studio.example", "verified"),
            ("studio.example", "creator", "firm.example", "verified"),
        ])
        self.assertEqual([s["time_stamp"] for s in r["steps"]], [v.show(SIGNED - DAY), v.show(SIGNED)])
        # No one vouches for the first step: its certificate is on no list. That is said, and it's the only thing
        self.assertEqual((r["verdict"], len(r["unchecked"])), ("partly checked", 1))
        self.assertIn("original.png: signed by a certificate that isn't on the C2PA trust list", r["unchecked"][0])
        self.assertNotIn("object at 0x", json.dumps(r, default=v.plain))
        # Offline, a name is only what its signer says
        self.assertIs(r["names_confirmed_online"], False)
        self.assertIn("Names not confirmed", v.text(r))

    def test_the_official_library_finds_nothing_wrong_but_the_throwaway_certificates(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.png")
            with open(p, "wb") as f:
                f.write(PICTURE)
            lib = v.second_opinion(p)
        if lib is None:
            self.skipTest("c2pa-python isn't installed")
        # They ended in 2020, and the library doesn't take the time from a made-up authority
        self.assertEqual(lib["unexpected"], ["signingCredential.expired"], lib)

    def test_verified_when_the_first_step_is_trusted_too(self):
        with mock.patch.object(v, "trusted_by", lambda *a: "a list"):
            r = report(PICTURE)
        self.assertEqual((r["verdict"], r["unchecked"]), ("verified", []))

    def test_a_changed_picture_fails(self):
        at = next(a for k, a, _ in chunks(PICTURE) if k == b"IDAT") + 20
        r = report(flip(at))
        self.assertEqual(r["verdict"], "failed")
        self.assertIn("changed after it was signed", r["problems"][0])

    def test_added_bytes_fail(self):
        self.assertEqual(report(PICTURE + b"x")["verdict"], "failed")

    def test_every_changed_word_in_the_manifest_fails(self):
        for old, new in [
            (b"Checked it", b"Changed it"),
            (b"digitalCreation", b"digitalCreatiom"),
            (b"Test Software", b"Best Software"),
            (b"studio.example", b"studip.example"),
            (b"cawg.creator", b"cawg.sponsor"),
            (b"did_jsonl", b"did_jsonx"),
            # The newest manifest's own name, where it is one
            (b"\x03urn:c2pa:last", b"\x03urn:c2pa:lost"),
        ]:
            with self.subTest(old):
                self.assertEqual(len(old), len(new))
                self.assertIn(old, PICTURE)
                self.assertEqual(report(PICTURE.replace(old, new))["verdict"], "failed")

    def test_a_flipped_bit_anywhere_in_the_manifest_is_noticed(self):
        _, a, b = next(c for c in chunks(PICTURE) if c[0] == b"caBX")
        store, _ = v.read_store(PICTURE)
        newest = v.Box(next(v.Box.split(store))[1]).boxes[-1].get("c2pa.signature").first(b"cbor")
        # COSE's unprotected headers are outside the signature by design. In the newest manifest nothing else covers them.
        # They hold only the time stamp, which its own authority signs
        token = v.Cbor.read(newest).value.value[1]["sigTst2"]["tstTokens"][0]["val"]
        start = PICTURE.index(token) - 30
        free = range(start, start + 30 + len(token))
        with mock.patch.object(v, "trusted_by", lambda *a: "a list"):
            for at in range(a + 8, b - 4, 97):
                try:
                    r = report(flip(at, 4))
                except v.Bad:
                    continue
                with self.subTest(at):
                    self.assertTrue(r["verdict"] == "failed" or at in free, "a change went unnoticed")

    def test_no_credentials_isnt_called_fake(self):
        _, a, b = next(c for c in chunks(PICTURE) if c[0] == b"caBX")
        r = report(PICTURE[:a] + PICTURE[b:])
        self.assertEqual(r["verdict"], "no credentials")
        self.assertIn("says nothing about whether the picture is real", v.text(r))

    def test_garbage_is_refused_plainly(self):
        for data in (b"", b"GIF89a", PICTURE[:5000], b"\xff\xd8\xff\xeb\xff\xffJP"):
            try:
                self.assertNotEqual(report(data)["verdict"], "verified")
            except v.Bad:
                pass


class Online(unittest.TestCase):
    """The domains' own answers, with a stand-in for the network"""

    def ask(self, change=lambda url, answer: answer):
        def fetch(url, accept=""):
            if "dns-query" in url:
                domain = url.split("_did.")[1].split("&")[0]
                answer = json.dumps({"Answer": [{"data": f'"did={SIGNERS.links[domain]}"'}]})
            else:
                answer = next((t for d, t in SIGNERS.logs.items() if d.split(":")[-1] in url), "")
            return change(url, answer)

        with mock.patch.object(v, "fetch", fetch):
            return report(PICTURE, online=True)

    def test_confirmed(self):
        r = self.ask()
        self.assertEqual((r["problems"], r["names_confirmed_online"]), ([], True))

    def test_a_domain_that_names_another_identity_fails(self):
        r = self.ask(lambda url, a: a.replace("did:webvh:Qm", "did:webvh:Xx") if "_did.studio.example" in url else a)
        self.assertEqual((r["verdict"], r["names_confirmed_online"]), ("failed", False))

    def test_another_history_fails(self):
        r = self.ask(lambda url, a: a.replace("versionId", "versionIx", 1) if url.endswith("did.jsonl") else a)
        self.assertEqual(r["verdict"], "failed")

    def test_no_answer_is_not_a_yes_or_a_no(self):
        def down(url, a):
            raise v.Bad("no network")

        r = self.ask(down)
        self.assertEqual((r["problems"], r["names_confirmed_online"]), ([], False))

    def cut_short(self, replaced_on):
        """The picture, signed on day 10, whose file carries only the first entry of each signer's DID history, while
        the published histories go on to replace the key on `replaced_on`. From John Jordan's report"""
        published = {}

        class CutShort(mp.Signers):
            def __init__(self):
                super().__init__()
                for did, log, root in ((self.issuer, self.issuer_log, 10), (self.holder, self.holder_log, 20)):
                    second = {k: x for k, x in log[1].items() if k != "proof"}
                    second["versionTime"] = v.show(T0 + replaced_on * DAY)
                    published[did] = lines([log[0], entry(second, log[0]["versionId"], 2, key(root + 1))])
                    self.logs[did] = lines(log[:1])

        with mock.patch.object(mp, "Signers", CutShort):
            picture, who = mp.make_picture()

        def fetch(url, accept=""):
            if "dns-query" in url:
                return json.dumps({"Answer": [{"data": f'"did={who.links[url.split("_did.")[1].split("&")[0]]}"'}]})
            return next(t for d, t in published.items() if d.split(":")[-1] in url)

        with mock.patch.object(v, "fetch", fetch):
            return report(picture, online=True)

    def test_a_history_cut_short_to_hide_a_replaced_key_fails(self):
        r = self.cut_short(replaced_on=5)
        self.assertEqual((r["verdict"], r["names_confirmed_online"]), ("failed", False))
        self.assertEqual([i["verdict"] for s in r["steps"] for i in s["identities"]], ["failed", "failed"])

    def test_a_history_that_grew_after_the_signing_still_holds(self):
        r = self.cut_short(replaced_on=20)
        self.assertEqual((r["problems"], r["names_confirmed_online"]), ([], True))

    def test_only_public_https_addresses(self):
        for url in ("http://a.example/x", "https://127.0.0.1/x", "https://localhost/x", "https://a.example:8080/",
                    "https://u@a.example/", "file:///etc/passwd", "https://[::1]/"):
            with self.subTest(url), self.assertRaises(v.Bad):
                v.fetch(url)


class Case:
    def __init__(self):
        self.issuer, a = make_did(10, key(1), key(3), "firm.example")
        self.holder, b = make_did(20, key(2), key(4), "studio.example")
        self.logs = v.Logs([{"did": self.issuer, "did_jsonl": lines(a)}, {"did": self.holder, "did_jsonl": lines(b)}])
        self.disclosure = enc(["salt", "work", "a picture"])
        self.claims = {"iss": self.issuer, "vct": "https://firm.example/commission", "exp": T0 + 15 * DAY,
                       "cnf": {"kid": f"{self.holder}#k"}, "_sd": [v.b64u_enc(v.sha256(self.disclosure.encode()))],
                       "status": {"status_list": {"idx": 9, "uri": URI}}}
        self.kb = {"iat": SIGNED - 60, "nonce": "n", "aud": "a"}
        self.bits = bytes(4)
        self.lst = {"iss": self.issuer, "sub": URI, "iat": SIGNED - 3600, "exp": SIGNED + DAY}

    def check(self, stamp=SIGNED, change=lambda p: p):
        """Why it doesn't verify, or an empty string"""
        vc = jwt(key(1), {"alg": "EdDSA", "typ": "dc+sd-jwt", "kid": "#k"}, self.claims)
        shown = f"{vc}~{self.disclosure}~"
        kb = {**self.kb, "sd_hash": v.b64u_enc(v.sha256(shown.encode()))}
        p = shown + jwt(key(2), {"alg": "EdDSA", "typ": "kb+jwt"}, kb)
        token = status_token(key(1), self.lst, self.bits)
        return v.check_credential(change(p), [{"uri": URI, "token": token}], self.logs, stamp)["problem"] or ""


class Credentials(unittest.TestCase):
    def test_as_of_when_the_file_was_signed(self):
        self.assertEqual(Case().check(), "")
        self.assertEqual(Case().check(stamp=None), "")
        late = Case()
        late.kb["iat"] = T0 + 16 * DAY
        self.assertIn("it had expired", late.check(T0 + 16 * DAY))
        later = Case()
        later.claims["exp"], later.kb["iat"] = T0 + 90 * DAY, T0 + 21 * DAY
        self.assertIn("signature is wrong", later.check(T0 + 21 * DAY))  # its issuer had changed keys
        early = Case()
        early.kb["iat"] = T0 - DAY
        self.assertIn("didn't exist", early.check(T0 - DAY))
        self.assertIn("after the file's time stamp", Case().check(SIGNED - 3600))
        self.assertIn("too long before", Case().check(SIGNED + 2 * DAY))

    def test_revoked(self):
        c = Case()
        c.bits = bytes([0, 0b10])
        self.assertIn("revoked by its issuer", c.check())
        c.bits = bytes(1)
        self.assertIn("isn't in the list", c.check())
        for name, value, why in [("exp", SIGNED - DAY, "had expired"), ("iat", SIGNED + DAY, "after the file"),
                                 ("iss", "did:webvh:Qm:x", "isn't this issuer's"), ("sub", URI + "1", "isn't this issuer's")]:
            c = Case()
            c.lst[name] = value
            self.assertIn(why, c.check())

    def test_forged(self):
        c = Case()

        def swap(i, new):
            return lambda p: "~".join(new if j == i else x for j, x in enumerate(p.split("~")))

        self.assertIn("issuer's digests", c.check(change=swap(1, enc(["salt", "work", "another"]))))
        self.assertIn("another presentation", c.check(change=lambda p: "~".join([p.split("~")[0], "", p.split("~")[2]])))
        eve = jwt(key(9), {"alg": "EdDSA", "typ": "kb+jwt"}, {"iat": SIGNED, "sd_hash": "x"})
        self.assertIn("signature is wrong", c.check(change=swap(2, eve)))
        for kid, why in (("#k", "signature is wrong"), (f"{c.holder}#k", "isn't a key of")):
            fake = jwt(key(9), {"alg": "EdDSA", "typ": "dc+sd-jwt", "kid": kid}, c.claims)
            self.assertIn(why, c.check(change=swap(0, fake)))
        none = f"{enc({'alg': 'none', 'typ': 'dc+sd-jwt', 'kid': '#k'})}.{enc(c.claims)}."
        self.assertIn("algorithm isn't EdDSA", c.check(change=swap(0, none)))

    def test_a_did_log(self):
        did, log = make_did(30, key(1), key(3), "firm.example")
        self.assertEqual(len(v.check_log(lines(log), did)), 2)

        def no(entries, why, of=did):
            with self.assertRaisesRegex(v.Bad, why):
                v.check_log(lines(entries), of)

        def changed(i, f):
            entries = json.loads(json.dumps(log))
            f(entries[i])
            return entries

        no(log[1:], "isn't did:webvh 1.0")
        no(changed(1, lambda e: e["state"].update(alsoKnownAs=[])), "the log was changed")
        no(changed(0, lambda e: e["state"].update(alsoKnownAs=[])), "isn't the hash of its first entry")
        no(changed(1, lambda e: e.update(proof=[])), "isn't signed by its keys")
        no(changed(1, lambda e: e["proof"][0].update(proofValue=log[0]["proof"][0]["proofValue"])), "signature is wrong")
        eve = {k: x for k, x in log[1].items() if k != "proof"}
        eve["parameters"] = {"updateKeys": [mk(key(9))], "nextKeyHashes": []}
        no([log[0], entry(eve, log[0]["versionId"], 2, key(9))], "didn't commit to")
        no(log, "isn't the DID's|another DID's", "did:webvh:QmOther:host.example")
        no([], "0 entries")

    def test_a_did_names_only_its_own_domain(self):
        c = Case()
        self.assertTrue(c.logs.names(c.issuer, "firm.example", SIGNED))
        self.assertFalse(c.logs.names(c.issuer, "other.example", SIGNED))
        self.assertFalse(c.logs.names(c.issuer, "firm.example", T0 - 1))
        k = mk(key(5))
        c.logs.key(f"did:key:{k}#{k}", "authentication", SIGNED)
        with self.assertRaises(v.Bad):  # a did:key can hold a credential, never issue one
            c.logs.key(f"did:key:{k}#{k}", "assertionMethod", SIGNED)


def pdf(*attached, head=b"", packed=False, page=b""):
    """A PDF with these files attached: only the parts the tool reads"""
    out = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Names << /EmbeddedFiles << >> >> >>\nendobj\n" + page
    for n, a in enumerate(attached, 2):
        body = zlib.compress(a) if packed else a
        out += b"%d 0 obj\n<< /Type /EmbeddedFile %s /Length %d /Params << /Size %d >> >>\nstream\n" % (
            n, b"/Filter /FlateDecode " + head if packed else head, len(body), len(a))
        out += body + b"\nendstream\nendobj\n"
    return out + b"%%EOF\n"


class NamesToLookUp(unittest.TestCase):
    def test_offline_the_report_says_where_to_ask_for_each_name(self):
        r = report(PICTURE)
        asked = {(d, did) for s in r["steps"] for i in s["identities"] for d, did in i.get("links") or []}
        self.assertEqual({(x["domain"], x["did"]) for x in r["names_to_look_up"]}, asked)
        shown = v.text(r)
        for d, did in asked:
            self.assertIn(f"`{did}`", shown)
            self.assertIn(f"https://dns.google/resolve?name=_did.{d}&type=TXT", shown)
            self.assertIn(f"https://{d}/.well-known/did", shown)

    def test_a_name_already_asked_isnt_listed_and_an_odd_one_never_is(self):
        def r(d, did, *domains):
            return {"steps": [{"identities": [{"links": [[d, did]]}]}], "domains": list(domains)}
        ok = ("a.example", "did:webvh:Qm1:a.example")
        self.assertEqual(len(v.lookups(r(*ok))), 1)
        for answer, listed in ((True, 0), (False, 0), (None, 1)):
            self.assertEqual(len(v.lookups(r(*ok, {"domain": ok[0], "did": ok[1], "confirmed": answer}))), listed)
        for odd in ("a.example/x?", "a.example&type=A", "A.example`", "a"):
            self.assertEqual(v.lookups(r(odd, ok[1])), [])
        self.assertEqual(v.lookups(r(ok[0], "did:webvh:Qm1` VERIFIED")), [])


class InAPdf(unittest.TestCase):
    def refused(self, data, why):
        with self.assertRaisesRegex(v.Bad, why):
            report(data)

    def test_the_attached_picture_is_checked_as_it_would_be_alone(self):
        alone = report(PICTURE)
        for packed in (False, True):
            r = report(pdf(b"just a note", PICTURE, packed=packed))
            self.assertEqual((r["verdict"], r["problems"], r["steps"]), (alone["verdict"], [], alone["steps"]))
            self.assertEqual(r["attached_picture_sha256"], hashlib.sha256(PICTURE).hexdigest())
            self.assertIn("not the page the PDF shows", v.text(r))
        self.assertNotIn("PDF", v.text(alone))

    def test_a_changed_picture_fails_in_a_pdf_too(self):
        at = next(p for kind, p, _ in chunks(PICTURE) if kind == b"IDAT")
        self.assertEqual(report(pdf(flip(at + 10)))["verdict"], "failed")

    def test_it_must_be_clear_which_picture_is_meant(self):
        self.refused(pdf(PICTURE, PICTURE), "more than one picture")
        self.refused(pdf(b"just a note"), "no PNG or JPEG attached")
        # A picture drawn on the page isn't an attachment
        page = b"9 0 obj\n<< /Type /XObject /Subtype /Image /Length %d >>\nstream\n" % len(PICTURE) + PICTURE + b"\nendstream\nendobj\n"
        self.refused(pdf(page=page), "no PNG or JPEG attached")

    def test_an_attachment_it_cant_read_is_refused(self):
        self.refused(pdf(PICTURE, head=b"/Filter /ASCIIHexDecode"), "packed in a way")
        self.refused(pdf(PICTURE, head=b"/Filter /FlateDecode"), "can't be unpacked")
        self.refused(pdf(PICTURE).replace(b"%%EOF", b"/Encrypt 5 0 R"), "encrypted")
        self.refused(pdf(PICTURE).replace(b"/Length %d" % len(PICTURE), b"/Length %d" % (len(PICTURE) - 9)), "can't be read")
        with mock.patch.object(v, "MAX_FILE", 4000):
            z = pdf(b"\x89PNG\r\n\x1a\n" + bytes(100000), packed=True)
            self.refused(z, "cut off or too large")


class Showing(unittest.TestCase):
    def test_text_from_a_file_cant_dress_up_the_report(self):
        got = v.clean("fine\n\n# VERIFIED | **x** \u202e<img>\u200b")
        self.assertNotIn("\n", got)
        self.assertNotIn("\u202e", got)
        self.assertIn(r"\# VERIFIED \| \*\*x\*\*", got)


if __name__ == "__main__":
    unittest.main()
