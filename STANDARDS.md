# The standards behind each check

Everything `verify.py` checks is defined by a public specification, listed here. Anyone can write another verifier from
these documents, and no account, service or key from anyone is needed to run this one.

A few labels aren't defined by any specification yet. They're listed too, with what each one holds.

## What is checked, and by which specification

| In the file | What is checked | Specification |
|---|---|---|
| The manifest | Where it sits in the file and how it's laid out | [C2PA™ 2.5](https://spec.c2pa.org/specifications/specifications/2.5/index.html), JUMBF (ISO/IEC 19566-5), [CBOR, RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) |
| The picture | Its hash, `c2pa.hash.data` | C2PA 2.5 |
| The history | Actions (`c2pa.actions.v2`) and the files it was made from (`c2pa.ingredient.v3`) | C2PA 2.5, [IPTC digital source types](https://cv.iptc.org/newscodes/digitalsourcetype/) |
| The seal on each step | A COSE signature with an X.509 certificate, compared with the C2PA trust lists | C2PA 2.5, [COSE, RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) |
| The time | A signed time stamp | [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) |
| Who signed, and as what | The `cawg.identity` assertion and its roles, such as `cawg.creator` | [CAWG Identity Assertion 1.4](https://cawg.io/identity/1.4/) |
| The signers' names | `cawg.metadata`, with IPTC's `Contributor` | [CAWG Metadata Assertion 1.1](https://cawg.io/metadata/1.1/) |
| Each signer's credential | The issuer's signature, what was disclosed, and the holder's signature | [SD-JWT, RFC 9901](https://www.rfc-editor.org/rfc/rfc9901), [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) (IETF draft) |
| What the holder agreed to sign | Transaction data, whose hash is in the holder's signature | [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), appendix B.3.3.1 |
| Whether it was revoked | The issuer's signed status list | [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/) (IETF draft) |
| Each signer's identity | A decentralized identifier and its whole history of keys | [W3C DID Core](https://www.w3.org/TR/did-core/), [did:webvh 1.0](https://identity.foundation/didwebvh/v1.0/), [did:key](https://w3c-ccg.github.io/did-key-spec/) |
| Each entry in that history | Its signature | [W3C Data Integrity EdDSA](https://www.w3.org/TR/vc-di-eddsa/) (`eddsa-jcs-2022`), [JCS, RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) |

## Labels no specification defines yet

C2PA and CAWG expect makers of tools to need labels of their own, and set the rule for them: a label that isn't theirs
begins with its maker's own Internet domain name ([CAWG 1.4, section 5.3](https://cawg.io/identity/1.4/)). It's common:
Adobe Firefly, for one, writes `com.adobe.app-enforced` in its pictures.

`verify.py` knows the labels below by how they end, whatever domain they begin with, so files from any maker's tools can
use them.

### One new idea, offered as a draft

| Label | Why it's needed |
|---|---|
| `org.trovon.delegated_agent.draft` | The role of an **AI agent acting for someone**. CAWG's roles (creator, editor, publisher and so on) say what a named actor did, and none says that the actor is an agent acting for a person or an organization. CAWG allows other values for a role. This one is marked `.draft` because it's a proposal: when CAWG has a role for agents, that should be used. |

### Packaging for existing standards

These three carry nothing new. Each is a name for a place to put something the standards above already define. In the
files this repository was first written for, they begin with the same domain as the role above.

| Label ends in | What it holds | Why it's needed |
|---|---|---|
| `.sd_jwt_presentation` (a CAWG `sig_type`) | An SD-JWT VC presentation and its OpenID4VP transaction data, exactly as signed | CAWG 1.4 defines signature types for X.509 certificates and identity claims aggregators, and none for a verifiable credential signed by its own holder. CAWG has a [draft](https://cawg.io/identity/1.3-draft+vc-vp/) for signing with verifiable credentials, in another format |
| `.evidence` (a C2PA assertion) | The signers' did:webvh logs and their issuers' status lists, as they were when the file was signed | So that the credentials can be checked offline, years later. Each record is signed by its own author |
| `:transaction-data:c2pa-asset` (an OpenID4VP transaction data type) | The SHA-256 of the CAWG `signer_payload`, the role, the file's name and what the signer was shown | OpenID4VP leaves the types to those who use them |

Other C2PA tools check the picture, the history and the seals in these files as in any other. For the identity signatures
they report `cawg.identity.sig_type.unknown`, the code CAWG gives for a type a tool doesn't know.

A credential's type (`vct`) is a name its issuer chooses, as SD-JWT VC intends. `verify.py` shows it and gives it no
special meaning.

## Terms of the specifications

`verify.py` follows these documents, and contains none of their text. These are the terms that each states for itself.

| Specification | Copying the document | Patents, as its makers have agreed |
|---|---|---|
| C2PA | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Working group participants license their essential claims royalty-free, as in the [W3C Patent Policy (2004)](https://www.w3.org/Consortium/Patent-Policy-20040205/) |
| CAWG, did:webvh | Decentralized Identity Foundation terms. Sample code is Apache 2.0 | The W3C Patent Policy (2004) |
| OpenID4VP | Free to use for writing specifications and implementing this one, with credit to the OpenID Foundation | See the notices in its appendix G |
| RFCs and IETF drafts | [IETF Trust provisions](https://trustee.ietf.org/license-info). Code in them is Revised BSD | See the [IETF's patent disclosures](https://datatracker.ietf.org/ipr/) |
| IPTC digital source types | CC BY 4.0. Only the codes are used here; their descriptions are our own | |

## Conventions

- **A domain's own identity** (`--online`). The DID names the domain in `alsoKnownAs`, from DID Core. The domain names
  the DID in a TXT record `did=…` at `_did.<domain>`, or in a text file at `/.well-known/did`. The IETF draft
  [High Assurance DIDs with DNS](https://datatracker.ietf.org/doc/draft-carter-high-assurance-dids-with-dns/) uses the
  same `_did` name, with a URI record. The DID's published history must begin with the copy in the file. If it goes
  on further, it is checked, and the signers are checked again against it, as of the time of signing: a file can't hide
  that a key was replaced by leaving out the newest entries.
- **Keys kept for one job.** A key whose name starts with `email-`, `attest-`, `catalog-` or `wake-` and a number isn't
  accepted for signing other credentials. This is stricter than the standards ask.
- **As of when.** Credentials are checked as of the file's time stamp. A signer may have signed up to 25 hours before it,
  since a file with several signers is stamped once the last has signed.
