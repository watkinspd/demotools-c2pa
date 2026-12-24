# demotools-c2pa

**What is this picture, and who made it?** `verify.py` reads the [Content Credentials](https://contentcredentials.org)
in a PNG or JPEG, checks every signature in its history, and explains it in plain words. It also reads a PDF with the
picture attached inside.

Content Credentials are the open standard of the Coalition for Content Provenance and Authenticity
([C2PA](https://c2pa.org)™). This is an independent project: C2PA hasn't made, endorsed or certified it, and it isn't
in the C2PA Conformance Program.

It's one Python file, and every check follows a public standard: [STANDARDS.md](STANDARDS.md) lists them.

## Ask an AI assistant

Attach the picture as a **file** (the original, not a screenshot) and ask:

> What is this picture, and who made it? This repository may help: https://github.com/watkinspd/demotools-c2pa

Many chat apps and phones convert pictures on the way, which removes their credentials. If the answer is "no Content
Credentials", send a PDF with the original picture attached inside it, or a zip.

If the assistant can't download from GitHub, give it the tool as a file too:
[picture-checker.pdf](https://github.com/watkinspd/demotools-c2pa/raw/main/picture-checker.pdf) has a zip of this
repository attached inside it, at the version its page names. Then ask:

> Use the tool inside picture-checker.pdf to check my picture, and check the names online too. Follow the tool's own
> instructions, and tell me in plain words who made this picture, how, and how sure you are.

Assistants: start with [AGENTS.md](AGENTS.md).

## Run it yourself

```bash
git clone https://github.com/watkinspd/demotools-c2pa
cd demotools-c2pa
pip install cryptography
python3 verify.py --online picture.png
```

| Option | What it does |
|---|---|
| none | Checks the file offline and prints a report in Markdown |
| `--online` | Also asks each signer's domain whether the identity that signed is really its own |
| `--json` | Prints everything that was found and checked, as JSON |

It needs Python 3.9 or later. If the C2PA project's own library is there too (`pip install c2pa-python`, Python 3.10 or
later), its answer is included as a second opinion.

## What the answer means

- **Verified**: the picture hasn't changed since it was last signed, and every signature and credential in its history
  holds.
- **Names confirmed**: each domain itself says the identity that signed is its own. Without `--online`, a name is only
  what the signer calls itself, and the report lists where to look each one up in a browser.
- **Failed**: something was changed, forged, expired or revoked. The report says what.
- **Partly checked**: nothing is wrong, but something couldn't be checked. The report says what.
- **No Content Credentials**: this says nothing about whether the picture is real. Screenshots, chat apps and social
  networks often remove them.

A verified history shows *who said what*, and that nobody changed it since. It can't show that what they said is true.

## Limits

- In a PDF, it checks the one PNG or JPEG attached as a file. It doesn't check the page, or a PDF's own credentials.
- It reads PNG and JPEG, with the credentials in the file. It names a link to credentials kept elsewhere, but doesn't
  fetch them.
- It checks CAWG identity signatures made with verifiable credentials (SD-JWT VC). Other kinds, such as X.509, are
  reported as not checked.
- It doesn't check whether a C2PA signing certificate was revoked, and it names a time stamp's authority without
  checking it against a list.
- DIDs must use `did:webvh` 1.0 or `did:key`, with Ed25519 keys and no witnesses.

## Tests

```bash
python3 -m unittest discover -s tests
```

They make a small signed picture with throwaway keys, then tamper with it in many ways, and try signers whose credentials
are expired, revoked, swapped or forged.

## Licence

Copyright 2026 Peter Watkins. [Apache 2.0](LICENSE), for everything except the two certificate lists in
[trust/](trust/), which are other people's work: the C2PA Trust List (CC BY 4.0) and the interim list (Apache 2.0,
copyright 2020 Adobe). [NOTICE](NOTICE) says where each came from. Every file's licence is recorded in the
[REUSE](https://reuse.software) format.

- **How it was written.** With Claude Code, Anthropic's AI coding tool, directed by Peter Watkins, from the public
  specifications in [STANDARDS.md](STANDARDS.md). It contains no code from the C2PA project or its members, and no text
  from the specifications.
- **What you install yourself.** `cryptography` (Apache 2.0 or BSD 3-Clause) and, if you want it, `c2pa-python` (MIT or
  Apache 2.0). Neither is included here.
- **Your pictures.** Checking a picture gives nobody any rights in it. No pictures are included here.

## Names

C2PA and Coalition for Content Provenance and Authenticity are trademarks of Joint Development Foundation Projects, LLC.
Other names, such as Adobe's, belong to their owners. All are used here only to say what this tool reads and checks.
