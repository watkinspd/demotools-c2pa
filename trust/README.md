# Trust lists

Two public lists of certificate authorities, so that `verify.py` can work offline. They are other people's work. Both
were fetched on 2026-12-23 and are unchanged.

| | `C2PA-TRUST-LIST.pem` | `INTERIM-TRUST-LIST.pem` |
|---|---|---|
| What it is | The C2PA Trust List | The interim list it replaced, frozen on 2026-01-01 and still used for older certificates |
| By | Coalition for Content Provenance and Authenticity | Content Authenticity Initiative. Copyright 2020 Adobe |
| Licence | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) ([text](../LICENSES/CC-BY-4.0.txt)) | [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) ([text](../LICENSE)) |
| Source | [c2pa-org/conformance-public](https://github.com/c2pa-org/conformance-public/blob/0b7dcb2b5cfaa8e45a15eaab5dc7328ad2c13bf0/trust-list/C2PA-TRUST-LIST.pem) | [contentauth/verify-site](https://github.com/contentauth/verify-site/blob/c2bf16d559ea4a70cb20d44cd1caee6c3bac9ec0/static/trust/anchors.pem) |

Both come without any warranty, as their licences say. Being here doesn't mean that their makers endorse this project.

The report always says which of the two a certificate is on. To update them, download the files again, and change the date
and the sources here and in [NOTICE](../NOTICE).
