# pytm v1.4.1 sources

Copied so `mix test` can load the catalog and the JSON fixture without
the local `upstream/` checkout. Python is not started by the tests.

- Source: https://github.com/OWASP/pytm
- Tag: `v1.4.1`
- Commit: `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`
- License: MIT, plus the CAPEC grant and disclaimer in that repository's `LICENSE` and in `NOTICE`
- Copied: 2026-12-08

| File | Upstream path | sha256 |
| --- | --- | --- |
| `threats.json` | `pytm/threatlib/threats.json` | `0ba13d12cf8d67c2e18488f441e47368229c3875e519848f3e26e8a6b824e075` |
| `input.json` | `tests/input.json` | `99e6c32db28f53f0c576c1586fdf8c08d8d6c2a6011ed1f038c3bbf2e4a5fd22` |

`oracle.json` is not a copy. It is the normalized output of `TM.check` and `TM.resolve` for `tm.py` and for one accepted and one rejected fixture per active rule. sha256 `b18b046ac32f5b4d63fc5cb1fbdb5586a76396076c562fc009fb071c63ceee28`.
