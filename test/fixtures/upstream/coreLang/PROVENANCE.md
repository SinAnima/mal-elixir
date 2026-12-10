# coreLang 1.0.0 sources

Copied verbatim so `mix test` can load `main.mal` without the local
`upstream/` checkout.

- Source: https://github.com/mal-lang/coreLang
- Path: `src/main/mal/`
- Tag: `v1.0.0`
- Commit: `3d783d28784c628b1d0a11f2416e556db5123bc8`
- License: Apache License, Version 2.0
- Copied: 2026-12-08

| File | sha256 |
| --- | --- |
| `ComputeResources.mal` | `252abe476ad924851b17987e73e4d1954943ec3ed4bc1d900ce2bf59c36fefbc` |
| `DataResources.mal` | `ed93d52fbe49d5ce038a5dd851e6e2d08a5faa6573759a7818052001720e2d6b` |
| `IAM.mal` | `d205d5e83800adbc5b365e7606a7fd90fcdb8fc27d4e3b19e74d64c8e5ed290e` |
| `Networking.mal` | `4a67cadb81ef46104effc67707469315ecb5605906a17e8be94886227671c399` |
| `User.mal` | `2845c0c88575d1a266ff29a8d96ee6dcb2f05293610693e7003302e49db9e80a` |
| `Vulnerability.mal` | `343fbe010b93632fab1a5bb56d7872c85098f24a1dc653fbb9c16f5ca045e825` |
| `coreLang.mal` | `0da5ea9462979dfdcded1bab341fd7347e642089902838d21828ef4ef31ab8f1` |
| `main.mal` | `2cc8739bf6749bddcd82174c37eee4eb43d7dbce239187815a350256b7cd08e1` |

`main.json` is `maltoolbox compile` of `main.mal` with mal-toolbox 2.11.0 (`ed7206e4c3c2322913a9479546755d93f8a7f06d`), written 2026-12-10. 814424 bytes. sha256 `aa2147a2f22e1014fe200c75a147c6356f4ad009859f3924ba16a4918e4ebaff`.

```text
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/coreLang/main.mal \
  test/fixtures/upstream/coreLang/main.json
```
