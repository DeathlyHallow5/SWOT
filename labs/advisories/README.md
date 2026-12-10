# Adrenaline advisory fixture

`fixture-osv.json` holds four synthetic OSV records for the `advisories` module. None of them
describes a real vulnerability; the identifiers, alias and reference URL are placeholders.

| Record | Purpose |
| --- | --- |
| `ADRENALINE-FIXTURE-0001` | `npm:jquery` before 3.5.0 with a CVSS v3.1 vector, a CWE and a reference. Reached through the built-in product map. |
| `ADRENALINE-FIXTURE-0002` | Exact version `3.4.1` of `jQuery` in the private `Adrenaline` ecosystem, matched by technology name. |
| `ADRENALINE-FIXTURE-0003` | Withdrawn record that must never produce a finding. |
| `ADRENALINE-FIXTURE-0004` | `nginx` range in the `Adrenaline` ecosystem; the web fixture does not serve nginx, so it stays silent. |

The web fixture in [`labs/web-headers`](../web-headers/README.md) references
`jquery-3.4.1.min.js` from its start page, so a scan of it with the fixture records yields two
`advisories` findings on `technology:jQuery@3.4.1`, both with tentative confidence.

```sh
cargo build --locked -p adrenaline
./target/debug/adrenaline advisories labs/advisories/fixture-osv.json
./target/debug/adrenaline scan http://127.0.0.1:18080/ --allow-private --skip ports \
  --advisories labs/advisories/fixture-osv.json --out scan.json
```

`node --test labs/web-headers/scanner.test.mjs` runs the same scenario on an ephemeral port.
