# Adrenaline web header fixture

Start from the repository root with `docker compose -f labs/web-headers/compose.yaml up -d`.
The fixture publishes `http://127.0.0.1:18080/`. All response content is synthetic.

| Route | Expected observation |
| --- | --- |
| `/` | Links to the four comparison routes and the OpenAPI document |
| `/pages/baseline` | CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy are present |
| `/pages/header-sample` | Only Referrer-Policy is present |
| `/api/baseline` | Cache-Control is private, no-store |
| `/api/cache-sample` | Cache-Control is public, max-age=60, on an intentionally public synthetic response |
| `/openapi.json` | Lists both API operations |
| `/account` | 401 without `Authorization: Bearer adrenaline-fixture-token`; with it, an HTML page without Content-Security-Policy |
| `/.well-known/security.txt` | Synthetic file with a Contact and no Expires |

The token is synthetic and can be changed with the `FIXTURE_TOKEN` environment variable.
An anonymous scan records `/account` as unavailable with HTTP 401. A scan started with
`--header "Authorization: Bearer adrenaline-fixture-token"` checks the route and reports its missing
header; the snapshot, event stream and HTML report carry the header name only.

The cache pair validates the recorded policy. Public caching of the sample payload is expected.
The fixture serves plain HTTP and implements GET and HEAD.

Stop it with `docker compose -f labs/web-headers/compose.yaml down`.

Run the fixture checks with Node.js 24 using `node --test labs/web-headers/server.test.mjs`.
CI runs the same checks on an ephemeral loopback port. To compare scan results, see the
[next Adrenaline milestones](../../docs/ROADMAP-WIP.md#следующее-обновление--аудит-приложений-и-api).

## Check the Adrenaline assessment

Open a saved scan of the fixture in Adrenaline and select **Assessment**. Upload
`http://127.0.0.1:18080/openapi.json` as a downloaded JSON file and upload
[`observations.json`](observations.json) as the observed responses. Select **Assess coverage**.
Both declared API operations should be checked. The comparison pages are outside the API
specification and only `/pages/header-sample` should have header findings.

For your own application, provide an array of method, route, status and response headers.
Routes are paths without queries or fragments. Include all relevant header names and values
for each response being assessed, with cookie values removed and cookie attributes retained.
Adrenaline reads the JSON locally without contacting the URLs in the document.
