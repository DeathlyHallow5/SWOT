import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { fixture } from "./server.mjs";

test("the header fixture serves the expected positive and negative controls", async (t) => {
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((resolve) => fixture.close(resolve)));
  await once(fixture, "listening");
  const base = `http://127.0.0.1:${fixture.address().port}`;

  const home = await fetch(base);
  assert.equal(home.status, 200);
  const links = await home.text();
  for (const route of ["/pages/baseline", "/pages/header-sample", "/api/baseline", "/api/cache-sample", "/openapi.json"]) {
    assert.ok(links.includes(`href="${route}"`), route);
  }

  const unknown = await fetch(base + "//%zz");
  assert.equal(unknown.status, 404);

  const baseline = await fetch(base + "/pages/baseline", { method: "HEAD" });
  const sample = await fetch(base + "/pages/header-sample?check=1", { method: "HEAD" });
  assert.equal(baseline.status, 200);
  assert.equal(sample.status, 200);
  for (const header of ["content-security-policy", "x-content-type-options", "x-frame-options"]) {
    assert.ok(baseline.headers.has(header), header);
    assert.ok(!sample.headers.has(header), header);
  }

  for (const [route, policy] of [["/api/baseline", "private, no-store"], ["/api/cache-sample", "public, max-age=60"]]) {
    const response = await fetch(base + route);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), policy);
    assert.equal((await response.json()).fixture, true);
  }

  const contract = await fetch(base + "/openapi.json");
  assert.equal(contract.status, 200);
  assert.deepEqual(Object.keys((await contract.json()).paths), ["/api/baseline", "/api/cache-sample"]);
  const unsupported = await fetch(base, { method: "POST" });
  assert.equal(unsupported.status, 405);
  assert.equal(unsupported.headers.get("allow"), "GET, HEAD");
});
