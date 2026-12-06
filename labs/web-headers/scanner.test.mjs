import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { fixture } from "./server.mjs";

const exec = promisify(execFile);
const binary = resolve(process.env.SWOT_TEST_BIN ?? "target/debug/swot");

test("SWOT crawls the fixture and does not resolve findings it could not recheck", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "swot-crawl-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  fixture.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => fixture.close(close)));
  await once(fixture, "listening");
  const url = `http://127.0.0.1:${fixture.address().port}/`;
  const first = join(directory, "first.json");
  const second = join(directory, "second.json");

  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", first], { timeout: 30000 });
  const result = JSON.parse(await readFile(first, "utf8"));
  const routes = new Map(result.assets.filter((asset) => asset.kind === "url")
    .map((asset) => [asset.attrs.route, asset.attrs.coverage]));
  assert.equal(routes.get("/pages/baseline"), "checked");
  assert.equal(routes.get("/pages/header-sample"), "checked");
  assert.equal(routes.get("/api/baseline"), "checked");
  assert.equal(routes.get("/openapi.json"), "checked");

  const findings = result.findings.filter((finding) => finding.module === "headers");
  assert.deepEqual(findings.map((finding) => finding.observation.rule).sort(),
    ["headers.csp.missing", "headers.framing.missing", "headers.nosniff.missing"]);
  assert.ok(findings.every((finding) => finding.observation.route === "/pages/header-sample"));

  await exec(binary, ["scan", url, "--allow-private", "--only", "seed,http", "--skip", "ports", "--out", second], { timeout: 30000 });
  const withoutChecks = JSON.parse(await readFile(second, "utf8"));
  assert.equal(withoutChecks.assets.find((asset) => asset.attrs?.route === "/pages/header-sample").attrs.coverage, "observed");
  const comparison = JSON.parse((await exec(binary, ["diff", first, second, "--json"])).stdout);
  assert.equal(comparison.resolved_findings.length, 0);
  assert.equal(comparison.unverified_findings.length, 3);
});

test("route coverage records unavailable responses and never follows a redirect to another origin", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "swot-crawl-boundary-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  let otherRequests = 0;
  const other = createServer((_, response) => {
    otherRequests += 1;
    response.end("Outside the selected origin");
  });
  other.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => other.close(close)));
  await once(other, "listening");
  const otherOrigin = `http://127.0.0.1:${other.address().port}`;

  const visited = new Set();
  const app = createServer((req, res) => {
    visited.add(req.url);
    if (req.url === "/redirect") {
      res.writeHead(302, { Location: otherOrigin + "/other" }).end();
    } else if (req.url === "/login") {
      res.writeHead(401).end();
    } else {
      const links = {
        "/": '<a href="/redirect">Redirect</a><a href="/login">Login</a><a href="/one">One</a><a href="/search?q=sample">Search</a>',
        "/one": '<a href="/two">Two</a>',
        "/two": '<a href="/three">Three</a>',
      };
      res.writeHead(200, { "Content-Type": "text/html" }).end(links[req.url] ?? "");
    }
  });
  app.listen(0, "127.0.0.1");
  t.after(() => new Promise((close) => app.close(close)));
  await once(app, "listening");
  const target = `http://127.0.0.1:${app.address().port}/`;
  const snapshot = join(directory, "snapshot.json");
  await exec(binary, ["scan", target, "--allow-private", "--only", "seed,http,headers", "--skip", "ports", "--out", snapshot], { timeout: 30000 });
  const result = JSON.parse(await readFile(snapshot, "utf8"));
  const routes = new Map(result.assets.filter((asset) => asset.kind === "url")
    .map((asset) => [asset.attrs.route, asset.attrs]));
  assert.equal(routes.get("/login").status, 401);
  assert.equal(routes.get("/login").coverage, "unavailable");
  assert.equal(routes.get("/redirect").coverage_reason, "redirect_not_followed");
  assert.equal(routes.get("/three").coverage, "skipped");
  assert.equal(routes.get("/three").coverage_reason, "depth_limit");
  assert.equal(otherRequests, 0);
  assert.ok(!visited.has("/three"));
  assert.ok(!visited.has("/search?q=sample"));
});
