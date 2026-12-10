import { createServer } from "node:http";

const controls = {
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

const cases = {
  "/pages/baseline": ["Baseline page", controls],
  "/pages/header-sample": ["Page with sample headers", { "Referrer-Policy": "no-referrer" }],
};

const apiCases = {
  "/api/baseline": "private, no-store",
  "/api/cache-sample": "public, max-age=60",
};

const spec = {
  openapi: "3.0.3",
  info: { title: "SWOT header fixture", version: "1.0.0" },
  paths: Object.fromEntries(Object.keys(apiCases).map((path) => [
    path,
    { get: { responses: { 200: { description: "Synthetic response" } } } },
  ])),
};

const fixtureJson = JSON.stringify({ fixture: true, message: "Synthetic data only" });

export const fixture = createServer((request, response) => {
  // Match literal fixture routes. Unrecognized request targets get a 404.
  const path = request.url.split("?", 1)[0];
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { Allow: "GET, HEAD" }).end();
    return;
  }
  if (path === "/") {
    const links = [...Object.keys(cases), ...Object.keys(apiCases), "/openapi.json"];
    const list = links.map((url) => `<li><a href="${url}">${url}</a></li>`).join("");
    // The script reference is a fingerprint for the advisories fixture; the file itself is not served.
    response.writeHead(200, { ...controls, "Content-Type": "text/html; charset=utf-8" })
      .end(`<!doctype html><html lang="en"><title>SWOT test fixture</title><script src="/static/jquery-3.4.1.min.js"></script><h1>SWOT test fixture</h1><ul>${list}</ul></html>`);
  } else if (Object.hasOwn(cases, path)) {
    const [title, headers] = cases[path];
    response.writeHead(200, { ...headers, "Content-Type": "text/html; charset=utf-8" })
      .end(`<!doctype html><html lang="en"><title>${title}</title><h1>${title}</h1></html>`);
  } else if (Object.hasOwn(apiCases, path)) {
    response.writeHead(200, { ...controls, "Cache-Control": apiCases[path], "Content-Type": "application/json" })
      .end(fixtureJson);
  } else if (path === "/.well-known/security.txt") {
    // Synthetic file: a Contact but no Expires, so one informational finding is expected.
    response.writeHead(200, { ...controls, "Content-Type": "text/plain; charset=utf-8" })
      .end("# SWOT fixture\nContact: mailto:security@example.test\n");
  } else if (path === "/openapi.json") {
    response.writeHead(200, { ...controls, "Content-Type": "application/json" }).end(JSON.stringify(spec));
  } else {
    response.writeHead(404, { ...controls, "Content-Type": "text/plain; charset=utf-8" }).end("Not found");
  }
});

if (import.meta.main) {
  fixture.listen(8080, "0.0.0.0");
}
