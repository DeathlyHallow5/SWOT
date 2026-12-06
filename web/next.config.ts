import type { NextConfig } from "next";

// Production builds are a static export embedded into the `swot` binary. In development the API
// is proxied to a local `swot serve`.
const dev = process.env.NODE_ENV !== "production";

const nextConfig: NextConfig = {
  output: dev ? undefined : "export",
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  experimental: { useTypeScriptCli: false, webpackBuildWorker: false },
  ...(dev
    ? { rewrites: async () => [{ source: "/api/:path*", destination: `${process.env.SWOT_API ?? "http://127.0.0.1:8484"}/api/:path*` }] }
    : {}),
};

export default nextConfig;
