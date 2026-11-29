// SPDX-License-Identifier: Apache-2.0
// Fixture adapter for the maintained development issuer. Signed tokens pass
// through unchanged. The added grants support revocation, not renewal.

import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

const MAXIMUM_GRANTS = 16;

export async function startIssuerFixtureAdapter({ issuer, callback, client, clientSecret }) {
  const grants = new Set();
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url, "http://127.0.0.1");
      const { method } = request;
      const authorize = url.pathname === "/authorize" && ["GET", "POST"].includes(method);
      const token = url.pathname === "/token" && method === "POST";
      const revoke = url.pathname === "/revoke" && method === "POST";
      if (!authorize && !token && !revoke) return response.writeHead(404).end();

      const chunks = [];
      let length = 0;
      for await (const chunk of request) {
        length += chunk.length;
        if (length > 16 * 1024) return response.writeHead(413).end();
        chunks.push(chunk);
      }
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const name of ["content-type", "cookie"]) {
        if (request.headers[name]) headers.set(name, request.headers[name]);
      }
      if (token || revoke) {
        const form = new URLSearchParams(body?.toString("utf8"));
        if (form.get("client_id") !== client || form.get("client_secret") !== clientSecret) {
          return response.writeHead(401).end();
        }
        if (revoke) {
          grants.delete(form.get("token"));
          return response.writeHead(200, { "cache-control": "no-store" }).end();
        }
        if (form.get("grant_type") !== "authorization_code") {
          return response.writeHead(400, { "content-type": "application/json" })
            .end('{"error":"unsupported_grant_type"}');
        }
      }
      const upstream = await fetch(issuer + url.pathname + url.search, {
        method, headers, body, redirect: "manual", signal: AbortSignal.timeout(5000),
      });
      const outgoing = {};
      for (const name of ["content-type", "cache-control", "content-security-policy", "referrer-policy"]) {
        const value = upstream.headers.get(name);
        if (value !== null) outgoing[name] = value;
      }
      if (authorize) {
        const location = upstream.headers.get("location");
        if (location !== null) {
          const target = new URL(location);
          if (target.origin + target.pathname !== callback || target.searchParams.has("iss")) {
            return response.writeHead(502).end();
          }
          target.searchParams.append("iss", issuer);
          outgoing.location = target.toString();
        }
        const cookies = upstream.headers.getSetCookie();
        if (cookies.length) outgoing["set-cookie"] = cookies;
      }
      if (token && upstream.ok) {
        const issued = await upstream.json();
        if (grants.size >= MAXIMUM_GRANTS || typeof issued.access_token !== "string" ||
            typeof issued.id_token !== "string" || "refresh_token" in issued) {
          return response.writeHead(502).end();
        }
        const refresh = randomBytes(32).toString("base64url");
        grants.add(refresh);
        return response.writeHead(upstream.status, outgoing)
          .end(JSON.stringify({ ...issued, refresh_token: refresh }));
      }
      return response.writeHead(upstream.status, outgoing).end(Buffer.from(await upstream.arrayBuffer()));
    } catch {
      return response.writeHead(502).end("Local issuer fixture adapter request failed");
    }
  });
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  return "http://127.0.0.1:" + server.address().port;
}
