# Tailscale Access for Traefik v3

![Tailscale Access by HHF Technology](.assets/banner.png)

[![CI](https://github.com/hhftechnology/tailscale-access/actions/workflows/main.yml/badge.svg)](https://github.com/hhftechnology/tailscale-access/actions/workflows/main.yml)
[License](LICENSE) · [Issues](https://github.com/hhftechnology/tailscale-access/issues) · [HHF Technology Forum](https://forum.hhf.technology/)

Tailscale Access restricts a Traefik route to explicitly allowed Tailscale accounts. It trusts user identity from a dedicated **Tailscale Serve** listener, not from a public client, forwarding headers, a browser connectivity check, or a session cookie.

`Tailscale client → HTTPS via Tailscale Serve → dedicated 127.0.0.1 Traefik entrypoint → allowlist → private origin`

> **Important for v2.0.0 users:** Do not rely on that version as the only access control on any public service. The new policy is incompatible with browser-probe settings and ignores legacy cookies. Until you can migrate, keep the service behind a separate trusted gate or off the public internet.

## Before you start

- Run Tailscale Serve and Traefik on the **same trusted host and in the same network namespace**. On a shared server with untrusted processes, use a dedicated VM or network namespace. Loopback identifies the local machine, not the process that made the request.
- Restrict reachability using your [Tailscale grants](https://tailscale.com/docs/features/access-control/grants). Use a node in the intended tailnet and do not share it with other tailnets if you require membership in your own tailnet. The middleware checks the login that Serve supplies; it does not independently determine a user's home tailnet.
- Use **Serve**, not public **Funnel**. Do not put another proxy in front of the dedicated loopback entrypoint. Do not enable PROXY protocol on that entrypoint, publish its port, or expose its origin through another router.
- Use a human account that Serve identifies. Tagged devices, Funnel callers and any request without a single recognized account login are denied.
- The developer branch can be evaluated with a local plugin. Do not use a catalog version until its new tag and clean remote installation are verified.

## 1. Configure Traefik's static settings

Use the same port in all three places below: Traefik's entrypoint, the middleware policy, and Tailscale Serve. Use explicit IPv4 loopback, not `localhost`, an all-interface address, or a container port mapping. Merge these keys into your existing static configuration rather than replacing unrelated entrypoints.

```yaml
entryPoints:
  tailscale-serve:
    address: "127.0.0.1:18080"
    asDefault: false
experimental:
  localPlugins:
    tailscale-access:
      moduleName: github.com/hhftechnology/tailscale-access/v3
```

Before enabling Serve, make sure existing routers cannot attach to the new listener. On a shared Traefik instance, set `asDefault: true` on the existing entrypoints intended for routers without an explicit binding. Leave the Serve entrypoint out of that set. Alternatively, explicitly bind every other router to its intended entrypoints. `asDefault: false` alone does not exclude an entrypoint if none are marked `true`. Check the effective router bindings in the Traefik dashboard or API: only your intended, middleware-protected routers should list `tailscale-serve`.

For a local plugin, place the checked-out, reviewed source at `./plugins-local/src/github.com/hhftechnology/tailscale-access/v3`, relative to Traefik's working directory. See the [Traefik plugin loading docs](https://plugins.traefik.io/install). After a new catalog release has been verified, use `experimental.plugins` (instead of `localPlugins`) with the exact same `moduleName` and the verified release tag as `version`.

## 2. Add the middleware and private route

Replace the example logins with the exact login values Tailscale supplies and point the service to your private backend. Add the dynamic configuration without replacing your current file provider:

- If `providers.file.filename` is set, keep that filename and merge only the new router, middleware and service entries into the existing file.
- If `providers.file.directory` is set, keep the directory and add `tailscale-access.yml` there.
- If you have no file provider, set `providers.file.filename` to `/etc/traefik/tailscale-access.yml` and save the example there.

After reloading the configuration, verify existing routes still work before starting Serve.

```yaml
http:
  routers:
    private-app:
      rule: PathPrefix(`/`)
      entryPoints: [tailscale-serve]
      middlewares: [allow-tailnet-users]
      service: private-app
  middlewares:
    allow-tailnet-users:
      plugin:
        tailscale-access:
          serveListener: "127.0.0.1:18080"
          allowedUsers:
            - "alice@example.test"
            - "bob@example.test"
  services:
    private-app:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:3000"
```

| Setting | Requirement |
| --- | --- |
| `serveListener` | Required. Exact `127.0.0.1:<port>` address from the static entrypoint. Default is unset. |
| `allowedUsers` | Required. 1–1024 unique, case-sensitive account logins, no wildcards. The policy accepts ASCII letters, digits and `@._+-`, up to 254 bytes. Encoded/non-ASCII logins are not supported. |

Use separate middleware instances for separate application allowlists. Serve terminates HTTPS; its proxy hop stays on private loopback. The middleware removes Tailscale headers before forwarding to the app and does not set a cookie, redirect or log the user's identity.

## 3. Start Serve and verify

First confirm Traefik loaded the middleware without config errors and that both the dedicated listener and origin are private. Then configure Serve with the exact loopback backend:

```sh
tailscale serve --bg http://127.0.0.1:18080
tailscale serve status
```

1. Open the HTTPS Serve URL from an approved Tailscale account. It should reach the app.
2. Try another Tailscale account that can reach the node but is not in `allowedUsers`. It should receive HTTP 403, with no origin response.
3. From off the tailnet, the Serve URL should not provide access. Do not enable Funnel to resolve a reachability problem.
4. Verify the app is not also reachable at its origin port or through a different Traefik router or entrypoint.

If a valid account gets 403, check its exact login, the static listener, the Serve destination and whether the account is human rather than a tagged device. The upstream service is not contacted on a denial.

## Migrate or roll back

This is a breaking change. Remove `testDomain`, browser script/style settings, cookie options, and the localhost exception. Replace them with the explicit policy above, enforce the private route first, and test an allowed and denied account before cutting over. Sign-in state from previous versions grants no access. To roll back, disable the affected route or use your previous **independent** access gate; do not make the old plugin the only control.

## Development and catalog verification

Use Go 1.27.5. Run `make` for format, vet, race and coverage; CI additionally runs pinned lint and vulnerability tools, builds for Linux amd64/arm64, and exercises real Traefik 3.8.2 with both Yaegi runtimes. The smoke tests use a local proxy-hop fixture, not a live tailnet. Validate a live deployment separately with the checks above.

The single CI workflow publishes after the exact merged PR commit passes CI on `master`. It starts with `v3.0.0` when no stable tag exists in the 3.0 series, then increments the patch for subsequent releases. PR checks, dev pushes, direct master pushes and superseded runs do not publish. A rerun never moves an existing tag. Change `RELEASE_SERIES` deliberately for a new minor or major line; the major must match the Go module suffix.

Catalog publication is separate. Do not change the existing v2.0.0 tag. After the GitHub release, verify the new tag through the public Go module proxy, close the analyzer issue to retrigger discovery if still open, and confirm both the resulting listing and a fresh remote install. The old catalog entry may need separate coordination with Traefik.

For sensitive reports, use [GitHub private vulnerability reporting](https://github.com/hhftechnology/tailscale-access/security/advisories/new) if enabled. Do not file detailed security reports in public issues.
