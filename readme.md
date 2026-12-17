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
- Keep the Serve entrypoint TCP-only: do not enable `http3` there. QUIC socket context and IPv4-mapped IPv6 peers are denied; use native IPv4 loopback for the Serve hop.
- Use a human account that Serve identifies. Tagged devices, Funnel callers and any request without a single recognized account login are denied.
- The developer branch can be evaluated with a local plugin. Do not use a catalog version until its new tag and clean remote installation are verified.

## Complete Docker Compose walkthrough

This standalone example starts a dedicated Tailscale Serve node, Traefik, and a disposable `whoami` app. No container publishes a host port. Tailscale and Traefik share one network namespace so Serve can reach Traefik at `127.0.0.1:18080`. The demo app lives on a separate internal Docker network with no direct tailnet or host listener. Keep other containers off both networks and do not use this node for Funnel or other workloads.

```text
Tailnet client → HTTPS (Tailscale Serve)
              → HTTP (127.0.0.1:18080, same namespace)
              → Traefik + Tailscale Access allowlist
              → HTTP (origin:80, internal Docker network)
```

**Prerequisites:** Docker with [Compose v2.23.1 or newer](https://docs.docker.com/reference/compose-file/configs/) for inline configs, a tailnet with [MagicDNS and HTTPS certificates enabled](https://tailscale.com/docs/how-to/set-up-https-certificates), and a human account with permission to enroll the node. Your [tailnet grants](https://tailscale.com/docs/features/access-control/grants) need to allow the intended clients to reach this node on HTTPS. The plugin checks the exact login that Serve provides in addition to those grants.

### 1. Get the reviewed plugin source

Use the v3 source, not the old v2 tag. This example loads the local plugin and does not depend on catalog indexing. For a deployment, check out the exact v3 tag or commit you reviewed before copying the files.

```sh
git clone --branch dev https://github.com/hhftechnology/tailscale-access.git
cd tailscale-access
# If deploying a reviewed tag or commit, check it out here first.
mkdir -p examples/compose/plugin/.assets
cp go.mod .traefik.yml tailscale-access.go examples/compose/plugin/
cp .assets/icon.png examples/compose/plugin/.assets/
cd examples/compose
```

The commands copy only the files Traefik needs, not your repository metadata or environment files.

### 2. Review the Compose file

The complete [`examples/compose/compose.yml`](examples/compose/compose.yml) is included below. It contains both Traefik configurations; no other YAML file is required. Set `TAILSCALE_LOGIN` to the exact, case-sensitive account login shown by Tailscale, not the account's display name.

```yaml
services:
  tailscale:
    image: tailscale/tailscale:v1.106.6
    restart: unless-stopped
    environment:
      TS_HOSTNAME: tailscale-access-demo
      TS_STATE_DIR: /var/lib/tailscale
      TS_AUTH_ONCE: "true"
      TS_USERSPACE: "true"
    volumes:
      - tailscale-state:/var/lib/tailscale
    networks:
      - egress
      - backend

  traefik:
    image: traefik:v3.8.2
    restart: unless-stopped
    network_mode: service:tailscale
    working_dir: /
    command: ["--configFile=/etc/traefik/traefik.yml"]
    depends_on:
      - tailscale
      - origin
    volumes:
      - type: bind
        source: ./plugin
        target: /plugins-local/src/github.com/hhftechnology/tailscale-access/v3
        read_only: true
        bind:
          create_host_path: false
    configs:
      - source: traefik-static
        target: /etc/traefik/traefik.yml
      - source: traefik-dynamic
        target: /etc/traefik/routes.yml

  origin:
    image: traefik/whoami:v1.11.0
    restart: unless-stopped
    networks:
      - backend

configs:
  traefik-static:
    content: |
      entryPoints:
        tailscale-serve:
          address: "127.0.0.1:18080"
      providers:
        file:
          filename: /etc/traefik/routes.yml
      experimental:
        localPlugins:
          tailscale-access:
            moduleName: github.com/hhftechnology/tailscale-access/v3
  traefik-dynamic:
    content: |
      http:
        routers:
          private-app:
            rule: 'PathPrefix(`/`)'
            entryPoints: [tailscale-serve]
            middlewares: [allow-tailnet-users]
            service: private-app
        middlewares:
          allow-tailnet-users:
            plugin:
              tailscale-access:
                serveListener: "127.0.0.1:18080"
                allowedUsers:
                  - "${TAILSCALE_LOGIN:?set TAILSCALE_LOGIN to your exact account login}"
        services:
          private-app:
            loadBalancer:
              servers:
                - url: "http://origin:80"

networks:
  egress: {}
  backend:
    internal: true

volumes:
  tailscale-state: {}
```

### 3. Start the stack and sign in to Tailscale

```sh
export TAILSCALE_LOGIN='alice@example.test'  # Replace with your exact login.
docker compose config --quiet
docker compose up -d
docker compose ps
docker compose logs --tail=100 tailscale
```

On the first start, open the sign-in URL printed by the Tailscale container and complete enrollment in the intended tailnet. If your tailnet requires device approval, approve this node before continuing. No auth key is needed for this interactive flow. Keep the Tailscale state volume private; it preserves the node's identity across restarts.

```sh
docker compose exec tailscale tailscale status
docker compose logs --tail=50 traefik
```

Wait until `tailscale status` shows the node signed in. If Traefik reports a plugin load error, check that the three plugin files and icon were copied from the reviewed v3 checkout.

### 4. Enable tailnet-only HTTPS

```sh
docker compose exec tailscale tailscale serve --bg http://127.0.0.1:18080
docker compose exec tailscale tailscale serve status
```

If Tailscale asks you to enable HTTPS/Serve, follow the setup link it prints and rerun the command. Open the exact HTTPS URL from `serve status` on a device signed in to the tailnet. Use [Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve), not Funnel, and do not publish ports to make the example reachable.

### 5. Verify access and make changes safely

| Test from the client | Expected result |
| --- | --- |
| An allowlisted human account that can reach the node | HTTP 200 with the demo app response |
| Another human account that can reach the node but is not on the allowlist | HTTP 403 |
| A device outside the tailnet | No connection to the Serve URL |
| Host or LAN access to Traefik or the origin | No published port for either service |

If the allowed account gets 403, check the exact login, that Serve points to `http://127.0.0.1:18080`, and that the client is a human account, not a tagged device. For a short diagnostic session set `debugDecisionLogs: true` next to `serveListener` in the inline config, run `docker compose up -d --force-recreate traefik`, then read `docker compose logs traefik`. Turn it off after diagnosis. If you change `TAILSCALE_LOGIN`, recreate just Traefik the same way. If you recreate the **Tailscale** container, recreate Traefik as well so it joins the new network namespace.

To stop the demo and keep its node state:

```sh
docker compose down
```

When retiring the demo permanently, remove the test node from the Tailscale admin console. Delete its state volume only if you no longer need that node identity. Before adapting this example to a real app, confirm the origin has no direct host, LAN or tailnet route, or protect any such route independently.

## Manual setup for an existing Traefik deployment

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
| `debugDecisionLogs` | Optional, default `false`. Set `true` temporarily to log an allow/deny decision and a fixed reason code on stderr. No logins, addresses, request URLs or headers are recorded. |
| `allowedUsers` | Required. 1–1024 unique, case-sensitive account logins, no wildcards. The policy accepts ASCII letters, digits and `@._+-`, up to 254 bytes. Encoded/non-ASCII logins are not supported. |

Use separate middleware instances for separate application allowlists. Serve terminates HTTPS; its proxy hop stays on private loopback. The middleware does not provide identity to the app. It strips Tailscale and common proxy identity headers, but is not a universal header sanitizer. Do not trust caller-supplied identity headers or use `X-Forwarded-For` as identity; the gate ignores it and does not modify it. The middleware sets no cookie and makes no redirect.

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

If a valid account gets 403, temporarily enable `debugDecisionLogs` on the middleware. `listener` means the request did not arrive on the configured IPv4 TCP socket; `peer` means the hop was not native IPv4 loopback; `identity` means Serve did not supply exactly one valid login; `allowlist` means the login was not on the exact-match list. `allowed` records a successful gate decision, not an origin response. Turn debug decision logging off after diagnosis: it emits one line per request and intentionally cannot identify who accessed the service. The upstream service is not contacted on a denial.

## Migrate or roll back

This is a breaking change. Update `moduleName` from `github.com/hhftechnology/tailscale-access` to `github.com/hhftechnology/tailscale-access/v3`. Catalog installs must also change `version` from `v2.0.0` to the verified v3 tag (first planned tag: `v3.0.0`). For local installs, move the source to `plugins-local/src/github.com/hhftechnology/tailscale-access/v3` and omit `version`.

Remove `testDomain`, browser script/style settings, cookie options, and the localhost exception. Replace them with the explicit policy above, enforce the private route first, and test an allowed and denied account before cutting over. Sign-in state from previous versions grants no access. To roll back, disable the affected route or use your previous **independent** access gate; do not make the old plugin the only control.

## Development and catalog verification

Use Go 1.27.5. Run `make` for format, vet, race and coverage; CI additionally runs pinned lint and vulnerability tools, builds for Linux amd64/arm64, and exercises real Traefik 3.8.2 with both Yaegi runtimes. The smoke tests use a local proxy-hop fixture, not a live tailnet. Validate a live deployment separately with the checks above.

Repository administrators must protect `master`: require a pull request, at least one approving review and the `Native Go, security and Traefik` check; disallow direct and force pushes, including administrative bypass. The workflow skips publication on a direct push, but it is not a substitute for branch protection.

The single CI workflow publishes after the exact merged PR commit passes CI on `master`. It starts with `v3.0.0` when no stable tag exists in the 3.0 series, then increments the patch for subsequent releases. PR checks, dev pushes, direct master pushes and superseded runs do not publish. The publisher atomically claims the tag, verifies its remote commit before and after creating the release, and refuses to use a tag owned by a different commit. A rerun never moves an existing tag. Configure a tag ruleset that prevents updates and deletions of release tags while still allowing their creation, or enable GitHub immutable releases and protect the tags before publishing. The workflow cannot itself prevent someone with permission from moving a tag during or after publication. Change `RELEASE_SERIES` deliberately for a new minor or major line; the major must match the Go module suffix.

Catalog publication is separate. Do not change the existing v2.0.0 tag. After the GitHub release, verify the new tag through the public Go module proxy, close the analyzer issue to retrigger discovery if still open, and confirm both the resulting listing and a fresh remote install. The old catalog entry may need separate coordination with Traefik.

For sensitive reports, use [GitHub private vulnerability reporting](https://github.com/hhftechnology/tailscale-access/security/advisories/new) if enabled. Do not file detailed security reports in public issues.
