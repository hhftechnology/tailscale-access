# Security reporting

Use [GitHub private vulnerability reporting](https://github.com/hhftechnology/tailscale-access/security/advisories/new) if available. Avoid posting sensitive reports publicly, including on the forum.

| Version | Security support |
| --- | --- |
| 3.x | Supported for security fixes once released. Use the latest verified v3 release. |
| 2.x and earlier | Unsupported. Migrate to v3 or use independent access control. |

The v2.0.0 browser verification design is not an authentication boundary. If you use it, keep the application off the public internet or behind independent server-side access control. See the README for the replacement configuration and cutover checks.

The supported deployment trusts the local Tailscale Serve proxy, the host or isolated network namespace running it, and your Tailscale access policy. It does not support public proxy entrypoints, Funnel, untrusted local processes, forwarded client IPs as identity, or a shared upstream that is separately reachable without access control.
