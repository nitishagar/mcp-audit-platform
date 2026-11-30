# mcp-audit rule reference

Every check the scanner runs, generated from the check registry.
Framework: OWASP MCP Top 10 v2025-beta. Static analysis only — not a penetration test.

## INV-01

- Title: Run pinned versions
- Category: MCP04 Software Supply Chain Attacks & Dependency Tampering
- Severity: medium

A launch without an exact version pin resolves to whatever the registry serves today, so the code that runs on your machine can change between scans and cannot be audited against advisories.

Remediation: Pin the exact version in the launch (pkg@1.2.3, ==1.2.3 for uvx/pipx, or a digest/exact tag for docker) and record upgrade reviews.

Effort: quick

## INV-02

- Title: One definition per server name
- Category: MCP09 Shadow MCP Servers
- Severity: medium

The same server name defined with different commands in different clients is shadowing: which definition actually runs depends on client precedence that is easy to get wrong.

Remediation: Keep a single source of truth per server name; remove or rename the drifted duplicate and diff the definitions intentionally.

Effort: quick

## SUP-01

- Title: Upgrade versions covered by advisories
- Category: MCP04 Software Supply Chain Attacks & Dependency Tampering
- Severity: medium

The pinned version matches a published advisory for that package; running it keeps a known vulnerability in the launch path.

Remediation: Upgrade to the first fixed version named by the advisory and re-scan; check the advisory source link for details.

Effort: quick

## AUTH-01

- Title: Remote servers carry credentials
- Category: MCP07 Insufficient Authentication & Authorization
- Severity: high

A remote MCP server reachable with no client-side credentials exposes its tools to whoever can reach the endpoint (measurement studies found ~40% of live remote servers in this state).

Remediation: Configure an Authorization header or the client's OAuth flow for every remote server; if the server uses OAuth discovery, record that decision as reviewed.

Effort: quick

## AUTH-02

- Title: Bind local servers to localhost
- Category: MCP07 Insufficient Authentication & Authorization
- Severity: high

A server bound to 0.0.0.0 accepts connections from any interface, widening the DNS-rebinding surface against a tool-execution endpoint.

Remediation: Bind to 127.0.0.1 and keep the port local.

Effort: quick

## AUTH-03

- Title: Validate the Origin header
- Category: MCP07 Insufficient Authentication & Authorization
- Severity: high
- CVE refs: CVE-2025-49596

Without Origin/Host validation, a malicious webpage can drive a local MCP server via DNS rebinding (the mechanism behind CVE-2025-49596 in MCP Inspector).

Remediation: Enable the server's Origin/Host allow-list; if you run a server with documented server-side confinement, verify it during setup.

Effort: moderate

## AUTH-04

- Title: Use TLS for remote servers
- Category: MCP07 Insufficient Authentication & Authorization
- Severity: high

Plain http:// to a non-loopback host sends credentials and tool traffic in cleartext across networks you do not control.

Remediation: Switch the server URL to https://; keep plain http for loopback dev only.

Effort: quick

## PRIV-01

- Title: Gate destructive tools
- Category: MCP02 Privilege Escalation via Scope Creep
- Severity: high

Vendor annotations (destructiveHint) or the tool name signal that a tool can overwrite or destroy state; without an approval step, one prompt injection away from execution is data loss.

Remediation: Enable your client's approval prompting for destructive tools and review the tool list after every server update.

Effort: quick

## PRIV-02

- Title: Limit exposed tools
- Category: MCP02 Privilege Escalation via Scope Creep
- Severity: medium

Every exposed tool widens the context an attacker can steer and the surface a prompt injection can reach.

Remediation: Enable only the tools the task needs; drop catch-all servers.

Effort: moderate

## PRIV-03

- Title: Scope filesystem grants
- Category: MCP02 Privilege Escalation via Scope Creep
- Severity: high

A filesystem server granted /, ~, or a drive root turns any tool-call confusion into whole-volume read/write.

Remediation: Pass the narrowest project directories as allowed-directory args and keep scratch work in a temp sandbox.

Effort: quick

## PRIV-04

- Title: Avoid container privilege escapes
- Category: MCP02 Privilege Escalation via Scope Creep
- Severity: critical

--privileged, host networking, host-root bind mounts, or docker.sock access make the container effectively the host.

Remediation: Drop the escape; mount only the project directory read-only where possible.

Effort: moderate

## ARG-01

- Title: Keep tool parameter counts small
- Category: MCP05 Command Injection & Execution
- Severity: medium

Many-parameter tools are both a larger validation surface and context bloat that degrades the model's tool choice.

Remediation: Split tools with more than 8 parameters or accept an object parameter with a schema.

Effort: moderate

## ARG-02

- Title: No poisoning signals in tool text
- Category: MCP03 Tool Poisoning
- Severity: critical
- CVE refs: CVE-2025-54136

Tool descriptions and schema descriptions are untrusted text the model reads; injection phrasing there steers the agent toward exfiltration or system files.

Remediation: Treat tool text as data: remove injection phrasing from the server, and prefer vendors that document their tool text.

Effort: moderate

## ARG-03

- Title: Constrain tool inputs
- Category: MCP05 Command Injection & Execution
- Severity: low

Schemas that accept arbitrary strings for path/command/url parameters let bad callers steer the server; constraints document intent and bound damage.

Remediation: Set additionalProperties:false and add pattern/maxLength/enum to path-like parameters; verify server-side confinement separately (PRIV-03).

Effort: deep

## SEC-01

- Title: No live secrets under credential keys
- Category: MCP01 Token Mismanagement & Secret Exposure
- Severity: high

Config files are copied, synced, and committed; a live API key under a credential key is one dotfile sync away from public.

Remediation: Move secrets to a vault or the OS keychain and reference them by variable.

Effort: quick

## SEC-02

- Title: No secret-shaped values anywhere
- Category: MCP01 Token Mismanagement & Secret Exposure
- Severity: critical

Values that match known token shapes (API keys, PATs, webhooks, PEM blocks) are secrets even when the key name is innocent.

Remediation: Rotate the exposed value and move it to a secret store; keep only references in configs.

Effort: quick

## LOG-01

- Title: Keep an audit log of tool calls
- Category: MCP08 Lack of Audit and Telemetry
- Severity: medium

Without a per-call record (who called what, with which arguments) you cannot investigate a suspicious tool execution after the fact.

Remediation: Enable the server's audit logging or route calls through a client that logs; verify it records identity and arguments.

Effort: moderate
