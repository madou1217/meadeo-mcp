# Meadeo MCP security boundaries

The native server, Mac agent and clients run as their OS users. They are not an OS sandbox. Use a dedicated unprivileged user and explicitly authorized workspaces. Do not expose the local listener, issuer, or bootstrap endpoints to a network. The issuer in `deploy/m3-issuer` is for a private Mac instance, not a production identity service.

Keep separate, owner-only directories for the server, issuer, administrator, device and each client identity. Pair only with an independently verified instance and owner, using a private one-time handoff file. Never give an MCP client an administrator token, password or pairing credential. Request only necessary file permissions. Do not share write access between independent conversations until trusted conversation binding and isolation have been verified.

`doctor` compares self-reported local discovery data with the installed Python sources. It is not cryptographic attestation, does not submit credentials and does not exercise tools. Check release provenance separately, install dependencies from matching hash locks, and confirm the actual authenticated instance and device before granting access. A tool list, a successful login or a prior deployment is not proof of current device access.

If a device or grant is compromised, stop the affected process, revoke the workspace/device and the relevant authorization, and check denial on the server. Removing local credentials alone is not revocation. Keep configuration, credentials, private handoffs, database files and raw logs out of version control.

MIT covers original repository code only. Protocol, WebSocket and authorization libraries retain their own licenses. The Python distribution does not ship a third-party fleet gateway or device binary.
