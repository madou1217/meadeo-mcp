---
name: meadeo-devices
description: Check Meadeo service identity and authorized Mac connectivity. Use when asked whether the current Meadeo connection or a paired Mac is available. This workflow is read-only.
---

Use only the Meadeo connection selected for this conversation. Never borrow a different connection, copy credentials, or infer a device from an earlier conversation. If sign-in is needed, ask the user to connect through the host, not to paste a token or authorization link.

1. Call `server_info` with no arguments on the selected connection. Compare `service`, `version`, `buildSha` and `instanceId` with a trusted deployment record obtained independently of this response for this connection. If there is no such record, if any of the four values is missing on either side, if references conflict, if any value differs, or if `service` is not `meadeo-server`, stop immediately. Do not call any device tool. A verified service is not proof that a Mac is online. For a service-only question, stop here.
2. For private data require a server-confirmed binding for this conversation, account and target. A name, a device ID in chat, a previous tool reply, or a model-supplied conversation ID is not a binding. If missing, changed or ambiguous, ask the user to confirm the target in the trusted connection UI and stop. Never try another account automatically.
3. Call `list_devices` with no arguments. Match only the confirmed device. If it is absent or offline, report that state without disclosing other devices. Otherwise call `get_device_info` with that exact `deviceId` and check the returned device and completed status. A pending call, timeout or tool error is not proof that the Mac is offline.
4. Report service status, confirmed device status, and any failed step separately. Do not expose private identifiers, logs or raw responses. Do not access files, start a process or change permissions to diagnose connectivity.
