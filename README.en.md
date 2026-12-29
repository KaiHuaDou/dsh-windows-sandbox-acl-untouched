# dsh-windows-sandbox-acl-untouched

Makes DSH's Windows ACL sandbox **never modify any permission on the workspace folder or its children**: no Low labels, no capability allow ACE, no Everyone deny ACE, and no revocations.

This is an independent security policy, not an ACL cleaner and not an official DSH plugin.

## Behavior

- **Zero permission writes**: every sandbox `SetNamedSecurityInfoW` call is intercepted and returned as success without reaching Win32. Host grants, runner temp grants, revocations, and label clears are all covered. The workspace DACL, SACL, owner, and group stay unchanged.
- **Patches an already-loaded API table**: the Host activates asynchronously and wraps both the ESM sandbox module DSH actually uses and the local binding table, so host grants are intercepted even when the sandbox loaded before the plugin. Activation fails if any target binding was not wrapped.
- **Medium token**: only `SetTokenInformation(TokenIntegrityLevel = 25)` is replaced with `S-1-16-8192`; other token information calls pass through. This complements the existing permissions of an unlabeled workspace and does not modify file permissions.
- **workspace-write reuses the existing DACL**: when the restricted token is created, the current user SID is added to its restricting-SID list. Workspace writes rely on permissions the caller already has, not on a plugin-added capability ACE or deny ACE.
- **read-only still denies workspace writes**: its restricting SIDs remain only the logon SID and Everyone; the current user SID is not added.
- **Read-only SACL compatibility layer**: DSH's own idempotency query receives an in-memory "exact Low label present" answer so the upstream flow can continue. Nothing is written to disk, and the real DACL is still read normally.
- No timers, background scans, or degraded-state files.

## Security cost (read this)

Without changing workspace permissions, the sandbox cannot express "only this workspace is writable" through a capability SID:

- `workspace-write` can write **any location the signed-in user can write**, including outside the workspace. It is no longer confined to the workspace and private temp directory.
- `read-only` still denies workspace and ordinary outside writes through its restricting SIDs, but it also loses the Low MIC layer: outside objects whose DACL explicitly grants Everyone write are writable.
- Read, network, and process visibility are unchanged from stock DSH.

**This plugin does not remove existing permission residue.** Low labels, capability ACEs, or deny ACEs previously added by older DSH behavior, older plugin versions, or other tools remain. Use a clean workspace or a separate Windows security tool to handle existing ACLs.

## Install

In DSH, open **Plugins**, choose **Add plugin**, select this directory, enable the bundle, then start a new session. Do not enable it together with `dsh-acl-sandbox-patch`; both hook the same APIs and `NODE_OPTIONS`. Windows only; other platforms are a no-op.

## Diagnose

From a DSH shell or a terminal with `DSH_NODE_EXECUTABLE` set:

```powershell
node diagnose.cjs --full
```

The diagnostic uses an isolated temporary workspace to verify versions and source fingerprint; that the workspace root and a pre-existing child file keep an identical owner, group, DACL, and SACL before and after the host grant and both runners; that all host/runner `SetNamedSecurityInfoW` calls are blocked before Win32; that `workspace-write` can write the workspace and `read-only` cannot; and that child tokens read back as Medium, with the known gaps of user-writable outside locations under `workspace-write` and Everyone-writable locations under `read-only`. Add `--json` for machine-readable output, `--keep` to retain the temporary directory, or `--help`.

## Compatibility

Only the reviewed DSH `0.4.0-rc.1` / `@deepseek-ai/dsh-sandbox-windows-acl` `0.4.0-rc.1` pair is accepted, with an exact fingerprint over seven key upstream source files and checked binding signatures for the four target FFI calls. Any mismatch makes the host refuse activation and the runner preload refuse to start instead of partially hooking. Re-review and update the plugin after upgrading DSH.

## Test

```powershell
node --test tests/unit.test.cjs
```

Real-runtime integration tests run under the packaged DSH Electron runtime:

```powershell
$env:ELECTRON_RUN_AS_NODE = '1'
& $env:DSH_NODE_EXECUTABLE --test tests/integration.test.cjs
```

## License

MIT. Inspired by [dsh-acl-sandbox-patch](https://github.com/masknull/dsh-acl-sandbox-patch); see `NOTICE`.
