# dsh-windows-medium-sandbox

Runs DSH's Windows ACL sandbox at **Medium integrity** and never writes Low integrity labels to workspace objects. This is a separate security policy, not a label cleaner and not an official DSH plugin.

## Behavior

- **No label writes**: `SetNamedSecurityInfoW` always removes `LABEL_SECURITY_INFORMATION`, keeps `DACL_SECURITY_INFORMATION`, and submits the DACL. There is no strict-first attempt and no retry.
- **Explicit Medium token**: only `SetTokenInformation(TokenIntegrityLevel = 25)` is replaced with the Medium SID `S-1-16-8192`; all other token information classes pass through unchanged.
- **Write isolation stays**: `WRITE_RESTRICTED`, capability SIDs, and Everyone's `FILE_DELETE_CHILD` deny are preserved.
- **SACL compatibility only**: DSH's own idempotency query receives an in-memory "exact Low label present" answer so the full tree is not re-propagated. No label is written to disk.
- No timers, background scans, exit cleanup, or degraded-state files.

## Security cost

The Low mandatory-integrity layer is gone. Both `workspace-write` and `read-only` children run at Medium integrity. A Medium restricted token can write to an outside object whose DACL explicitly grants Everyone write; stock DSH's Low MIC would block it. `read-only` is therefore **not equivalent isolation**. Read, network, and process visibility are unchanged from stock DSH.

**Pre-existing Low labels are not removed.** The plugin only stops new label writes. Use a clean workspace or a separate Windows security tool if a workspace was already labeled by older DSH behavior.

## Install

In DSH, open **Plugins**, choose **Add plugin**, select this directory, enable the bundle, then start a new session. Do not enable it together with `dsh-acl-sandbox-patch`; both hook the same APIs and `NODE_OPTIONS`. Windows only; other platforms are a no-op.

## Diagnose

From a DSH shell or a terminal with `DSH_NODE_EXECUTABLE` set:

```powershell
node diagnose.cjs --full
```

The diagnostic uses an isolated temporary workspace to verify versions and source fingerprint, the real SACL and DACL, host idempotency, actual child token integrity (Medium), workspace writes, ordinary outside writes being denied, and the known Everyone-writable outside gap. Add `--json` for machine-readable output, `--keep` to retain the temporary directory, or `--help`.

## Compatibility

Only the reviewed DSH `0.4.0-rc.1` / `@deepseek-ai/dsh-sandbox-windows-acl` `0.4.0-rc.1` pair is accepted, with an exact fingerprint over seven key upstream source files and checked binding signatures for the three target FFI calls. Any mismatch makes the host refuse activation and the runner preload refuse to start instead of partially hooking. Update and re-review the plugin after upgrading DSH.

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
