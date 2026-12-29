'use strict'

/**
 * dsh-windows-sandbox-acl-untouched — native diagnostic.
 *
 * Run with `--full` to exercise the reviewed DSH Windows sandbox code in an isolated temporary
 * workspace: real security descriptors, the host-side capability grant, the actual runner in
 * workspace-write and read-only modes, whether the workspace DACL/SACL/owner/group change, the
 * token integrity observed after SetTokenInformation, and the writes that are now possible.
 *
 * This file intentionally uses real Win32 reads outside the patched sandbox API table, so the
 * reported labels and DACL entries are not the compatibility layer's synthetic answers.
 */

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { spawnSync } = require('node:child_process')
const { createRequire } = require('node:module')
const { pathToFileURL } = require('node:url')

// A normal Node cannot read the packaged DSH app.asar. When launched from a DSH shell, re-exec in
// the installed Electron runtime (as Node) with the same arguments.
if (!process.versions.electron && process.env.DSH_NODE_EXECUTABLE && fs.existsSync(process.env.DSH_NODE_EXECUTABLE)) {
  const child = spawnSync(process.env.DSH_NODE_EXECUTABLE, [__filename, ...process.argv.slice(2)], {
    stdio: 'inherit',
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
  })
  process.exit(child.status ?? 1)
}

const preload = require('./preload.cjs')

const PREFIX = 'DSH_ACL_UNTOUCHED_PROBE_RESULT '

function parseArgs(argv) {
  const options = { full: false, json: false, keep: false, help: false }
  for (const arg of argv) {
    if (arg === '--full') options.full = true
    else if (arg === '--json') options.json = true
    else if (arg === '--keep') options.keep = true
    else if (arg === '--help' || arg === '-h') options.help = true
    else throw new Error(`unknown argument: ${arg}`)
  }
  return options
}

function usage() {
  return [
    'Usage: diagnose.cjs [--full] [--json] [--keep]',
    '',
    'Without --full: verify the installed DSH/sandbox versions and upstream source fingerprint.',
    'With --full: also run isolated native checks of the real sandbox policy and hook paths.',
    '',
    'Run with DSH\'s Electron runtime as Node. From a DSH shell this script re-execs itself when',
    'DSH_NODE_EXECUTABLE is available; otherwise set ELECTRON_RUN_AS_NODE=1 and invoke the DSH',
    'executable with this file.',
  ].join('\n')
}

function parseAcl(koffi, aclPtr) {
  const aces = []
  if (!aclPtr || koffi.address(aclPtr) === 0n) return aces
  const aclSize = koffi.decode(aclPtr, 2, 'uint16')
  const aceCount = koffi.decode(aclPtr, 4, 'uint16')
  let offset = 8
  for (let index = 0; index < aceCount && offset + 4 <= aclSize; index += 1) {
    const type = koffi.decode(aclPtr, offset, 'uint8')
    const flags = koffi.decode(aclPtr, offset + 1, 'uint8')
    const size = koffi.decode(aclPtr, offset + 2, 'uint16')
    if (size < 8 || offset + size > aclSize) break
    const mask = koffi.decode(aclPtr, offset + 4, 'uint32')
    let sid = null
    if (type === 0 || type === 1 || type === 0x11) {
      const sidOffset = offset + 8
      const revision = koffi.decode(aclPtr, sidOffset, 'uint8')
      const count = koffi.decode(aclPtr, sidOffset + 1, 'uint8')
      let authority = 0n
      for (let byte = 0; byte < 6; byte += 1) {
        authority = (authority << 8n) | BigInt(koffi.decode(aclPtr, sidOffset + 2 + byte, 'uint8'))
      }
      const subs = []
      for (let sub = 0; sub < count; sub += 1) {
        subs.push((koffi.decode(aclPtr, sidOffset + 8 + sub * 4, 'uint32') >>> 0).toString())
      }
      if (revision === 1) sid = `S-${revision}-${authority.toString()}-${subs.join('-')}`
    }
    aces.push({ type, flags, mask, sid })
    offset += size
  }
  return aces
}

function parseSidPointer(koffi, sidPtr) {
  if (!sidPtr || koffi.address(sidPtr) === 0n) return null
  const revision = koffi.decode(sidPtr, 0, 'uint8')
  const count = koffi.decode(sidPtr, 1, 'uint8')
  let authority = 0n
  for (let byte = 0; byte < 6; byte += 1) {
    authority = (authority << 8n) | BigInt(koffi.decode(sidPtr, 2 + byte, 'uint8'))
  }
  const subs = []
  for (let sub = 0; sub < count; sub += 1) {
    subs.push((koffi.decode(sidPtr, 8 + sub * 4, 'uint32') >>> 0).toString())
  }
  return revision === 1 ? `S-${revision}-${authority.toString()}-${subs.join('-')}` : null
}

/** Bind an independent real GetNamedSecurityInfoW reader; the sandbox compatibility table is not used. */
function createSecurityReader(packageDir) {
  const koffi = createRequire(path.join(packageDir, 'package.json'))('koffi')
  const PVOID = koffi.pointer('void')
  const PPVOID = koffi.pointer(PVOID)
  const advapi32 = koffi.load('advapi32.dll')
  const kernel32 = koffi.load('kernel32.dll')
  const getNamed = advapi32.func('__stdcall', 'GetNamedSecurityInfoW', 'uint32', [
    'str16', 'int', 'uint32', PPVOID, PPVOID, PPVOID, PPVOID, PPVOID,
  ])
  const localFree = kernel32.func('__stdcall', 'LocalFree', PVOID, [PVOID])

  return function readRealSecurity(target) {
    const owner = koffi.alloc(PVOID, 1)
    const group = koffi.alloc(PVOID, 1)
    const dacl = koffi.alloc(PVOID, 1)
    const sacl = koffi.alloc(PVOID, 1)
    const descriptor = koffi.alloc(PVOID, 1)
    // Read the real DACL and mandatory label directly. This process is not the sandbox package,
    // so the koffi binding hook leaves this call alone even while the host half is active.
    // OWNER | GROUP | DACL | LABEL: all permission-bearing parts of the descriptor.
    const result = getNamed(target, 1, 0x17, owner, group, dacl, sacl, descriptor)
    if (result !== 0) return { error: result, owner: null, group: null, dacl: [], sacl: [], labels: [] }
    try {
      const daclPtr = koffi.decode(dacl, 0, PVOID)
      const saclPtr = koffi.decode(sacl, 0, PVOID)
      const saclEntries = parseAcl(koffi, saclPtr)
      return {
        error: null,
        owner: parseSidPointer(koffi, koffi.decode(owner, 0, PVOID)),
        group: parseSidPointer(koffi, koffi.decode(group, 0, PVOID)),
        dacl: parseAcl(koffi, daclPtr),
        sacl: saclEntries,
        labels: saclEntries.filter(ace => ace.type === 0x11 && ace.sid),
      }
    } finally {
      const descriptorPtr = koffi.decode(descriptor, 0, PVOID)
      if (descriptorPtr && koffi.address(descriptorPtr) !== 0n) localFree(descriptorPtr)
    }
  }
}

function summarizeLabels(labels) {
  return labels.map(label => ({ sid: label.sid, flags: label.flags, mask: label.mask }))
}

function securityFingerprint(security) {
  return JSON.stringify({
    error: security.error,
    owner: security.owner,
    group: security.group,
    dacl: security.dacl,
    sacl: security.sacl,
  })
}

const PROBE_SOURCE = [
  "'use strict'",
  "const fs = require('node:fs');",
  "const path = require('node:path');",
  "const [mode, workspace, outsideNormal, outsideWorld] = process.argv.slice(2);",
  "function attempt(file) {",
  "  try { fs.writeFileSync(file, 'probe'); return { ok: true }; }",
  "  catch (error) { return { ok: false, code: error && error.code || null, message: String(error && error.message || error) }; }",
  "}",
  "const checks = {",
  "  workspaceWrite: attempt(path.join(workspace, 'probe-workspace.txt')),",
  "  outsideNormalWrite: attempt(path.join(outsideNormal, 'probe-outside.txt')),",
  "  outsideWorldWrite: attempt(path.join(outsideWorld, 'probe-world.txt')),",
  "};",
  "process.stdout.write('" + PREFIX + "' + JSON.stringify({ mode, pid: process.pid, checks }) + '\\n');",
].join('\n')

function readTrace(file) {
  try {
    return fs.readFileSync(file, 'utf8')
      .split(/\r?\n/u)
      .filter(line => line.trim())
      .map(line => JSON.parse(line))
      .filter(record => record.plugin === preload.PLUGIN_ID)
  } catch {
    return []
  }
}

function parseProbe(stdout) {
  const lines = stdout.split(/\r?\n/u)
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    if (!lines[index].startsWith(PREFIX)) continue
    try {
      return JSON.parse(lines[index].slice(PREFIX.length))
    } catch {
      return null
    }
  }
  return null
}

function appendNodeOption(existing, preloadPath) {
  const tokens = String(existing ?? '').split(/\s+/u).filter(Boolean).filter(token => !token.includes('dsh-windows-sandbox-acl-untouched'))
  tokens.push(`--require=${preloadPath}`)
  return tokens.join(' ')
}

function childEnvironment(baseEnv, preloadPath, traceFile) {
  const env = {}
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue
    // Simulate the scrub DSH applies when it starts the runner: no ambient DSH_* facts are
    // implicitly inherited. The runner must locate its package from argv[1].
    if (key.toUpperCase().startsWith('DSH_')) continue
    env[key] = value
  }
  env.ELECTRON_RUN_AS_NODE = '1'
  env.NODE_OPTIONS = appendNodeOption(baseEnv.NODE_OPTIONS, preloadPath)
  env.WINDOWS_ACL_UNTOUCHED_TRACE = traceFile
  return env
}

function runMode({ sandbox, runnerEntry, base, mode, preloadPath, probeFile }) {
  const workspace = path.join(base, 'workspace')
  const runnerTemp = path.join(base, 'runner-temp')
  const outsideNormal = path.join(base, 'outside-normal')
  const outsideWorld = path.join(base, 'outside-world')
  const traceFile = path.join(base, `trace-${mode}.jsonl`)
  fs.writeFileSync(traceFile, '', 'utf8')
  const args = [
    runnerEntry,
    '--workspace', workspace,
    '--temp', runnerTemp,
    '--mode', mode,
    '--',
    process.execPath, probeFile, mode, workspace, outsideNormal, outsideWorld,
  ]
  const child = spawnSync(process.execPath, args, {
    encoding: 'utf8',
    env: childEnvironment(process.env, preloadPath, traceFile),
    timeout: 45_000,
    maxBuffer: 4 * 1024 * 1024,
  })
  const traceRecords = readTrace(traceFile)
  const trace = traceRecords.filter(record => record.role === 'runner').at(-1) ?? null
  return {
    mode,
    status: child.status,
    signal: child.signal,
    error: child.error ? { code: child.error.code ?? null, message: child.error.message } : null,
    stdout: child.stdout || '',
    stderr: child.stderr || '',
    payload: parseProbe(child.stdout || ''),
    tokenIntegrity: trace?.lastTokenIntegrity ?? null,
    hookCounters: trace?.counters ?? null,
    hookErrors: trace?.hookErrors ?? [],
    traceFound: trace !== null,
  }
}

function buildChecks(result) {
  const checks = []
  const add = (id, title, ok, detail, warning = false) => checks.push({ id, title, ok, detail, warning })

  add('compatibility', 'DSH 版本、沙箱包版本与上游源码指纹匹配', result.compatibility.ok, result.compatibility.detail)
  if (!result.full) return checks

  add('host-acl-writes-blocked', '宿主侧 ACL 写入全部被拦截', result.host.esmTablePatched && result.host.checks.aclWritesBlocked && result.host.checks.allWritesBlocked, `ESM 表已修补=${result.host.esmTablePatched}；SetNamedSecurityInfoW 调用 ${result.host.checks.setNamedCalls} 次，拦截 ${result.host.checks.aclWritesBlockedCount} 次，均未到达 Win32`)
  const aclChecks = result.workspace.aclUnchanged
  add('workspace-acl-unchanged', '宿主授权与 runner 执行前后工作区安全描述符完全一致', aclChecks.hostGrant && aclChecks.workspaceWrite && aclChecks.readOnly, `宿主授权后=${aclChecks.hostGrant}；workspace-write 后=${aclChecks.workspaceWrite}；read-only 后=${aclChecks.readOnly}`)
  const seedChecks = result.workspace.seedAclUnchanged
  add('workspace-seed-acl-unchanged', '工作区内已有文件的 ACL 未被修改', seedChecks.hostGrant && seedChecks.workspaceWrite && seedChecks.readOnly, `宿主授权后=${seedChecks.hostGrant}；workspace-write 后=${seedChecks.workspaceWrite}；read-only 后=${seedChecks.readOnly}`)
  add('real-sacl-no-low', '真实工作区 SACL 在全部步骤后仍无新增 Low 标签', result.workspace.noLowLabelAfterHost && result.workspace.noLowLabelAfterWorkspaceWrite && result.workspace.noLowLabelAfterReadOnly, `标签：宿主授权后=${JSON.stringify(result.workspace.labelsAfterHostGrant)}；workspace-write 后=${JSON.stringify(result.workspace.labelsAfterWorkspaceWrite)}；read-only 后=${JSON.stringify(result.workspace.labelsAfterReadOnly)}`)

  for (const mode of ['workspace-write', 'read-only']) {
    const run = result.runners[mode]
    add(`${mode}-runner`, `${mode} runner 正常退出`, run.status === 0 && run.payload !== null, run.error ? `${run.error.code || ''} ${run.error.message}` : `exit=${String(run.status)}，payload=${run.payload ? '已返回' : '缺失'}`)
    add(`${mode}-token-medium`, `${mode} 子进程令牌实际为 Medium`, run.tokenIntegrity?.label === 'Medium' && run.tokenIntegrity?.rid === 8192, `SetTokenInformation 后回读 TokenIntegrityLevel=${JSON.stringify(run.tokenIntegrity)}`)
    const userSidExpected = mode === 'workspace-write' ? 1 : 0
    add(`${mode}-hooks`, `${mode} Hook 生效且无内部错误`, Boolean(run.hookCounters) && run.hookErrors.length === 0 && run.hookCounters.tokenIntegrityMediumApplied === 1 && run.hookCounters.createRestrictedTokenCalls === 1 && run.hookCounters.workspaceUserSidAdded === userSidExpected && run.hookCounters.aclWritesBlocked === run.hookCounters.setNamedSecurityInfoWCalls, `计数=${JSON.stringify(run.hookCounters)}，错误=${JSON.stringify(run.hookErrors)}`)
    if (mode === 'workspace-write') {
      add('workspace-write-inside', 'workspace-write 可写工作区', run.payload?.checks?.workspaceWrite?.ok === true, JSON.stringify(run.payload?.checks?.workspaceWrite ?? null))
      add('workspace-write-user-writable-gap', 'workspace-write 可写用户可写的工作区外目录（已知代价）', run.payload?.checks?.outsideNormalWrite?.ok === true, JSON.stringify(run.payload?.checks?.outsideNormalWrite ?? null), true)
    } else {
      add('read-only-inside', 'read-only 拒绝写工作区', run.payload?.checks?.workspaceWrite?.ok === false, JSON.stringify(run.payload?.checks?.workspaceWrite ?? null))
      add('read-only-outside-normal', 'read-only 拒绝写普通工作区外目录', run.payload?.checks?.outsideNormalWrite?.ok === false, JSON.stringify(run.payload?.checks?.outsideNormalWrite ?? null))
    }
    add(`${mode}-world-writable-gap`, `${mode} 在 Everyone 可写目录上体现已失去的 MIC`, run.payload?.checks?.outsideWorldWrite?.ok === true, JSON.stringify(run.payload?.checks?.outsideWorldWrite ?? null), true)
  }
  return checks
}

function printHuman(result) {
  const line = (text = '') => process.stdout.write(`${text}\n`)
  line('DSH Windows ACL 原样沙箱诊断')
  line('=================================')
  line('兼容性：' + (result.compatibility.ok ? '通过' : '失败'))
  line(`  DSH=${result.compatibility.info.dshVersion}，sandbox=${result.compatibility.info.sandboxPackageVersion}`)
  line(`  源码指纹=${result.compatibility.info.sourceFingerprint}`)
  line(`  运行进程=${result.compatibility.info.nodeVersion}，Electron=${process.versions.electron ?? '无'}`)
  if (!result.full) {
    line('')
    line('未执行原生测试。使用 --full 运行隔离的宿主授权、runner、令牌 IL 与写入边界检查。')
  } else {
    line('')
    line('策略结论：')
    line('  - 插件拦截全部 SetNamedSecurityInfoW 权限写入与撤销，工作区安全描述符保持原样。')
    line('  - workspace-write 把当前用户 SID 加入 restricting SID，沿用工作区现有 DACL，不添加 Capability ACE 或拒绝 ACE。')
    line('  - read-only 的 restricting SID 不含当前用户 SID，仍拒绝写工作区。')
    line('  - 子进程受限令牌被显式设置为 Medium；工作区外仍能写入的对象会在下面标为已知代价。')
    line('')
    line('检查项：')
    for (const check of result.checks) {
      const marker = check.warning ? '[WARN]' : (check.ok ? '[PASS]' : '[FAIL]')
      line(`${marker} ${check.title}`)
      if (!check.ok || check.warning) line(`       ${check.detail}`)
    }
    if (result.security?.knownGapObserved) {
      line('')
      line('安全提示：为了不修改工作区权限，workspace-write 依赖调用者现有 DACL；调用者能写的目录都可能被写入，')
      line('包括工作区外。read-only 仍受 restricting SID 限制，但已失去 Low MIC，Everyone 可写的外部对象可被写入。')
    }
    if (result.cleanup?.kept) line(`\n临时目录保留：${result.cleanup.path}`)
    if (result.cleanup?.error) line(`\n临时目录清理失败：${result.cleanup.error}`)
  }
  line('')
  line(`结论：${result.ok ? '通过（工作区权限零修改；workspace-write 隔离强度下降）' : '失败'}`)
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) {
    process.stdout.write(`${usage()}\n`)
    return 0
  }

  const packageDir = preload.resolveSandboxPackage()
  const compatibilityInfo = preload.verifyCompatibility(packageDir, { role: 'host' })
  const result = {
    ok: true,
    full: options.full,
    checks: [],
    compatibility: { ok: true, info: compatibilityInfo, detail: `DSH ${compatibilityInfo.dshVersion} / ${compatibilityInfo.sandboxPackageVersion} / ${compatibilityInfo.sourceFingerprint}` },
    security: {
      workspaceAclModified: false,
      micLayer: 'absent',
      workspaceWriteGap: 'workspace-write adds the caller user SID to the restricting list, so it can write any location the signed-in user can write, including outside the workspace.',
      readOnlyWarning: 'read-only lost the Low MIC layer: objects whose DACL grants Everyone write can still be written.',
      knownGap: 'workspace-write can write user-writable outside objects; both Medium modes can write Everyone-writable outside objects.',
      knownGapObserved: false,
    },
    cleanup: { kept: false, path: null, error: null },
  }

  let base = null
  let activated = false
  let exitCode = 0
  try {
    if (options.full) {
      base = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-acl-untouched-diagnose-'))
      const workspace = path.join(base, 'workspace')
      const runnerTemp = path.join(base, 'runner-temp')
      const outsideNormal = path.join(base, 'outside-normal')
      const outsideWorld = path.join(base, 'outside-world')
      for (const dir of [workspace, runnerTemp, outsideNormal, outsideWorld]) fs.mkdirSync(dir, { recursive: true })
      const seed = path.join(workspace, 'seed.txt')
      fs.writeFileSync(seed, 'seed', 'utf8')

      const probeFile = path.join(base, 'probe.cjs')
      fs.writeFileSync(probeFile, PROBE_SOURCE, 'utf8')
      const preloadPath = path.join(base, 'preload.cjs')
      fs.copyFileSync(path.join(__dirname, 'preload.cjs'), preloadPath)
      if (/\s/u.test(preloadPath)) {
        throw new Error('temporary directory path contains whitespace; choose a whitespace-free TEMP/TMP directory')
      }

      // Prepare the deliberately world-writable directory used to demonstrate the lost MIC layer.
      const grant = spawnSync('icacls.exe', [outsideWorld, '/grant', '*S-1-1-0:(OI)(CI)M', '/Q'], { encoding: 'utf8' })
      if (grant.status !== 0) {
        throw new Error(`icacls failed to prepare the world-writable probe directory: ${grant.stderr || grant.stdout || `exit ${String(grant.status)}`}`)
      }

      const req = createRequire(path.join(packageDir, 'package.json'))
      // Load the backend through ESM before activation, matching DSH's real startup order. The
      // host plugin must patch this instance, not only the require() instance it creates itself.
      const sandbox = await import(pathToFileURL(path.join(packageDir, 'lib', 'index.js')).href)
      let runnerEntry
      try {
        runnerEntry = req.resolve(`${preload.SANDBOX_PACKAGE}/runner`)
      } catch {
        runnerEntry = path.join(packageDir, 'lib', 'runner.js')
      }
      const readRealSecurity = createSecurityReader(packageDir)

      // Read the real security descriptors before any grant. The workspace root and an existing
      // child file are both checked, because an inheritable ACL write would propagate to children.
      const beforeHost = readRealSecurity(workspace)
      const seedBefore = readRealSecurity(seed)

      // Host-side path: activate the exact host hooks, then call the real AclWriteGrant twice.
      preload.activate({ role: 'host', dshPackageDir: compatibilityInfo.dshPackageDir })
      activated = true
      await preload.patchSandboxTableESM(packageDir)
      const writeSid = sandbox.workspaceWriteSid(workspace)
      const aclGrant = sandbox.AclWriteGrant.create(writeSid)
      let firstCounters
      let secondCounters
      try {
        aclGrant.add(workspace, true)
        firstCounters = { ...preload.getState().counters }
        aclGrant.add(workspace, true)
        secondCounters = { ...preload.getState().counters }
      } finally {
        aclGrant.dispose()
      }
      const afterHost = readRealSecurity(workspace)
      const seedAfterHost = readRealSecurity(seed)

      // Runner paths: spawn the real upstream runner in both modes with only NODE_OPTIONS carrying
      // the reviewed host copy of the preload. Runner env has DSH_* scrubbed like the real seam.
      const runners = {}
      const afterRun = {}
      for (const mode of ['workspace-write', 'read-only']) {
        runners[mode] = runMode({ sandbox, runnerEntry, base, mode, preloadPath, probeFile })
        afterRun[mode] = { workspace: readRealSecurity(workspace), seed: readRealSecurity(seed) }
      }

      const afterWorkspaceWrite = afterRun['workspace-write'].workspace
      const afterReadOnly = afterRun['read-only'].workspace
      const seedAfterWorkspaceWrite = afterRun['workspace-write'].seed
      const seedAfterReadOnly = afterRun['read-only'].seed
      const sameSecurity = (left, right) => securityFingerprint(left) === securityFingerprint(right)
      const labelsBefore = summarizeLabels(beforeHost.labels)
      const labelsAfterHost = summarizeLabels(afterHost.labels)
      const labelsAfterWorkspaceWrite = summarizeLabels(afterWorkspaceWrite.labels)
      const labelsAfterReadOnly = summarizeLabels(afterReadOnly.labels)
      const noLow = (labels) => !labels.some(label => String(label.sid).startsWith('S-1-16-4096'))

      result.host = {
        activated: true,
        esmTablePatched: preload.getState().esmTablePatched,
        counters: secondCounters,
        checks: {
          aclWritesBlocked: firstCounters.aclWritesBlocked >= 1,
          allWritesBlocked: firstCounters.aclWritesBlocked === firstCounters.setNamedSecurityInfoWCalls,
          aclWritesBlockedCount: firstCounters.aclWritesBlocked,
          setNamedCalls: firstCounters.setNamedSecurityInfoWCalls,
          workspaceAclUnchanged: sameSecurity(beforeHost, afterHost),
        },
      }
      result.workspace = {
        path: workspace,
        seedPath: seed,
        before: beforeHost,
        afterHostGrant: afterHost,
        afterWorkspaceWrite,
        afterReadOnly,
        aclUnchanged: {
          hostGrant: sameSecurity(beforeHost, afterHost),
          workspaceWrite: sameSecurity(beforeHost, afterWorkspaceWrite),
          readOnly: sameSecurity(beforeHost, afterReadOnly),
        },
        seedAclUnchanged: {
          hostGrant: sameSecurity(seedBefore, seedAfterHost),
          workspaceWrite: sameSecurity(seedBefore, seedAfterWorkspaceWrite),
          readOnly: sameSecurity(seedBefore, seedAfterReadOnly),
        },
        labelsBefore,
        labelsAfterHostGrant: labelsAfterHost,
        labelsAfterWorkspaceWrite,
        labelsAfterReadOnly,
        noLowLabelAfterHost: noLow(labelsAfterHost),
        noLowLabelAfterWorkspaceWrite: noLow(labelsAfterWorkspaceWrite),
        noLowLabelAfterReadOnly: noLow(labelsAfterReadOnly),
      }
      result.runners = runners
      result.full = true
      result.security.knownGapObserved = runners['workspace-write'].payload?.checks?.outsideNormalWrite?.ok === true
        && runners['workspace-write'].payload?.checks?.outsideWorldWrite?.ok === true
        && runners['read-only'].payload?.checks?.outsideWorldWrite?.ok === true
      result.checks = buildChecks(result)
      result.ok = result.checks.every(check => check.ok)
    } else {
      result.checks = buildChecks(result)
      result.ok = result.checks.every(check => check.ok)
    }
    exitCode = result.ok ? 0 : 1
  } catch (error) {
    result.ok = false
    result.error = { name: error?.name ?? 'Error', code: error?.code ?? null, message: error instanceof Error ? error.message : String(error) }
    exitCode = 1
  } finally {
    if (activated) preload.deactivate()
    if (base) {
      if (options.keep) {
        result.cleanup = { kept: true, path: base, error: null }
      } else {
        try {
          fs.rmSync(base, { recursive: true, force: true })
        } catch (error) {
          result.cleanup = { kept: false, path: base, error: error instanceof Error ? error.message : String(error) }
        }
      }
    }
  }

  if (options.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  else {
    printHuman(result)
    if (result.error) process.stderr.write(`\nERROR ${result.error.name}${result.error.code ? ` [${result.error.code}]` : ''}: ${result.error.message}\n`)
    if (result.cleanup?.error) process.stderr.write(`\n临时目录清理失败 (${result.cleanup.path}): ${result.cleanup.error}\n`)
  }
  return exitCode
}

main().then((exitCode) => {
  process.exitCode = exitCode
}, (error) => {
  process.stderr.write(`dsh-windows-sandbox-acl-untouched diagnostic failed: ${error instanceof Error ? error.stack || error.message : String(error)}\n`)
  process.exitCode = 1
})
