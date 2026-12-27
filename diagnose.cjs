'use strict'

/**
 * dsh-windows-medium-sandbox — native diagnostic.
 *
 * Run with `--full` to exercise the reviewed DSH Windows sandbox code in an isolated temporary
 * workspace: real security descriptors, the host-side capability grant, the actual runner in
 * workspace-write and read-only modes, the token integrity observed after SetTokenInformation,
 * writes inside/outside the workspace, and the documented Medium-integrity MIC gap.
 *
 * This file intentionally uses real Win32 reads outside the patched sandbox API table, so the
 * reported labels and DACL entries are not the compatibility layer's synthetic answers.
 */

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { spawnSync } = require('node:child_process')
const { createRequire } = require('node:module')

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

const PREFIX = 'DSH_MEDIUM_SANDBOX_PROBE_RESULT '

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
    const result = getNamed(target, 1, 0x14, owner, group, dacl, sacl, descriptor)
    if (result !== 0) return { error: result, dacl: [], labels: [] }
    try {
      const daclPtr = koffi.decode(dacl, 0, PVOID)
      const saclPtr = koffi.decode(sacl, 0, PVOID)
      return {
        error: null,
        dacl: parseAcl(koffi, daclPtr),
        sacl: parseAcl(koffi, saclPtr),
        labels: parseAcl(koffi, saclPtr).filter(ace => ace.type === 0x11 && ace.sid),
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
  const tokens = String(existing ?? '').split(/\s+/u).filter(Boolean).filter(token => !token.includes('dsh-windows-medium-sandbox'))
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
  env.WINDOWS_MEDIUM_SANDBOX_TRACE = traceFile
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

  add('host-label-write-filtered', '宿主侧授权请求不再写入完整性标签', result.host.checks.labelWritesStripped, `SetNamedSecurityInfoW 带标签请求 ${result.host.checks.labelWritesStrippedCount} 次，均已剥离标签`)
  add('host-idempotent', '重复授权命中合成 SACL 幂等路径', result.host.checks.idempotent, `第二次授权未再次调用 SetNamedSecurityInfoW`)
  add('dacl-capability', '保留工作区 Capability SID 的 Allow ACE', result.workspace.dacl.capabilityAllow, 'DACL 含目标 capability SID 的继承 Allow ACE')
  add('dacl-everyone-deny', '保留 Everyone 的 FILE_DELETE_CHILD 拒绝 ACE', result.workspace.dacl.everyoneDeleteDeny, 'DACL 含 Everyone 的 CI Deny ACE（mask 0x40）')
  add('real-sacl-no-low', '真实工作区 SACL 不含 Low 标签', result.workspace.noLowLabelAfterHost && result.workspace.noLowLabelAfterWorkspaceWrite, `宿主授权后标签=${JSON.stringify(result.workspace.labelsAfterHostGrant)}；workspace-write 后标签=${JSON.stringify(result.workspace.labelsAfterWorkspaceWrite)}`)

  for (const mode of ['workspace-write', 'read-only']) {
    const run = result.runners[mode]
    add(`${mode}-runner`, `${mode} runner 正常退出`, run.status === 0 && run.payload !== null, run.error ? `${run.error.code || ''} ${run.error.message}` : `exit=${String(run.status)}，payload=${run.payload ? '已返回' : '缺失'}`)
    add(`${mode}-token-medium`, `${mode} 子进程令牌实际为 Medium`, run.tokenIntegrity?.label === 'Medium' && run.tokenIntegrity?.rid === 8192, `SetTokenInformation 后回读 TokenIntegrityLevel=${JSON.stringify(run.tokenIntegrity)}`)
    add(`${mode}-hooks`, `${mode} Hook 生效且无内部错误`, Boolean(run.hookCounters) && run.hookErrors.length === 0 && run.hookCounters.tokenIntegrityMediumApplied === 1, `计数=${JSON.stringify(run.hookCounters)}，错误=${JSON.stringify(run.hookErrors)}`)
    if (mode === 'workspace-write') {
      add('workspace-write-inside', 'workspace-write 可写工作区', run.payload?.checks?.workspaceWrite?.ok === true, JSON.stringify(run.payload?.checks?.workspaceWrite ?? null))
    } else {
      add('read-only-inside', 'read-only 拒绝写工作区', run.payload?.checks?.workspaceWrite?.ok === false, JSON.stringify(run.payload?.checks?.workspaceWrite ?? null))
    }
    add(`${mode}-outside-normal`, `${mode} 拒绝写普通工作区外目录`, run.payload?.checks?.outsideNormalWrite?.ok === false, JSON.stringify(run.payload?.checks?.outsideNormalWrite ?? null))
    add(`${mode}-world-writable-gap`, `${mode} 在 Everyone 可写目录上体现已失去的 MIC`, run.payload?.checks?.outsideWorldWrite?.ok === true, JSON.stringify(run.payload?.checks?.outsideWorldWrite ?? null), true)
  }
  return checks
}

function printHuman(result) {
  const line = (text = '') => process.stdout.write(`${text}\n`)
  line('DSH Windows Medium Sandbox 诊断')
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
    line('  - 工作区的完整性标签不会被写入（SetNamedSecurityInfoW 始终收到移除 LABEL 位的请求）。')
    line('  - 子进程受限令牌被显式设置为 Medium，而不是假定继承值正确。')
    line('  - 工作区 Capability SID 与 Everyone 的 FILE_DELETE_CHILD 拒绝保留；WRITE_RESTRICTED 未改动。')
    line('  - read-only 与 workspace-write 均失去 Low MIC 纵深防御；下面的 Everyone 可写目录检查会展示这一代价。')
    line('')
    line('检查项：')
    for (const check of result.checks) {
      const marker = check.ok ? '[PASS]' : (check.warning ? '[WARN]' : '[FAIL]')
      line(`${marker} ${check.title}`)
      if (!check.ok || check.warning) line(`       ${check.detail}`)
    }
    if (result.security?.knownGapObserved) {
      line('')
      line('安全提示：受测的 Everyone 可写外部目录在 Medium 下可被写入；原始 DSH 依赖 Low 标签阻止该访问。')
      line('只要外部对象的 DACL 明确授予 Everyone 写入权限，Medium 模式就不再提供同等隔离。')
    }
    if (result.cleanup?.kept) line(`\n临时目录保留：${result.cleanup.path}`)
    if (result.cleanup?.error) line(`\n临时目录清理失败：${result.cleanup.error}`)
  }
  line('')
  line(`结论：${result.ok ? '通过（Medium 模式按设计工作，但不是 Low MIC 的等价安全替代）' : '失败'}`)
}

function main() {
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
      micLayer: 'absent',
      readOnlyWarning: 'read-only is a compatibility mode, not equivalent to stock DSH Low MIC isolation',
      knownGap: 'Outside objects whose DACL grants Everyone write can be written by a Medium restricted token.',
      knownGapObserved: false,
    },
    cleanup: { kept: false, path: null, error: null },
  }

  let base = null
  let activated = false
  let exitCode = 0
  try {
    if (options.full) {
      base = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-medium-sandbox-diagnose-'))
      const workspace = path.join(base, 'workspace')
      const runnerTemp = path.join(base, 'runner-temp')
      const outsideNormal = path.join(base, 'outside-normal')
      const outsideWorld = path.join(base, 'outside-world')
      for (const dir of [workspace, runnerTemp, outsideNormal, outsideWorld]) fs.mkdirSync(dir, { recursive: true })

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
      const sandbox = req(preload.SANDBOX_PACKAGE)
      let runnerEntry
      try {
        runnerEntry = req.resolve(`${preload.SANDBOX_PACKAGE}/runner`)
      } catch {
        runnerEntry = path.join(packageDir, 'lib', 'runner.js')
      }
      const readRealSecurity = createSecurityReader(packageDir)

      // Read once before any grant so the report distinguishes an existing label from a new one.
      const beforeHost = readRealSecurity(workspace)

      // Host-side path: activate the exact host hooks, then call the real AclWriteGrant twice.
      preload.activate({ role: 'host', dshPackageDir: compatibilityInfo.dshPackageDir })
      activated = true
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

      // Runner paths: spawn the real upstream runner in both modes with only NODE_OPTIONS carrying
      // the reviewed host copy of the preload. Runner env has DSH_* scrubbed like the real seam.
      const runners = {}
      for (const mode of ['workspace-write', 'read-only']) {
        runners[mode] = runMode({ sandbox, runnerEntry, base, mode, preloadPath, probeFile })
      }

      const afterWorkspaceWrite = readRealSecurity(workspace)
      const labelsBefore = summarizeLabels(beforeHost.labels)
      const labelsAfterHost = summarizeLabels(afterHost.labels)
      const labelsAfterWorkspaceWrite = summarizeLabels(afterWorkspaceWrite.labels)
      const dacl = afterHost.dacl
      const capabilityAllow = dacl.some(ace => ace.type === 0 && ace.sid === writeSid && (ace.flags & 3) === 3 && ace.mask === 0x110156)
      const everyoneDeleteDeny = dacl.some(ace => ace.type === 1 && ace.sid === 'S-1-1-0' && (ace.flags & 2) === 2 && ace.mask === 0x40)
      const noLow = (labels) => !labels.some(label => String(label.sid).startsWith('S-1-16-4096'))

      result.host = {
        activated: true,
        counters: secondCounters,
        checks: {
          labelWritesStripped: firstCounters.labelWritesStripped >= 1,
          labelWritesStrippedCount: firstCounters.labelWritesStripped,
          idempotent: firstCounters.setNamedSecurityInfoWCalls === secondCounters.setNamedSecurityInfoWCalls,
        },
      }
      result.workspace = {
        path: workspace,
        labelsBefore,
        labelsAfterHostGrant: labelsAfterHost,
        labelsAfterWorkspaceWrite,
        noLowLabelAfterHost: noLow(labelsAfterHost),
        noLowLabelAfterWorkspaceWrite: noLow(labelsAfterWorkspaceWrite),
        dacl: {
          capabilityAllow,
          everyoneDeleteDeny,
          writeSid,
          capabilityAce: dacl.find(ace => ace.type === 0 && ace.sid === writeSid) ?? null,
          everyoneDenyAce: dacl.find(ace => ace.type === 1 && ace.sid === 'S-1-1-0') ?? null,
        },
      }
      result.runners = runners
      result.full = true
      result.security.knownGapObserved = runners['workspace-write'].payload?.checks?.outsideWorldWrite?.ok === true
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

try {
  process.exitCode = main()
} catch (error) {
  process.stderr.write(`dsh-windows-medium-sandbox diagnostic failed: ${error instanceof Error ? error.stack || error.message : String(error)}\n`)
  process.exitCode = 1
}
