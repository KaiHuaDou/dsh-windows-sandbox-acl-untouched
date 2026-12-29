'use strict'

/**
 * dsh-windows-medium-sandbox — preload core.
 *
 * This file is deliberately self-contained and dependency-free: the host entry copies it to a
 * whitespace-free path and adds `--require=<copy>` to NODE_OPTIONS for the DSH sandbox runner.
 * It may also be loaded into an ordinary Node payload through that inherited NODE_OPTIONS; in
 * that case no hook is activated and the payload is left alone.
 *
 * Policy: never modify the permissions of workspace folders (or any other filesystem object)
 * through the DSH sandbox, and keep the restricted sandbox token Medium. Workspace writes use the
 * caller's existing DACL; the plugin does not add capability SIDs, deny ACEs, or integrity labels.
 */

const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { createRequire } = require('node:module')
const { pathToFileURL } = require('node:url')

const PLUGIN_ID = 'dsh-windows-medium-sandbox'
const SANDBOX_PACKAGE = '@deepseek-ai/dsh-sandbox-windows-acl'
const DSH_PACKAGE = '@deepseek-ai/dsh'

// Only versions whose Windows sandbox FFI and label/token behaviour were reviewed are accepted.
// The source fingerprint makes an in-range upstream change fail closed instead of partially hooking it.
const SUPPORTED_DSH = Object.freeze({
  '0.4.0-rc.1': Object.freeze({
    sandboxPackageVersion: '0.4.0-rc.1',
    sourceFingerprint: 'cf27a3e10c4b4418f1b11ad56b9971cdaa43eff014ea60c8bf73458f4a23fd9a',
  }),
})

// Order and framing are part of the fingerprint. Keep this list in sync with SUPPORTED_DSH.
const FINGERPRINT_FILES = Object.freeze([
  'src/acl.ts',
  'src/token.ts',
  'src/ffi.ts',
  'src/win32-abi.ts',
  'src/index.ts',
  'src/grant.ts',
  'src/runner.ts',
])

const LABEL_SECURITY_INFORMATION = 0x10
const SACL_SECURITY_INFORMATION = 0x08
const DACL_SECURITY_INFORMATION = 0x04
const SE_FILE_OBJECT = 1
const TOKEN_INTEGRITY_LEVEL = 25
const TOKEN_USER = 1
const SE_GROUP_INTEGRITY = 0x20
const WRITE_RESTRICTED = 0x8
const LOW_INTEGRITY_RID = 4096
const MEDIUM_INTEGRITY_RID = 8192
const TRACE_ENV = 'WINDOWS_MEDIUM_SANDBOX_TRACE'
const PACKAGE_DIR_ENV = 'WINDOWS_MEDIUM_SANDBOX_PACKAGE_DIR'

// Upstream exposes camelCase properties on the cached binding table; Koffi binds the native
// functions by their Win32 names. Keep both spellings explicit so an existing table is wrapped.
const API_TARGETS = Object.freeze({
  setNamedSecurityInfoW: 'SetNamedSecurityInfoW',
  setTokenInformation: 'SetTokenInformation',
  getNamedSecurityInfoW: 'GetNamedSecurityInfoW',
  createRestrictedToken: 'CreateRestrictedToken',
})
const TARGET_NAMES = new Set(Object.values(API_TARGETS))

class MediumSandboxCompatibilityError extends Error {
  constructor(message, code = 'DSH_MEDIUM_SANDBOX_INCOMPATIBLE') {
    super(`${PLUGIN_ID}: ${message}`)
    this.name = 'MediumSandboxCompatibilityError'
    this.code = code
  }
}

function makeCounters() {
  return {
    setNamedSecurityInfoWCalls: 0,
    aclWritesBlocked: 0,
    createRestrictedTokenCalls: 0,
    workspaceUserSidAdded: 0,
    setTokenInformationCalls: 0,
    tokenIntegrityRequests: 0,
    tokenIntegrityMediumApplied: 0,
    otherSetTokenInformationCalls: 0,
    getNamedSecurityInfoWCalls: 0,
    labelQueriesSynthesized: 0,
  }
}

const state = {
  active: false,
  role: null,
  packageDir: null,
  info: null,
  koffi: null,
  hooksInstalled: false,
  hookErrors: [],
  tablePatched: false,
  esmTablePatched: false,
  syntheticLabelAcl: null,
  mediumSid: null,
  mediumInfo: null,
  tokenUserBuffer: null,
  traceFile: typeof process.env[TRACE_ENV] === 'string' && process.env[TRACE_ENV] ? process.env[TRACE_ENV] : null,
  traceExitRegistered: false,
  counters: makeCounters(),
  lastTokenIntegrity: null,
}

function pathKey(file) {
  return file.replace(/\\/g, '/')
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function isPackageDir(dir, expectedName) {
  if (!dir) return false
  try {
    return readJson(path.join(dir, 'package.json')).name === expectedName
  } catch {
    return false
  }
}

function findPackageFrom(startFile, expectedName) {
  if (!startFile || typeof startFile !== 'string') return null
  let current = path.dirname(path.resolve(startFile))
  for (let depth = 0; depth < 16; depth += 1) {
    if (isPackageDir(current, expectedName)) return current
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return null
}

/**
 * Locate the exact upstream sandbox package. The runner process gets its package directory from
 * argv[1] (lib/runner.js); the host also has DSH_INSTALL_DIR and may pass packageDir explicitly.
 */
function resolveSandboxPackage(options = {}) {
  const candidates = []
  const push = (dir) => {
    if (!dir) return
    const resolved = path.resolve(dir)
    if (!candidates.includes(resolved)) candidates.push(resolved)
  }

  push(options.packageDir)
  push(process.env[PACKAGE_DIR_ENV])

  const argvPackage = findPackageFrom(process.argv[1], SANDBOX_PACKAGE)
  push(argvPackage)

  if (process.env.DSH_INSTALL_DIR) {
    const installDir = path.resolve(process.env.DSH_INSTALL_DIR)
    push(path.join(path.dirname(installDir), 'dsh-sandbox-windows-acl'))
    try {
      const req = createRequire(path.join(installDir, 'package.json'))
      const resolved = req.resolve(`${SANDBOX_PACKAGE}/package.json`)
      push(path.dirname(resolved))
    } catch {
      // Fall through to the sibling candidates.
    }
  }

  // The DSH host is an Electron main process: its profile-installed plugin cannot resolve the
  // bundled sandbox package through ordinary node_modules lookup, and DSH_INSTALL_DIR is not
  // guaranteed to be present in that process. Locate the packaged CLI and its node_modules.
  const addBundledDsh = (dshDir) => {
    push(path.join(dshDir, 'node_modules', '@deepseek-ai', 'dsh-sandbox-windows-acl'))
  }
  if (typeof process.resourcesPath === 'string' && process.resourcesPath) {
    addBundledDsh(path.join(process.resourcesPath, 'app.asar', 'dsh'))
    addBundledDsh(path.join(process.resourcesPath, 'app', 'dsh'))
  }
  const resourcesFromExec = path.join(path.dirname(process.execPath), 'resources')
  addBundledDsh(path.join(resourcesFromExec, 'app.asar', 'dsh'))
  addBundledDsh(path.join(resourcesFromExec, 'app', 'dsh'))

  if (typeof process.argv[1] === 'string' && process.argv[1]) {
    let current = path.dirname(path.resolve(process.argv[1]))
    for (let depth = 0; depth < 16; depth += 1) {
      addBundledDsh(current)
      const parent = path.dirname(current)
      if (parent === current) break
      current = parent
    }
  }

  for (const candidate of candidates) {
    if (isPackageDir(candidate, SANDBOX_PACKAGE)) return candidate
  }

  throw new MediumSandboxCompatibilityError(
    `cannot locate ${SANDBOX_PACKAGE}. Set ${PACKAGE_DIR_ENV} to the installed package directory. `
      + `resourcesPath=${String(process.resourcesPath)}; execPath=${process.execPath}; argv1=${String(process.argv[1])}; `
      + `tried=${candidates.slice(-12).join(' | ')}`,
    'DSH_MEDIUM_SANDBOX_PACKAGE_NOT_FOUND',
  )
}

/**
 * Find the DSH CLI manifest for the version check. In a packaged installation the sandbox package
 * and @deepseek-ai/dsh are siblings; in a source runner the version may only be inferable from the
 * sandbox package itself, which DSH releases in lockstep.
 */
function findDshPackage(packageDir, options = {}) {
  const candidates = []
  const push = (dir) => {
    if (!dir) return
    const resolved = path.resolve(dir)
    if (!candidates.includes(resolved)) candidates.push(resolved)
  }

  push(options.dshPackageDir)
  push(process.env.DSH_INSTALL_DIR)
  push(path.join(path.dirname(packageDir), 'dsh'))

  for (const startFile of [process.argv[1], path.join(packageDir, 'package.json')]) {
    if (!startFile) continue
    let current = path.dirname(path.resolve(startFile))
    for (let depth = 0; depth < 16; depth += 1) {
      push(current)
      push(path.join(current, 'node_modules', '@deepseek-ai', 'dsh'))
      const parent = path.dirname(current)
      if (parent === current) break
      current = parent
    }
  }

  for (const candidate of candidates) {
    if (!isPackageDir(candidate, DSH_PACKAGE)) continue
    try {
      return { dir: candidate, version: readJson(path.join(candidate, 'package.json')).version }
    } catch {
      // Try the next candidate.
    }
  }
  return null
}

function computeSourceFingerprint(packageDir) {
  const hash = crypto.createHash('sha256')
  for (const file of FINGERPRINT_FILES) {
    const full = path.join(packageDir, file)
    let bytes
    try {
      bytes = fs.readFileSync(full)
    } catch (error) {
      throw new MediumSandboxCompatibilityError(
        `cannot read reviewed upstream source ${file}: ${error instanceof Error ? error.message : String(error)}`,
        'DSH_MEDIUM_SANDBOX_SOURCE_MISSING',
      )
    }
    hash.update(`${file}\0${bytes.length}\0`)
    hash.update(bytes)
  }
  return hash.digest('hex')
}

/**
 * Verify the DSH/package versions and the reviewed upstream implementation fingerprint.
 * @param {string} packageDir - The installed @deepseek-ai/dsh-sandbox-windows-acl directory.
 * @param {{role?: string, dshPackageDir?: string, allowInferredDshVersion?: boolean, dshVersion?: string}} options
 */
function verifyCompatibility(packageDir, options = {}) {
  const role = options.role ?? 'host'
  let sandboxManifest
  try {
    sandboxManifest = readJson(path.join(packageDir, 'package.json'))
  } catch (error) {
    throw new MediumSandboxCompatibilityError(
      `cannot read ${SANDBOX_PACKAGE}/package.json: ${error instanceof Error ? error.message : String(error)}`,
      'DSH_MEDIUM_SANDBOX_MANIFEST_MISSING',
    )
  }
  if (sandboxManifest.name !== SANDBOX_PACKAGE) {
    throw new MediumSandboxCompatibilityError(
      `${packageDir} is not ${SANDBOX_PACKAGE} (found ${String(sandboxManifest.name)})`,
      'DSH_MEDIUM_SANDBOX_WRONG_PACKAGE',
    )
  }

  let dsh = null
  let dshVersionSource = 'dsh-package'
  if (options.dshVersion) {
    dsh = { version: options.dshVersion, dir: options.dshPackageDir ?? null }
  } else {
    dsh = findDshPackage(packageDir, options)
  }
  if (!dsh) {
    if (role === 'host' || options.allowInferredDshVersion === false) {
      throw new MediumSandboxCompatibilityError(
        'cannot determine the installed DSH version; refusing to patch an unverified installation',
        'DSH_MEDIUM_SANDBOX_DSH_VERSION_UNKNOWN',
      )
    }
    dsh = { version: sandboxManifest.version, dir: null }
    dshVersionSource = 'inferred-from-sandbox-package'
  }
  if (role === 'host' && dshVersionSource !== 'inferred-from-sandbox-package') {
    dshVersionSource = 'dsh-package'
  }

  const supported = SUPPORTED_DSH[dsh.version]
  if (!supported) {
    throw new MediumSandboxCompatibilityError(
      `unsupported DSH version ${dsh.version}; reviewed versions: ${Object.keys(SUPPORTED_DSH).join(', ')}`,
      'DSH_MEDIUM_SANDBOX_UNSUPPORTED_DSH',
    )
  }
  if (sandboxManifest.version !== supported.sandboxPackageVersion) {
    throw new MediumSandboxCompatibilityError(
      `DSH ${dsh.version} requires ${SANDBOX_PACKAGE} ${supported.sandboxPackageVersion}, found ${String(sandboxManifest.version)}`,
      'DSH_MEDIUM_SANDBOX_UNSUPPORTED_SANDBOX_VERSION',
    )
  }

  const fingerprint = computeSourceFingerprint(packageDir)
  if (fingerprint !== supported.sourceFingerprint) {
    throw new MediumSandboxCompatibilityError(
      `upstream source fingerprint mismatch for DSH ${dsh.version}: expected ${supported.sourceFingerprint}, found ${fingerprint}. `
      + 'Refusing to install partial hooks; review the upstream changes and update the plugin first.',
      'DSH_MEDIUM_SANDBOX_SOURCE_MISMATCH',
    )
  }

  return {
    plugin: PLUGIN_ID,
    role,
    packageDir,
    dshVersion: dsh.version,
    dshVersionSource,
    dshPackageDir: dsh.dir,
    sandboxPackage: SANDBOX_PACKAGE,
    sandboxPackageVersion: sandboxManifest.version,
    sourceFingerprint: fingerprint,
    reviewedFingerprint: supported.sourceFingerprint,
    nodeVersion: process.versions.node,
  }
}

/**
 * Whether a stack includes upstream sandbox code. The koffi hook uses this at binding time so
 * non-sandbox users of the same Win32 libraries are never wrapped.
 */
function isSandboxCallerStack(stack) {
  return typeof stack === 'string' && /dsh-sandbox-windows-acl[/\\](?:lib|src|dist)[/\\]/.test(stack)
}

/**
 * Verify the target binding shapes before returning a hook. An upstream signature change must fail
 * closed rather than route arguments to a wrapper with incorrect semantics.
 */
function assertBindingSignature(name, convention, result, args) {
  if (typeof convention !== 'string' || !convention.includes('__stdcall')) {
    throw new MediumSandboxCompatibilityError(`unexpected calling convention for ${name}: ${String(convention)}`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
  }
  if (!Array.isArray(args)) {
    throw new MediumSandboxCompatibilityError(`expected an argument-type array for ${name}`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
  }
  const expectations = {
    SetNamedSecurityInfoW: { result: 'uint32', count: 7, text: { 0: 'str16', 1: 'int', 2: 'uint32' } },
    SetTokenInformation: { result: 'int', count: 4, text: { 1: 'int', 3: 'uint32' } },
    GetNamedSecurityInfoW: { result: 'uint32', count: 8, text: { 0: 'str16', 1: 'int', 2: 'uint32' } },
    CreateRestrictedToken: { result: 'int', count: 9, text: { 1: 'uint32', 2: 'uint32', 4: 'uint32', 6: 'uint32' } },
  }
  const expected = expectations[name]
  if (!expected) throw new MediumSandboxCompatibilityError(`unsupported target binding ${name}`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
  if (result !== expected.result || args.length !== expected.count) {
    throw new MediumSandboxCompatibilityError(
      `binding signature changed for ${name}: expected ${expected.result}(${expected.count} args), found ${String(result)}(${args.length} args)`,
      'DSH_MEDIUM_SANDBOX_ABI_MISMATCH',
    )
  }
  for (const [index, expectedType] of Object.entries(expected.text)) {
    if (args[Number(index)] !== expectedType) {
      throw new MediumSandboxCompatibilityError(
        `binding argument ${index} changed for ${name}: expected ${expectedType}, found ${String(args[Number(index)])}`,
        'DSH_MEDIUM_SANDBOX_ABI_MISMATCH',
      )
    }
  }
  return true
}

function normalizeKoffi(value) {
  if (value && typeof value.load !== 'function' && value.default && typeof value.default.load === 'function') return value.default
  return value
}

function ensureMediumSid(hookState) {
  if (hookState.mediumSid) return hookState.mediumSid
  const koffi = hookState.koffi
  if (!koffi || typeof koffi.alloc !== 'function') {
    throw new MediumSandboxCompatibilityError('Koffi is unavailable for explicit Medium integrity assignment', 'DSH_MEDIUM_SANDBOX_KOFFI_UNAVAILABLE')
  }
  const sidBytes = Buffer.from([
    1, 1, 0, 0, 0, 0, 0, 16, // revision, sub-authority count, SECURITY_MANDATORY_LABEL_AUTHORITY
    0x00, 0x20, 0x00, 0x00, // SECURITY_MANDATORY_MEDIUM_RID (8192), little endian
  ])
  const sid = koffi.alloc('uint8', sidBytes.length)
  koffi.encode(sid, koffi.array('uint8', sidBytes.length), sidBytes)
  hookState.mediumSid = sid
  return sid
}

function ensureMediumLabelInfo(hookState) {
  if (hookState.mediumInfo) return hookState.mediumInfo
  const koffi = hookState.koffi
  const sid = ensureMediumSid(hookState)
  // TOKEN_MANDATORY_LABEL on x64 is 16 bytes; upstream passes 16 + SID length (28) to
  // SetTokenInformation, so keep that exact shape for a minimally invasive substitution.
  const info = Buffer.alloc(16 + 12)
  info.writeBigUInt64LE(BigInt(koffi.address(sid)), 0)
  info.writeUInt32LE(SE_GROUP_INTEGRITY, 8)
  hookState.mediumInfo = info
  return info
}

function ensureSyntheticLabelAcl(hookState) {
  if (hookState.syntheticLabelAcl) return hookState.syntheticLabelAcl
  const koffi = hookState.koffi
  if (!koffi || typeof koffi.alloc !== 'function') {
    throw new MediumSandboxCompatibilityError('Koffi is unavailable for the synthetic SACL compatibility layer', 'DSH_MEDIUM_SANDBOX_KOFFI_UNAVAILABLE')
  }
  // Synthesize the exact ACL shape hasExactLabel compares: one OI|CI, no-write-up Low label.
  // This is only an in-process compatibility answer, never a label written to an object.
  const acl = Buffer.alloc(28)
  acl.writeUInt8(2, 0)
  acl.writeUInt16LE(28, 2)
  acl.writeUInt16LE(1, 4)
  acl.writeUInt8(0x11, 8)
  acl.writeUInt8(0x03, 9)
  acl.writeUInt16LE(20, 10)
  acl.writeUInt32LE(0x01, 12)
  acl.writeUInt8(1, 16)
  acl.writeUInt8(1, 17)
  acl.writeUInt16BE(16, 22)
  acl.writeUInt32LE(LOW_INTEGRITY_RID, 24)
  const ptr = koffi.alloc('uint8', acl.length)
  koffi.encode(ptr, koffi.array('uint8', acl.length), acl)
  hookState.syntheticLabelAcl = ptr
  return ptr
}

function queryTokenIntegrity(hookState, token) {
  try {
    const koffi = hookState.koffi
    if (!koffi) return null
    const PVOID = koffi.pointer('void')
    const PPVOID = koffi.pointer(PVOID)
    const advapi32 = koffi.load('advapi32.dll')
    const getTokenInformation = advapi32.func('__stdcall', 'GetTokenInformation', 'int', [
      PVOID, 'int', PVOID, 'uint32', PPVOID,
    ])
    const needed = koffi.alloc('uint32', 1)
    getTokenInformation(token, TOKEN_INTEGRITY_LEVEL, null, 0, needed)
    const length = koffi.decode(needed, 'uint32')
    if (!length || length > 1024) return null
    const buffer = Buffer.alloc(length)
    if (getTokenInformation(token, TOKEN_INTEGRITY_LEVEL, buffer, buffer.length, needed) === 0) return null
    const sidPtr = koffi.decode(buffer, 0, PVOID)
    if (!sidPtr || koffi.address(sidPtr) === 0n) return null
    const revision = koffi.decode(sidPtr, 0, 'uint8')
    const subAuthorityCount = koffi.decode(sidPtr, 1, 'uint8')
    const authorityLow = koffi.decode(sidPtr, 7, 'uint8')
    if (revision !== 1 || subAuthorityCount < 1 || authorityLow !== 16) return null
    const rid = koffi.decode(sidPtr, 8, 'uint32')
    return {
      sddl: `S-1-16-${rid}`,
      rid,
      label: rid === MEDIUM_INTEGRITY_RID ? 'Medium' : rid === LOW_INTEGRITY_RID ? 'Low' : 'Other',
    }
  } catch {
    return null
  }
}

function wrapSetNamedSecurityInfoW(orig, hookState = state) {
  if (typeof orig !== 'function' || orig.__dshWindowsMediumSandboxWrapped) return orig
  const wrapped = function setNamedSecurityInfoW(fileName, objectType, information, owner, group, dacl, sacl) {
    if (!hookState.active) return orig.apply(this, arguments)
    if (arguments.length !== 7) {
      throw new MediumSandboxCompatibilityError(`SetNamedSecurityInfoW received ${arguments.length} arguments, expected 7`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    hookState.counters.setNamedSecurityInfoWCalls += 1
    // DSH uses this call to apply capability allow ACEs, Everyone deny ACEs and Low labels, to
    // revoke them, and to clear labels. None of those writes may touch the filesystem. Report
    // success so the upstream lifecycle completes while the real security descriptor stays intact.
    hookState.counters.aclWritesBlocked += 1
    return 0
  }
  wrapped.__dshWindowsMediumSandboxWrapped = true
  return wrapped
}

/**
 * Read the current user's SID from the token that is about to be restricted. The SID is used only
 * in the restricting-SID list: workspace-write can then pass the second access check against the
 * workspace's existing DACL without the plugin granting or denying anything.
 */
function queryTokenUserSid(hookState, token) {
  const koffi = hookState.koffi
  if (!koffi) return null
  if (!hookState.getTokenInformation) {
    const PVOID = koffi.pointer('void')
    const PUINT32 = koffi.pointer('uint32')
    const advapi32 = koffi.load('advapi32.dll')
    hookState.getTokenInformation = advapi32.func('__stdcall', 'GetTokenInformation', 'int', [
      PVOID, 'int', PVOID, 'uint32', PUINT32,
    ])
    hookState.tokenVoidPtr = PVOID
  }
  const needed = koffi.alloc('uint32', 1)
  hookState.getTokenInformation(token, TOKEN_USER, null, 0, needed)
  const length = koffi.decode(needed, 'uint32')
  if (!length || length > 4096) return null
  const buffer = Buffer.alloc(length)
  if (hookState.getTokenInformation(token, TOKEN_USER, buffer, length, needed) === 0) return null
  const sid = koffi.decode(buffer, 0, hookState.tokenVoidPtr)
  if (!sid || koffi.address(sid) === 0n) return null
  // The SID pointer refers into buffer; keep it alive until CreateRestrictedToken has copied it.
  hookState.tokenUserBuffer = buffer
  return sid
}

function wrapCreateRestrictedToken(orig, hookState = state) {
  if (typeof orig !== 'function' || orig.__dshWindowsMediumSandboxWrapped) return orig
  const wrapped = function createRestrictedToken(
    existingToken, flags, disableCount, disableSids, deletePrivilegeCount, privilegesToDelete,
    restrictCount, restrictingSids, newToken,
  ) {
    if (!hookState.active) return orig.apply(this, arguments)
    if (arguments.length !== 9) {
      throw new MediumSandboxCompatibilityError(`CreateRestrictedToken received ${arguments.length} arguments, expected 9`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    hookState.counters.createRestrictedTokenCalls += 1
    // read-only has only [logon SID, Everyone]. Workspace-write has at least those two plus the
    // (now unused) capability SID; adding the caller's own SID lets it use the existing DACL.
    if ((flags & WRITE_RESTRICTED) === 0 || restrictCount < 3) {
      return orig.apply(this, arguments)
    }
    if (!Buffer.isBuffer(restrictingSids) || restrictingSids.length < restrictCount * 16) {
      throw new MediumSandboxCompatibilityError('CreateRestrictedToken restricting-SID buffer is shorter than its declared count', 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    const sid = queryTokenUserSid(hookState, existingToken)
    if (!sid) {
      throw new MediumSandboxCompatibilityError('cannot read the current user SID for the workspace-write token', 'DSH_MEDIUM_SANDBOX_TOKEN_USER_SID_FAILED')
    }
    const entry = Buffer.alloc(16)
    entry.writeBigUInt64LE(hookState.koffi.address(sid), 0)
    const combined = Buffer.concat([restrictingSids.subarray(0, restrictCount * 16), entry])
    hookState.counters.workspaceUserSidAdded += 1
    return orig.call(
      this, existingToken, flags, disableCount, disableSids, deletePrivilegeCount, privilegesToDelete,
      restrictCount + 1, combined, newToken,
    )
  }
  wrapped.__dshWindowsMediumSandboxWrapped = true
  return wrapped
}

function wrapSetTokenInformation(orig, hookState = state) {
  if (typeof orig !== 'function' || orig.__dshWindowsMediumSandboxWrapped) return orig
  const wrapped = function setTokenInformation(token, informationClass, information, length) {
    if (!hookState.active) return orig.apply(this, arguments)
    if (arguments.length !== 4) {
      throw new MediumSandboxCompatibilityError(`SetTokenInformation received ${arguments.length} arguments, expected 4`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    hookState.counters.setTokenInformationCalls += 1
    if (informationClass !== TOKEN_INTEGRITY_LEVEL) {
      hookState.counters.otherSetTokenInformationCalls += 1
      return orig.call(this, token, informationClass, information, length)
    }
    hookState.counters.tokenIntegrityRequests += 1
    const mediumInfo = ensureMediumLabelInfo(hookState)
    const result = orig.call(this, token, informationClass, mediumInfo, mediumInfo.length)
    if (result !== 0) {
      hookState.counters.tokenIntegrityMediumApplied += 1
      if (hookState.traceFile) {
        hookState.lastTokenIntegrity = queryTokenIntegrity(hookState, token)
      }
    }
    return result
  }
  wrapped.__dshWindowsMediumSandboxWrapped = true
  return wrapped
}

function wrapGetNamedSecurityInfoW(orig, hookState = state) {
  if (typeof orig !== 'function' || orig.__dshWindowsMediumSandboxWrapped) return orig
  const wrapped = function getNamedSecurityInfoW(objectName, objectType, information, owner, group, dacl, sacl, descriptor) {
    if (!hookState.active) return orig.apply(this, arguments)
    if (arguments.length !== 8) {
      throw new MediumSandboxCompatibilityError(`GetNamedSecurityInfoW received ${arguments.length} arguments, expected 8`, 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    hookState.counters.getNamedSecurityInfoWCalls += 1
    if ((information & LABEL_SECURITY_INFORMATION) === 0 || (information & DACL_SECURITY_INFORMATION) === 0 || objectType !== SE_FILE_OBJECT) {
      return orig.call(this, objectName, objectType, information, owner, group, dacl, sacl, descriptor)
    }
    if (sacl === null || sacl === undefined) {
      throw new MediumSandboxCompatibilityError('label query did not provide a SACL output slot', 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH')
    }
    // Read the real DACL without asking Windows for a label, then answer the label half of this
    // specific DSH idempotency query with the exact synthetic ACL hasExactLabel expects.
    const result = orig.call(this, objectName, objectType, information & ~LABEL_SECURITY_INFORMATION, owner, group, dacl, sacl, descriptor)
    if (result !== 0) return result
    const fakeLabelAcl = ensureSyntheticLabelAcl(hookState)
    try {
      hookState.koffi.encode(sacl, hookState.koffi.pointer('void'), fakeLabelAcl)
    } catch (error) {
      throw new MediumSandboxCompatibilityError(
        `cannot inject the synthetic SACL compatibility result: ${error instanceof Error ? error.message : String(error)}`,
        'DSH_MEDIUM_SANDBOX_SACL_INJECTION_FAILED',
      )
    }
    hookState.counters.labelQueriesSynthesized += 1
    return result
  }
  wrapped.__dshWindowsMediumSandboxWrapped = true
  return wrapped
}

function wrapTargetFunction(name, fn, hookState = state) {
  if (name === 'SetNamedSecurityInfoW') return wrapSetNamedSecurityInfoW(fn, hookState)
  if (name === 'SetTokenInformation') return wrapSetTokenInformation(fn, hookState)
  if (name === 'GetNamedSecurityInfoW') return wrapGetNamedSecurityInfoW(fn, hookState)
  if (name === 'CreateRestrictedToken') return wrapCreateRestrictedToken(fn, hookState)
  return fn
}

function wrapApiTable(api, hookState = state) {
  if (!api || typeof api !== 'object') return false
  let changed = false
  for (const [property, name] of Object.entries(API_TARGETS)) {
    if (typeof api[property] !== 'function') continue
    if (api[property].__dshWindowsMediumSandboxWrapped) continue
    const wrapped = wrapTargetFunction(name, api[property], hookState)
    if (wrapped !== api[property]) {
      api[property] = wrapped
      changed = true
    }
  }
  return changed
}

function assertApiTablePatched(api) {
  if (!api || typeof api !== 'object') {
    throw new MediumSandboxCompatibilityError('sandbox binding table is missing', 'DSH_MEDIUM_SANDBOX_TABLE_PATCH_INCOMPLETE')
  }
  for (const property of Object.keys(API_TARGETS)) {
    const fn = api[property]
    if (typeof fn !== 'function' || !fn.__dshWindowsMediumSandboxWrapped) {
      throw new MediumSandboxCompatibilityError(
        `sandbox binding table entry ${property} was not wrapped`,
        'DSH_MEDIUM_SANDBOX_TABLE_PATCH_INCOMPLETE',
      )
    }
  }
  return true
}

function isKoffiRequest(request) {
  if (typeof request !== 'string') return false
  if (request === 'koffi') return true
  if (request.includes('node_modules')) {
    const normalized = pathKey(request)
    return normalized.endsWith('/koffi') || normalized.includes('/koffi/') || normalized.endsWith('/koffi/index.js')
  }
  return false
}

function patchKoffi(koffi) {
  const target = normalizeKoffi(koffi)
  if (!target || typeof target.load !== 'function' || target.__dshWindowsMediumSandboxPatched) return false
  const origLoad = target.load
  const patchedLoad = function load(library, ...rest) {
    const loaded = origLoad.call(target, library, ...rest)
    if (!loaded || typeof loaded !== 'object' || typeof loaded.func !== 'function' || loaded.func.__dshWindowsMediumSandboxWrapped) {
      return loaded
    }
    const origFunc = loaded.func
    const wrappedFunc = function func(...allArgs) {
      // Only dsh-win32-process's four-argument binder is a candidate. The single-string
      // declaration form is passed through byte-for-byte.
      if (!state.active || allArgs.length < 4 || typeof allArgs[0] !== 'string' || typeof allArgs[1] !== 'string') {
        return origFunc.apply(this, allArgs)
      }
      const name = allArgs[1]
      if (!TARGET_NAMES.has(name)) return origFunc.apply(this, allArgs)
      const stack = new Error().stack ?? ''
      if (!isSandboxCallerStack(stack)) return origFunc.apply(this, allArgs)
      assertBindingSignature(name, allArgs[0], allArgs[2], allArgs[3])
      return wrapTargetFunction(name, origFunc.apply(this, allArgs), state)
    }
    wrappedFunc.__dshWindowsMediumSandboxWrapped = true
    try {
      Object.defineProperty(loaded, 'func', { value: wrappedFunc, writable: true, configurable: true, enumerable: true })
    } catch (error) {
      state.hookErrors.push(`cannot wrap ${String(library)}.func: ${error instanceof Error ? error.message : String(error)}`)
    }
    return loaded
  }
  patchedLoad.__dshWindowsMediumSandboxWrapped = true
  try {
    Object.defineProperty(target, 'load', { value: patchedLoad, writable: true, configurable: true, enumerable: true })
  } catch (error) {
    try {
      target.load = patchedLoad
    } catch {
      state.hookErrors.push(`cannot patch koffi.load: ${error instanceof Error ? error.message : String(error)}`)
      return false
    }
  }
  target.__dshWindowsMediumSandboxPatched = true
  return true
}

function patchKoffiExports(exported) {
  try {
    const target = normalizeKoffi(exported)
    if (target && typeof target.load === 'function') {
      if (!state.koffi) state.koffi = target
      patchKoffi(target)
    }
  } catch (error) {
    state.hookErrors.push(`koffi export hook: ${error instanceof Error ? error.message : String(error)}`)
  }
}

function installHooks() {
  if (state.hooksInstalled) return
  const Module = require('node:module')
  if (!Module.__dshWindowsMediumSandboxHooked) {
    const origLoad = Module._load
    Module._load = function dshWindowsMediumSandboxLoad(request, parent, isMain) {
      const loaded = origLoad.apply(this, arguments)
      if (isKoffiRequest(request)) patchKoffiExports(loaded)
      return loaded
    }
    Module.__dshWindowsMediumSandboxHooked = true
  }
  // koffi may already be cached before plugin activation (the host is a long-lived process).
  for (const key of Object.keys(require.cache)) {
    if (isKoffiRequest(key)) patchKoffiExports(require.cache[key].exports)
  }
  state.hooksInstalled = true
}

/**
 * Materialize the sandbox's process-wide API table, wrap its target entries, and dispose the
 * temporary SID allocations. No ACL is granted by this probe: AclWriteGrant.create only parses a SID.
 */
function patchSandboxTableSync(packageDir) {
  let mod
  const req = createRequire(path.join(packageDir, 'package.json'))
  const candidates = [SANDBOX_PACKAGE, path.join(packageDir, 'lib', 'index.js')]
  let lastError = null
  for (const candidate of candidates) {
    try {
      mod = req(candidate)
      if (mod && mod.AclWriteGrant) break
    } catch (error) {
      lastError = error
    }
  }
  if (!mod || !mod.AclWriteGrant) {
    throw new MediumSandboxCompatibilityError(
      `cannot load ${SANDBOX_PACKAGE} synchronously to patch its API table: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
      'DSH_MEDIUM_SANDBOX_TABLE_LOAD_FAILED',
    )
  }

  let grant
  try {
    grant = mod.AclWriteGrant.create('S-1-4-1-1')
    wrapApiTable(grant.api)
    assertApiTablePatched(grant.api)
  } catch (error) {
    if (error instanceof MediumSandboxCompatibilityError) throw error
    throw new MediumSandboxCompatibilityError(
      `cannot materialize or patch the sandbox API table: ${error instanceof Error ? error.message : String(error)}`,
      'DSH_MEDIUM_SANDBOX_TABLE_PATCH_FAILED',
    )
  } finally {
    if (grant) {
      try { grant.dispose() } catch (error) {
        state.hookErrors.push(`temporary grant dispose: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
  }
  state.tablePatched = true
  return true
}

/**
 * DSH imports @deepseek-ai/dsh-sandbox-windows-acl through ESM. If that import happened before
 * this plugin activated, Node gives require() a separate module instance with a separate cached API
 * table, so patching only the require() instance misses every host-side grant. Load (or reuse) the
 * ESM instance with dynamic import and patch its table as well. The host's apply is async so the
 * fiber does not become active before this second table is wrapped.
 */
async function patchSandboxTableESM(packageDir, hookState = state) {
  const entry = path.join(packageDir, 'lib', 'index.js')
  let mod
  try {
    mod = await import(pathToFileURL(entry).href)
  } catch (error) {
    throw new MediumSandboxCompatibilityError(
      `cannot load the ESM sandbox module for API-table patching: ${error instanceof Error ? error.message : String(error)}`,
      'DSH_MEDIUM_SANDBOX_ESM_LOAD_FAILED',
    )
  }
  if (!mod || !mod.AclWriteGrant) {
    throw new MediumSandboxCompatibilityError(
      `ESM sandbox module ${entry} does not export AclWriteGrant`,
      'DSH_MEDIUM_SANDBOX_ESM_LOAD_FAILED',
    )
  }
  let grant
  try {
    grant = mod.AclWriteGrant.create('S-1-4-1-1')
    wrapApiTable(grant.api, hookState)
    assertApiTablePatched(grant.api)
  } catch (error) {
    if (error instanceof MediumSandboxCompatibilityError) throw error
    throw new MediumSandboxCompatibilityError(
      `cannot patch the ESM sandbox API table: ${error instanceof Error ? error.message : String(error)}`,
      'DSH_MEDIUM_SANDBOX_ESM_TABLE_PATCH_FAILED',
    )
  } finally {
    if (grant) {
      try { grant.dispose() } catch (error) {
        hookState.hookErrors.push(`temporary ESM grant dispose: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
  }
  hookState.esmTablePatched = true
  if (hookState === state) state.tablePatched = true
  return true
}

function getKoffiFrom(packageDir) {
  const req = createRequire(path.join(packageDir, 'package.json'))
  return normalizeKoffi(req('koffi'))
}

function isRunnerProcess() {
  const argv1 = process.argv[1]
  if (typeof argv1 !== 'string' || argv1.length === 0) return false
  return /dsh-sandbox-windows-acl[/\\](?:lib|src|dist)[/\\]runner\.(?:js|cjs|mjs|ts)$/u.test(pathKey(argv1))
}

function registerTraceExit() {
  if (!state.traceFile || state.traceExitRegistered) return
  state.traceExitRegistered = true
  process.once('exit', flushTrace)
}

function flushTrace() {
  if (!state.traceFile || !state.info) return
  const record = {
    plugin: PLUGIN_ID,
    pid: process.pid,
    role: state.role,
    active: state.active,
    info: state.info,
    counters: { ...state.counters },
    lastTokenIntegrity: state.lastTokenIntegrity,
    hookErrors: [...state.hookErrors],
    timestamp: new Date().toISOString(),
  }
  try {
    fs.appendFileSync(state.traceFile, `${JSON.stringify(record)}\n`, 'utf8')
  } catch {
    // Diagnostics must never change sandbox behaviour or fail a command.
  }
}

function getState() {
  return {
    plugin: PLUGIN_ID,
    active: state.active,
    role: state.role,
    info: state.info,
    packageDir: state.packageDir,
    traceFile: state.traceFile,
    tablePatched: state.tablePatched,
    esmTablePatched: state.esmTablePatched,
    counters: { ...state.counters },
    lastTokenIntegrity: state.lastTokenIntegrity,
    hookErrors: [...state.hookErrors],
    supportedDshVersions: Object.keys(SUPPORTED_DSH),
  }
}

/**
 * Activate the forced-Medium policy. Fails before any hook can alter a call when versions, source
 * fingerprint, package loading, or a target binding shape disagree with the reviewed version.
 */
function activate(options = {}) {
  if (process.platform !== 'win32') return getState()
  if (state.active) return getState()
  const role = options.role ?? (isRunnerProcess() ? 'runner' : 'host')
  const packageDir = resolveSandboxPackage(options)
  const info = verifyCompatibility(packageDir, {
    role,
    dshPackageDir: options.dshPackageDir,
    dshVersion: options.dshVersion,
    allowInferredDshVersion: options.allowInferredDshVersion,
  })
  state.role = role
  state.packageDir = packageDir
  state.info = info
  state.counters = makeCounters()
  state.lastTokenIntegrity = null
  state.hookErrors = []
  state.tablePatched = false
  state.esmTablePatched = false
  state.syntheticLabelAcl = null
  state.mediumSid = null
  state.mediumInfo = null
  state.tokenUserBuffer = null
  state.getTokenInformation = null
  state.tokenVoidPtr = null
  if (typeof process.env[TRACE_ENV] === 'string' && process.env[TRACE_ENV]) state.traceFile = process.env[TRACE_ENV]
  registerTraceExit()

  installHooks()
  state.koffi = getKoffiFrom(packageDir)
  // Let the koffi binder hook and the API-table rewrite observe an active state during this
  // synchronous materialization. If anything throws, the catch below restores pass-through.
  state.active = true
  try {
    patchSandboxTableSync(packageDir)
  } catch (error) {
    state.active = false
    throw error
  }
  return getState()
}

function deactivate() {
  if (state.active) {
    state.active = false
    flushTrace()
  }
}

// Preload is automatically active only in the actual DSH Windows sandbox runner. Payload Node
// processes inherit NODE_OPTIONS, but their argv[1] is not the runner, so they stay pass-through.
if (isRunnerProcess() && process.platform === 'win32') {
  try {
    activate({ role: 'runner' })
  } catch (error) {
    process.stderr.write(`${PLUGIN_ID}: refusing to run with incompatible sandbox: ${error instanceof Error ? error.message : String(error)}\n`)
    throw error
  }
}

module.exports = {
  PLUGIN_ID,
  SANDBOX_PACKAGE,
  SUPPORTED_DSH,
  FINGERPRINT_FILES,
  MediumSandboxCompatibilityError,
  activate,
  deactivate,
  getState,
  isRunnerProcess,
  flushTrace,
  resolveSandboxPackage,
  findDshPackage,
  computeSourceFingerprint,
  verifyCompatibility,
  isSandboxCallerStack,
  assertBindingSignature,
  installHooks,
  patchKoffi,
  patchSandboxTableSync,
  patchSandboxTableESM,
  wrapApiTable,
  assertApiTablePatched,
  wrapTargetFunction,
  wrapSetNamedSecurityInfoW,
  wrapSetTokenInformation,
  wrapGetNamedSecurityInfoW,
  queryTokenUserSid,
  wrapCreateRestrictedToken,
  queryTokenIntegrity,
  ensureMediumLabelInfo,
  ensureSyntheticLabelAcl,
  constants: Object.freeze({
    LABEL_SECURITY_INFORMATION,
    SACL_SECURITY_INFORMATION,
    DACL_SECURITY_INFORMATION,
    SE_FILE_OBJECT,
    TOKEN_INTEGRITY_LEVEL,
    TOKEN_USER,
    SE_GROUP_INTEGRITY,
    WRITE_RESTRICTED,
    LOW_INTEGRITY_RID,
    MEDIUM_INTEGRITY_RID,
    TRACE_ENV,
    PACKAGE_DIR_ENV,
  }),
}
