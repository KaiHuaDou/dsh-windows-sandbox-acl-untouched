import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'dsh-windows-sandbox-acl-untouched'

const PRELOAD_SOURCE = fileURLToPath(new URL('./preload.cjs', import.meta.url))
const require = createRequire(import.meta.url)
const preload = require('./preload.cjs')

function dshPackageDir() {
  const installDir = process.env.DSH_INSTALL_DIR
  if (typeof installDir !== 'string' || installDir.length === 0) return undefined
  try {
    return resolve(installDir)
  } catch {
    return undefined
  }
}

/**
 * Copy the preload to a stable, whitespace-free path. NODE_OPTIONS splits on whitespace, and the
 * original plugin path may live under a profile or workspace containing spaces.
 */
function runnerPreloadPath() {
  const source = readFileSync(PRELOAD_SOURCE)
  const digest = createHash('sha256').update(source).digest('hex').slice(0, 16)
  const dir = join(tmpdir(), 'dsh-windows-sandbox-acl-untouched')
  mkdirSync(dir, { recursive: true })
  const destination = join(dir, `preload-${digest}.cjs`)
  if (!existsSync(destination) || !readFileSync(destination).equals(source)) {
    copyFileSync(PRELOAD_SOURCE, destination)
  }
  if (/\s/.test(destination)) {
    throw new Error(`dsh-windows-sandbox-acl-untouched: preload path contains whitespace and cannot be passed through NODE_OPTIONS: ${destination}`)
  }
  return destination
}

function nodeOptionsTokens() {
  return (process.env.NODE_OPTIONS ?? '').split(/\s+/).filter(Boolean)
}

function ensureNodeOptions(preloadPath) {
  const arg = `--require=${preloadPath}`
  const tokens = nodeOptionsTokens()
  if (!tokens.includes(arg)) tokens.push(arg)
  process.env.NODE_OPTIONS = tokens.join(' ')
  return arg
}

function removeNodeOptions(arg) {
  if (!arg) return
  const tokens = nodeOptionsTokens()
  const next = tokens.filter(token => token !== arg)
  const value = next.join(' ')
  if (value) process.env.NODE_OPTIONS = value
  else delete process.env.NODE_OPTIONS
}

/**
 * When DSH is not active under Windows there is no ACL sandbox to convert.
 */
export async function apply(ctx) {
  if (process.platform !== 'win32') return

  let nodeOptionArg
  let installed = false
  try {
    const state = preload.activate({
      role: 'host',
      dshPackageDir: dshPackageDir(),
      // The host has DSH_INSTALL_DIR. Refuse activation when the running DSH version cannot be
      // established instead of patching a possibly different installation.
      allowInferredDshVersion: false,
    })
    installed = true
    // DSH imports the sandbox backend as ESM. Patching only the require() instance misses the
    // host-side API table when that ESM import happened earlier, so wrap both instances before
    // reporting the plugin active.
    await preload.patchSandboxTableESM(state.packageDir)
    const preloadPath = runnerPreloadPath()
    nodeOptionArg = ensureNodeOptions(preloadPath)
    const activeState = preload.getState()

    const message = `active — workspace permissions are never modified; sandbox tokens are explicitly Medium; workspace-write uses the caller's existing DACL; DLL/API table hooks ready for DSH ${activeState.info.dshVersion}`
    if (typeof ctx.logger?.info === 'function') ctx.logger.info(message)
    else console.log(`[${name}] ${message}`)

    const warning = 'workspace permissions are left untouched. workspace-write can write anything the signed-in user '
      + 'can write, including outside the workspace; read-only lost the Low mandatory-integrity layer, so objects '
      + 'whose DACL grants Everyone write are also writable. This is a compatibility mode, not equivalent isolation to stock DSH.'
    if (typeof ctx.logger?.warn === 'function') ctx.logger.warn(warning)
    else console.warn(`[${name}] ${warning}`)

    ctx.effect(() => () => {
      // Existing in-flight runners keep their own preload until exit. New commands see the stock
      // policy again because every installed wrapper checks active state before altering a call.
      removeNodeOptions(nodeOptionArg)
      preload.deactivate()
    })
  } catch (error) {
    removeNodeOptions(nodeOptionArg)
    if (installed) preload.deactivate()
    throw error
  }
}
