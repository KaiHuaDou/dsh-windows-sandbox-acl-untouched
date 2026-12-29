'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { spawnSync } = require('node:child_process')
const { pathToFileURL } = require('node:url')

const preload = require('../preload.cjs')
const isDshRuntime = Boolean(process.versions.electron)
const skipReason = isDshRuntime ? undefined : 'requires the packaged DSH Electron runtime (ELECTRON_RUN_AS_NODE=1)'

test('actual DSH installation matches the reviewed version and source fingerprint', { skip: skipReason }, () => {
  const packageDir = preload.resolveSandboxPackage()
  const info = preload.verifyCompatibility(packageDir, { role: 'host' })
  assert.equal(info.dshVersion, '0.4.0-rc.1')
  assert.equal(info.sandboxPackageVersion, '0.4.0-rc.1')
  assert.equal(info.sourceFingerprint, preload.SUPPORTED_DSH['0.4.0-rc.1'].sourceFingerprint)
  assert.equal(info.reviewedFingerprint, info.sourceFingerprint)
})

test('one changed upstream source byte refuses compatibility', { skip: skipReason }, () => {
  const sourceDir = preload.resolveSandboxPackage()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acl-untouched-mutated-'))
  try {
    fs.copyFileSync(path.join(sourceDir, 'package.json'), path.join(dir, 'package.json'))
    for (const file of preload.FINGERPRINT_FILES) {
      const destination = path.join(dir, file)
      fs.mkdirSync(path.dirname(destination), { recursive: true })
      fs.copyFileSync(path.join(sourceDir, file), destination)
    }
    fs.appendFileSync(path.join(dir, 'src', 'acl.ts'), '\n// simulated upstream change\n')
    assert.throws(
      () => preload.verifyCompatibility(dir, { role: 'host', dshVersion: '0.4.0-rc.1' }),
      error => error.code === 'DSH_ACL_UNTOUCHED_SOURCE_MISMATCH',
    )
    assert.throws(
      () => preload.verifyCompatibility(dir, { role: 'host', dshVersion: '0.4.2' }),
      error => error.code === 'DSH_ACL_UNTOUCHED_UNSUPPORTED_DSH',
    )
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('full diagnostic proves untouched workspace permissions and usable writes', { skip: skipReason }, () => {
  const diagnostic = path.join(__dirname, '..', 'diagnose.cjs')
  const child = spawnSync(process.execPath, [diagnostic, '--full', '--json'], {
    encoding: 'utf8',
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
    timeout: 120_000,
    maxBuffer: 4 * 1024 * 1024,
  })
  assert.equal(child.error, undefined)
  assert.equal(child.status, 0, `diagnostic failed: ${child.stderr}`)
  const result = JSON.parse(child.stdout)
  assert.equal(result.ok, true)
  assert.equal(result.full, true)
  assert.ok(result.checks.length >= 17)
  assert.deepEqual(result.checks.filter(check => !check.ok), [])
  assert.equal(result.compatibility.info.dshVersion, '0.4.0-rc.1')
  assert.equal(result.host.counters.aclWritesBlocked, 2)
  assert.equal(result.host.counters.setNamedSecurityInfoWCalls, 2)
  assert.equal(result.host.esmTablePatched, true)
  assert.deepEqual(result.workspace.aclUnchanged, { hostGrant: true, workspaceWrite: true, readOnly: true })
  assert.deepEqual(result.workspace.seedAclUnchanged, { hostGrant: true, workspaceWrite: true, readOnly: true })
  assert.equal(result.workspace.noLowLabelAfterHost, true)
  assert.equal(result.workspace.noLowLabelAfterWorkspaceWrite, true)
  assert.equal(result.workspace.noLowLabelAfterReadOnly, true)
  assert.deepEqual(result.workspace.labelsAfterHostGrant, [])
  assert.deepEqual(result.workspace.labelsAfterWorkspaceWrite, [])
  assert.deepEqual(result.workspace.labelsAfterReadOnly, [])

  for (const mode of ['workspace-write', 'read-only']) {
    const run = result.runners[mode]
    assert.equal(run.status, 0)
    assert.equal(run.stderr, '')
    assert.equal(run.traceFound, true)
    assert.deepEqual(run.tokenIntegrity, { sddl: 'S-1-16-8192', rid: 8192, label: 'Medium' })
    assert.equal(run.hookCounters.tokenIntegrityRequests, 1)
    assert.equal(run.hookCounters.tokenIntegrityMediumApplied, 1)
    assert.equal(run.hookErrors.length, 0)
    assert.equal(run.payload.checks.outsideWorldWrite.ok, true)
  }
  assert.equal(result.runners['workspace-write'].payload.checks.outsideNormalWrite.ok, true)
  assert.equal(result.runners['read-only'].payload.checks.outsideNormalWrite.ok, false)
  assert.equal(result.runners['workspace-write'].payload.checks.workspaceWrite.ok, true)
  assert.equal(result.runners['read-only'].payload.checks.workspaceWrite.ok, false)
  assert.equal(result.runners['workspace-write'].hookCounters.aclWritesBlocked, 3)
  assert.equal(result.runners['workspace-write'].hookCounters.workspaceUserSidAdded, 1)
  assert.equal(result.runners['read-only'].hookCounters.aclWritesBlocked, 0)
  assert.equal(result.runners['read-only'].hookCounters.workspaceUserSidAdded, 0)
  assert.equal(result.security.knownGapObserved, true)
  assert.equal(result.cleanup.kept, false)
  assert.equal(result.cleanup.error, null)
})

test('host entry activates, injects NODE_OPTIONS, and rolls back cleanly', { skip: skipReason }, async () => {
  assert.ok(process.env.DSH_INSTALL_DIR, 'DSH_INSTALL_DIR is required for the host entry check')
  const beforeNodeOptions = process.env.NODE_OPTIONS
  const cleanups = []
  const messages = []
  const ctx = {
    logger: { info: message => messages.push(message), warn: message => messages.push(message) },
    effect(execute) {
      const cleanup = execute()
      cleanups.push(cleanup)
      return cleanup
    },
  }
  try {
    const host = await import(pathToFileURL(path.join(__dirname, '..', 'index.js')).href)
    assert.equal(host.name, 'dsh-windows-sandbox-acl-untouched')
    await host.apply(ctx)
    assert.equal(preload.getState().active, true)
    assert.equal(preload.getState().tablePatched, true)
    assert.equal(preload.getState().esmTablePatched, true)
    assert.match(process.env.NODE_OPTIONS ?? '', /--require=.*dsh-windows-sandbox-acl-untouched.*preload-.*\.cjs/u)
    assert.ok(messages.some(message => message.includes('active')))
    assert.ok(messages.some(message => message.includes('workspace permissions are never modified')))
    assert.ok(messages.some(message => message.includes('workspace-write can write anything')))
  } finally {
    for (const cleanup of cleanups) {
      if (typeof cleanup === 'function') cleanup()
    }
    if (beforeNodeOptions === undefined) delete process.env.NODE_OPTIONS
    else process.env.NODE_OPTIONS = beforeNodeOptions
  }
  assert.equal(preload.getState().active, false)
  assert.equal(process.env.NODE_OPTIONS, beforeNodeOptions)
})
