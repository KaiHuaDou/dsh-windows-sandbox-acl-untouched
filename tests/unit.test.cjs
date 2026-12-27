'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const preload = require('../preload.cjs')
const { MediumSandboxCompatibilityError } = preload

function makeHookState(extra = {}) {
  return {
    active: true,
    counters: { ...preload.getState().counters },
    koffi: null,
    traceFile: null,
    lastTokenIntegrity: null,
    hookErrors: [],
    ...extra,
  }
}

function mediumKoffi() {
  const sid = { kind: 'sid', bytes: null }
  const koffi = {
    alloc(type, count) {
      assert.equal(type, 'uint8')
      assert.equal(count, 12)
      return sid
    },
    array(type, count) {
      return { type, count }
    },
    encode(pointer, type, bytes) {
      assert.equal(pointer, sid)
      assert.deepEqual(type, { type: 'uint8', count: 12 })
      pointer.bytes = Buffer.from(bytes)
    },
    address(pointer) {
      assert.equal(pointer, sid)
      return 0x1122334455667788n
    },
    pointer(type) {
      return `ptr:${type}`
    },
  }
  return { koffi, sid }
}

test('sandbox caller scoping accepts packaged and source frames only', () => {
  assert.equal(preload.isSandboxCallerStack('at bind (D:\\app\\node_modules\\@deepseek-ai\\dsh-sandbox-windows-acl\\lib\\types-X.js:1:1)'), true)
  assert.equal(preload.isSandboxCallerStack('at bind (file:///app/node_modules/@deepseek-ai/dsh-sandbox-windows-acl/src/ffi.ts:10:2)'), true)
  assert.equal(preload.isSandboxCallerStack('at bind (D:\\app\\node_modules\\@deepseek-ai\\dsh-win32-process\\lib\\index.js:1:1)'), false)
  assert.equal(preload.isSandboxCallerStack('at load (D:\\app\\dsh-sandbox-windows-acl\\custom\\file.js:1:1)'), false)
})

test('binding signatures fail closed when a target shape changes', () => {
  const p = { kind: 'pointer' }
  assert.equal(preload.assertBindingSignature('SetNamedSecurityInfoW', '__stdcall', 'uint32', ['str16', 'int', 'uint32', p, p, p, p]), true)
  assert.equal(preload.assertBindingSignature('SetTokenInformation', '__stdcall', 'int', [p, 'int', p, 'uint32']), true)
  assert.equal(preload.assertBindingSignature('GetNamedSecurityInfoW', '__stdcall', 'uint32', ['str16', 'int', 'uint32', p, p, p, p, p]), true)

  for (const args of [
    ['SetNamedSecurityInfoW', '__stdcall', 'int', ['str16', 'int', 'uint32', p, p, p, p]],
    ['SetNamedSecurityInfoW', '__stdcall', 'uint32', ['str16', 'int', 'uint32', p, p, p]],
    ['SetTokenInformation', '__cdecl', 'int', [p, 'int', p, 'uint32']],
    ['SetTokenInformation', '__stdcall', 'int', [p, 'int32', p, 'uint32']],
    ['GetNamedSecurityInfoW', '__stdcall', 'uint64', ['str16', 'int', 'uint32', p, p, p, p, p]],
  ]) {
    assert.throws(
      () => preload.assertBindingSignature(...args),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_ABI_MISMATCH',
    )
  }
})

test('SetNamedSecurityInfoW always strips LABEL and keeps the DACL in one call', () => {
  const state = makeHookState()
  const calls = []
  const dacl = { kind: 'dacl' }
  const fakeLabelAcl = { kind: 'label-acl' }
  const orig = (...args) => {
    calls.push(args)
    return 0
  }
  const wrapped = preload.wrapSetNamedSecurityInfoW(orig, state)
  assert.equal(wrapped('C:\\workspace', 1, 0x14, null, null, dacl, fakeLabelAcl), 0)
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], ['C:\\workspace', 1, 0x04, null, null, dacl, null])
  assert.notEqual(calls[0][2] & 0x10, 0x10)
  assert.equal(calls[0][2] & 0x04, 0x04)
  assert.equal(calls[0][5], dacl)
  assert.equal(calls[0][6], null)
  assert.equal(state.counters.setNamedSecurityInfoWCalls, 1)
  assert.equal(state.counters.labelWritesStripped, 1)
  assert.equal(state.counters.daclOnlyWritesPassed, 0)
})

test('SetNamedSecurityInfoW does not retry a failed DACL apply and forwards DACL-only calls', () => {
  const state = makeHookState()
  const calls = []
  const orig = (...args) => {
    calls.push(args)
    return 5
  }
  const wrapped = preload.wrapSetNamedSecurityInfoW(orig, state)
  assert.equal(wrapped('C:\\workspace', 1, 0x14, null, null, null, null), 5)
  assert.equal(calls.length, 1)
  assert.equal(calls[0][2], 0x04)
  assert.equal(wrapped('C:\\workspace', 1, 0x04, null, null, null, null), 5)
  assert.equal(calls.length, 2)
  assert.deepEqual(calls[1], ['C:\\workspace', 1, 0x04, null, null, null, null])
  assert.equal(state.counters.labelWritesStripped, 1)
  assert.equal(state.counters.daclOnlyWritesPassed, 1)
})

test('SetNamedSecurityInfoW rejects unexpected SACL or non-DACL label requests', () => {
  const state = makeHookState()
  const wrapped = preload.wrapSetNamedSecurityInfoW(() => 0, state)
  for (const flags of [0x18, 0x10, 0x1c]) {
    assert.throws(
      () => wrapped('C:\\workspace', 1, flags, null, null, null, null),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_UNEXPECTED_SECURITY_FLAGS',
    )
  }
  assert.equal(state.counters.setNamedSecurityInfoWCalls, 3)
})

test('SetNamedSecurityInfoW is pass-through when inactive and is not double-wrapped', () => {
  const state = makeHookState({ active: false })
  const calls = []
  const orig = (...args) => { calls.push(args); return 0 }
  const wrapped = preload.wrapSetNamedSecurityInfoW(orig, state)
  assert.equal(preload.wrapSetNamedSecurityInfoW(wrapped, state), wrapped)
  const label = { kind: 'label-acl' }
  assert.equal(wrapped('C:\\workspace', 1, 0x14, null, null, null, label), 0)
  assert.equal(calls[0][2], 0x14)
  assert.equal(calls[0][6], label)
})

test('SetTokenInformation replaces only TokenIntegrityLevel with an explicit Medium SID', () => {
  const { koffi, sid } = mediumKoffi()
  const state = makeHookState({ koffi })
  const calls = []
  const lowInfo = Buffer.from([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0])
  const orig = (...args) => {
    calls.push(args)
    return args[1] === 25 ? 1 : 1
  }
  const wrapped = preload.wrapSetTokenInformation(orig, state)
  const defaultDaclInfo = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8])

  assert.equal(wrapped({ token: 1 }, 6, defaultDaclInfo, defaultDaclInfo.length), 1)
  assert.equal(calls[0][2], defaultDaclInfo)
  assert.equal(calls[0][3], defaultDaclInfo.length)

  assert.equal(wrapped({ token: 2 }, 25, lowInfo, lowInfo.length), 1)
  const [, cls, info, length] = calls[1]
  assert.equal(cls, 25)
  assert.equal(length, 28)
  assert.equal(info.length, 28)
  assert.equal(info, state.mediumInfo)
  assert.equal(info.readBigUInt64LE(0), 0x1122334455667788n)
  assert.equal(info.readUInt32LE(8), 0x20)
  assert.deepEqual([...sid.bytes], [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0])
  assert.equal(lowInfo.readUInt32LE(8), 1, 'the upstream Low info buffer must not be mutated')
  assert.equal(state.counters.setTokenInformationCalls, 2)
  assert.equal(state.counters.otherSetTokenInformationCalls, 1)
  assert.equal(state.counters.tokenIntegrityRequests, 1)
  assert.equal(state.counters.tokenIntegrityMediumApplied, 1)
  assert.equal(state.lastTokenIntegrity, null, 'no query is made unless diagnostics tracing is enabled')
})

test('SetTokenInformation passes through inactive calls and preserves failures', () => {
  const { koffi } = mediumKoffi()
  const state = makeHookState({ koffi, active: false })
  const original = Buffer.from([1, 2, 3, 4])
  let mediumResult = 0
  const orig = (...args) => (args[2] === original ? 0 : mediumResult)
  const wrapped = preload.wrapSetTokenInformation(orig, state)
  assert.equal(wrapped({}, 25, original, original.length), 0)
  assert.equal(state.counters.tokenIntegrityRequests, 0)

  state.active = true
  assert.equal(wrapped({}, 25, original, original.length), 0)
  assert.equal(state.counters.tokenIntegrityMediumApplied, 0)
  assert.equal(state.counters.tokenIntegrityRequests, 1)
  mediumResult = 1
  assert.equal(wrapped({}, 25, original, original.length), 1)
  assert.equal(state.counters.tokenIntegrityMediumApplied, 1)
})

test('GetNamedSecurityInfoW strips LABEL on the DACL read and injects an exact synthetic Low label ACL', () => {
  const fakeLabel = { kind: 'fake-label-acl', bytes: null }
  const saclSlot = { kind: 'sacl-slot' }
  const koffi = {
    alloc(type, count) {
      assert.equal(type, 'uint8')
      assert.equal(count, 28)
      return fakeLabel
    },
    array(type, count) {
      return { type, count }
    },
    encode(pointer, type, value) {
      if (pointer === saclSlot) {
        assert.equal(type, 'ptr:void')
        assert.equal(value, fakeLabel)
        return
      }
      assert.equal(pointer, fakeLabel)
      fakeLabel.bytes = Buffer.from(value)
    },
    pointer(type) {
      return `ptr:${type}`
    },
    address(pointer) {
      return pointer === fakeLabel ? 0x1000n : 0n
    },
  }
  const state = makeHookState({ koffi })
  const calls = []
  const dacl = { kind: 'real-dacl' }
  const orig = (...args) => {
    calls.push(args)
    return 0
  }
  const wrapped = preload.wrapGetNamedSecurityInfoW(orig, state)
  assert.equal(wrapped('C:\\workspace', 1, 0x14, null, null, dacl, saclSlot, { kind: 'sd' }), 0)
  assert.equal(calls.length, 1)
  assert.equal(calls[0][2], 0x04)
  assert.equal(calls[0][5], dacl)
  assert.equal(calls[0][6], saclSlot)
  assert.equal(state.counters.getNamedSecurityInfoWCalls, 1)
  assert.equal(state.counters.labelQueriesSynthesized, 1)

  const bytes = fakeLabel.bytes
  assert.equal(bytes.length, 28)
  assert.equal(bytes.readUInt8(0), 2)
  assert.equal(bytes.readUInt16LE(2), 28)
  assert.equal(bytes.readUInt16LE(4), 1)
  assert.equal(bytes.readUInt8(8), 0x11)
  assert.equal(bytes.readUInt8(9), 0x03)
  assert.equal(bytes.readUInt16LE(10), 20)
  assert.equal(bytes.readUInt32LE(12), 0x01)
  assert.equal(bytes.readUInt8(16), 1)
  assert.equal(bytes.readUInt8(17), 1)
  assert.deepEqual([...bytes.subarray(18, 24)], [0, 0, 0, 0, 0, 16])
  assert.equal(bytes.readUInt32LE(24), 4096)
})

test('GetNamedSecurityInfoW forwards label-only and query-error paths untouched', () => {
  const fakeLabel = { kind: 'fake-label-acl', bytes: null }
  const koffi = {
    alloc() { return fakeLabel },
    array(type, count) { return { type, count } },
    encode(pointer, type, value) { if (pointer === fakeLabel) fakeLabel.bytes = Buffer.from(value) },
    pointer(type) { return `ptr:${type}` },
    address(pointer) { return pointer === fakeLabel ? 0x1000n : 0n },
  }
  const state = makeHookState({ koffi })
  const calls = []
  const orig = (...args) => { calls.push(args); return args[2] === 0x04 ? 5 : 0 }
  const wrapped = preload.wrapGetNamedSecurityInfoW(orig, state)
  const slot = { kind: 'slot' }
  assert.equal(wrapped('C:\\workspace', 1, 0x14, null, null, null, slot, null), 5)
  assert.equal(state.counters.labelQueriesSynthesized, 0)
  // Label-only query is not DSH's idempotency shape and is intentionally not synthesized.
  assert.equal(wrapped('C:\\workspace', 1, 0x10, null, null, null, slot, null), 0)
  assert.equal(calls[1][2], 0x10)
  assert.equal(calls[1][6], slot)
  assert.equal(state.counters.labelQueriesSynthesized, 0)
})

test('temporary package resolution, fingerprinting and compatibility failures are deterministic', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'medium-sandbox-unit-'))
  try {
    fs.mkdirSync(path.join(dir, 'src'))
    for (const file of preload.FINGERPRINT_FILES) fs.writeFileSync(path.join(dir, file), `fixture:${file}`)
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: preload.SANDBOX_PACKAGE, version: '0.4.0-rc.1' }))
    assert.equal(preload.resolveSandboxPackage({ packageDir: dir }), dir)
    const first = preload.computeSourceFingerprint(dir)
    const second = preload.computeSourceFingerprint(dir)
    assert.equal(first, second)
    assert.throws(
      () => preload.verifyCompatibility(dir, { role: 'runner', dshVersion: '0.4.0-rc.1' }),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_SOURCE_MISMATCH',
    )
    assert.throws(
      () => preload.verifyCompatibility(dir, { role: 'host', dshVersion: '0.4.2' }),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_UNSUPPORTED_DSH',
    )
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: preload.SANDBOX_PACKAGE, version: '0.4.0' }))
    assert.throws(
      () => preload.verifyCompatibility(dir, { role: 'host', dshVersion: '0.4.0-rc.1' }),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_UNSUPPORTED_SANDBOX_VERSION',
    )
    fs.rmSync(path.join(dir, 'src', 'acl.ts'))
    assert.throws(
      () => preload.computeSourceFingerprint(dir),
      error => error instanceof MediumSandboxCompatibilityError && error.code === 'DSH_MEDIUM_SANDBOX_SOURCE_MISSING',
    )
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
