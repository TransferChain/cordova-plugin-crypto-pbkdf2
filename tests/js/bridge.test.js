import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it as test } from 'mocha'
import vm from 'node:vm'

function bridge(_slug, name, exec) {
  const filename = new URL(`../../www/${name}.js`, import.meta.url),
    module = { exports: {} }

  vm.runInNewContext(readFileSync(filename, 'utf8'), {
    module,
    ArrayBuffer,
    Uint8Array,
    require(id) {
      assert.equal(id, 'cordova/exec')
      return exec
    }
  })
  return module.exports
}

const invalid = { name: 'ArgumentError', code: 'INVALID_ARGUMENT' }

for (const [slug, name] of [['pbkdf2', 'PBKDF2']]) {
  test(`${name} forwards numeric parameters and salt through the binary bridge`, async () => {
    const salt = new Uint8Array(16),
      options = {
        password: 'şifre🔑',
        salt,
        iterations: 1000,
        hash: 'SHA256',
        variant: 'argon2id',
        time: 2,
        memoryCost: 65536,
        parallelization: 1,
        keyLength: 32
      },
      plugin = bridge(slug, name, (success, _reject, service, action, args) => {
        assert.equal(service, name)
        assert.equal(action, 'derive')
        assert.equal(args.length, 2)
        assert.equal(args[0].keyLength, 32)
        assert.equal(typeof args[0].keyLength, 'number')
        assert.equal(args[0].password, options.password)
        assert.equal('salt' in args[0], false)
        assert.notEqual(args[1], salt.buffer)
        assert.deepEqual(new Uint8Array(args[1]), salt)
        if (slug === 'pbkdf2') assert.equal(args[0].iterations, 1000)
        else {
          assert.equal(args[0].time, 2)
          assert.equal(args[0].memoryCost, 65536)
          assert.equal(args[0].parallelization, 1)
          assert.equal(args[0].variant, 'argon2id')
        }

        success(new ArrayBuffer(32))
      }),
      result = await plugin.derive(options)

    assert.ok(result instanceof Uint8Array)
    assert.equal(result.byteLength, 32)
  })

  test(`${name} rejects malformed password and binary inputs before calling native`, async () => {
    const plugin = bridge(slug, name, () =>
      assert.fail('Unexpected native call')
    )

    for (const options of [
      null,
      [],
      {},
      { password: 'p', salt: 'c2FsdA==' },
      { password: '\ud800', salt: new Uint8Array(16) },
      { password: 'p'.repeat(1025), salt: new Uint8Array(16) }
    ]) {
      await assert.rejects(plugin.derive(options), invalid)
    }
  })
}

const synthetic = (changes) => ({
  password: new Uint8Array([1, 2, 3]),
  salt: new Uint8Array([4, 5]),
  iterations: 1000,
  keyLength: 32,
  ...changes
})

test('PBKDF2 deriveBytes sends exact binary ranges and wipes its copies', async () => {
  const backing = new Uint8Array([9, 1, 2, 3, 9]),
    password = backing.subarray(1, 4)

  let sent

  const plugin = bridge(
      'pbkdf2',
      'PBKDF2',
      (success, _reject, _service, action, args) => {
        assert.equal(action, 'deriveBytes')
        assert.equal(args[0].password, undefined)
        assert.equal(args[0].hash, 'SHA256')
        assert.deepEqual([...new Uint8Array(args[1])], [4, 5])
        assert.deepEqual([...new Uint8Array(args[2])], [1, 2, 3])
        sent = args
        success(new ArrayBuffer(32))
      }
    ),
    result = await plugin.deriveBytes(synthetic({ password }))

  assert.equal(result.byteLength, 32)
  assert.ok(new Uint8Array(sent[1]).every((value) => value === 0))
  assert.ok(new Uint8Array(sent[2]).every((value) => value === 0))
  assert.deepEqual([...backing], [9, 1, 2, 3, 9])
})

test('PBKDF2 wipes its copies after a native failure and does not retry', async () => {
  const error = { name: 'OperationError', code: 'OPERATION_FAILED' }

  let sent,
    calls = 0

  const plugin = bridge(
    'pbkdf2',
    'PBKDF2',
    (_success, reject, _service, _action, args) => {
      calls++
      sent = args
      reject(error)
    }
  )

  await assert.rejects(plugin.deriveBytes(synthetic()), (actual) => {
    assert.equal(actual, error)
    return true
  })
  assert.equal(calls, 1)
  assert.ok(new Uint8Array(sent[1]).every((value) => value === 0))
  assert.ok(new Uint8Array(sent[2]).every((value) => value === 0))
})

test('PBKDF2 rejects native output of a wrong type or length', async () => {
  const short = new Uint8Array(31).fill(7)

  for (const output of [null, 'text', new Uint8Array(32), short.buffer]) {
    const plugin = bridge('pbkdf2', 'PBKDF2', (success) => success(output))

    await assert.rejects(plugin.deriveBytes(synthetic()), {
      code: 'INVALID_RESULT'
    })
  }

  assert.ok(short.every((value) => value === 0))
})

test('PBKDF2 checks cost, length, hash and byte limits before native', async () => {
  const plugin = bridge('pbkdf2', 'PBKDF2', () =>
    assert.fail('Unexpected native call')
  )

  for (const changes of [
    { iterations: 0 },
    { iterations: 1.5 },
    { iterations: 2000001 },
    { keyLength: 0 },
    { keyLength: 1025 },
    { hash: 'SHA1' },
    { hash: null },
    { salt: new Uint8Array(1025) },
    { password: new Uint8Array(4097) },
    { password: 'text' },
    { password: new Uint8Array(new SharedArrayBuffer(4)) }
  ])
    await assert.rejects(plugin.deriveBytes(synthetic(changes)), invalid)
})

test('PBKDF2 accepts an empty salt only in deriveBytes', async () => {
  const salt = new Uint8Array(0),
    actions = [],
    plugin = bridge(
      'pbkdf2',
      'PBKDF2',
      (success, _reject, _service, action, args) => {
        actions.push(action)
        assert.equal(args[1].byteLength, 0)
        success(new ArrayBuffer(32))
      }
    )

  await assert.rejects(
    plugin.derive(synthetic({ password: 'synthetic', salt })),
    invalid
  )
  assert.deepEqual(actions, [])

  assert.equal((await plugin.deriveBytes(synthetic({ salt }))).byteLength, 32)
  assert.deepEqual(actions, ['deriveBytes'])
})
