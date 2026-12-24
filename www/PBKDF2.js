const exec = require('cordova/exec')

function invalid(message) {
  return { name: 'ArgumentError', code: 'INVALID_ARGUMENT', message }
}

function bytes(value, name, min, max) {
  const view =
    value instanceof Uint8Array
      ? value
      : value instanceof ArrayBuffer
        ? new Uint8Array(value)
        : null

  if (
    !view ||
    !(view.buffer instanceof ArrayBuffer) ||
    view.length < min ||
    view.length > max
  )
    throw invalid(`${name} must be binary data within the byte limits.`)

  return new Uint8Array(view)
}

function integer(value, name, max) {
  if (!Number.isInteger(value) || value < 1 || value > max)
    throw invalid(`${name} is outside the supported integer range.`)

  return value
}

function passwordText(value) {
  if (typeof value !== 'string' || value.length > 1024)
    throw invalid(
      'password must be valid Unicode of at most 1024 UTF-16 units.'
    )

  for (const character of value) {
    const code = character.codePointAt(0)

    if (code >= 0xd800 && code <= 0xdfff)
      throw invalid('password must contain valid Unicode scalar values.')
  }

  return value
}

// Each invocation owns snapshots until the native callback settles. Inputs and
// returned bytes belong to the caller; arbitrary bytes never pass through text.
async function derive(options, binary) {
  if (!options || typeof options !== 'object' || Array.isArray(options))
    throw invalid('Expected an options object.')

  const iterations = integer(options.iterations, 'iterations', 2000000),
    keyLength = integer(options.keyLength, 'keyLength', 1024),
    hash = typeof options.hash === 'undefined' ? 'SHA256' : options.hash

  if (hash !== 'SHA256' && hash !== 'SHA512')
    throw invalid('hash must be SHA256 or SHA512.')

  const metadata = { iterations, keyLength, hash }

  let salt, password

  try {
    // Only the raw byte contract has callers that derive without a salt.
    salt = bytes(options.salt, 'salt', binary ? 0 : 1, 1024)
    if (binary) password = bytes(options.password, 'password', 0, 4096)
    else metadata.password = passwordText(options.password)

    return await new Promise((resolve, reject) => {
      exec(
        (data) => {
          if (!(data instanceof ArrayBuffer) || data.byteLength !== keyLength) {
            if (data instanceof ArrayBuffer) new Uint8Array(data).fill(0)

            reject({
              name: 'OperationError',
              code: 'INVALID_RESULT',
              message: 'Invalid native PBKDF2 output.'
            })
            return
          }

          resolve(new Uint8Array(data))
        },
        reject,
        'PBKDF2',
        binary ? 'deriveBytes' : 'derive',
        binary
          ? [metadata, salt.buffer, password.buffer]
          : [metadata, salt.buffer]
      )
    })
  } finally {
    salt?.fill(0)
    password?.fill(0)
    metadata.password = undefined
  }
}

module.exports = {
  derive: (options) => derive(options, false),
  deriveBytes: (options) => derive(options, true)
}
