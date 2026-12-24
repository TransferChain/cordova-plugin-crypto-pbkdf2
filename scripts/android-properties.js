const fs = require('node:fs'),
  path = require('node:path')

// BC has no Android support-library references. Jetifier cannot parse its
// Java 25 multi-release entries; preserve the jar and skip only that artifact.
module.exports = (context) => {
  const platforms =
    context.opts.cordova?.platforms || context.opts.platforms || []

  if (!platforms.includes('android')) return

  const file = path.join(
    context.opts.projectRoot,
    'platforms/android/gradle.properties'
  )

  if (!fs.existsSync(file)) return

  const source = fs.readFileSync(file, 'utf8'),
    pattern =
      /^[ \t]*android\.jetifier\.ignorelist(?:[ \t]*[=:][ \t]*|[ \t]+)([^\r\n]*)$/m,
    current = source.match(pattern),
    values = current
      ? current[1]
          .split(',')
          .map((value) => value.trim())
          .filter(Boolean)
      : []

  if (current && current[1].trimEnd().endsWith('\\')) {
    throw new Error(
      'Flatten the continued android.jetifier.ignorelist property before preparing Android.'
    )
  }

  if (values.includes('bcprov-jdk18on')) return

  values.push('bcprov-jdk18on')
  const entry = 'android.jetifier.ignorelist=' + values.join(',')

  fs.writeFileSync(
    file,
    current ? source.replace(pattern, entry) : source + '\n' + entry + '\n'
  )
}
