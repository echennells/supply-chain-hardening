// What npm itself reads from a config file: for each file, @npmcli/config's own
// Config.load() (ini.parse, then #loadObject: env replacement of keys and
// parseField of values), run from the npm tree given, with the file as the
// userconfig and an empty globalconfig. Prints, per file and per environment,
// the user layer's own value of each of the block's keys, as JSON text
// ("undefined" for a key set to undefined), and the load error if any.
//
//   node resolve.js <npm root> <files.json> <out.json>
//
// files.json: [{"id": "...", "b64": "..."}]. Two environments per file: no
// variables at all, and every name the file references as ${NAME} set to "".
'use strict'
const path = require('path')
const fs = require('fs')
const os = require('os')

// Fixed clock (matches tests/v2golden/generate.py EPOCH0: 2026-12-03T12:34:56Z)
// so npm's flat.before derived from min-release-age is deterministic and
// resolve.json.gz regenerates byte-identically.
Date.now = () => 1796301296000

const root = process.argv[2]
const Config = require(path.join(root, 'node_modules/@npmcli/config'))
const defs = require(path.join(root, 'node_modules/@npmcli/config/lib/definitions'))
const KEYS = ['ignore-scripts', 'audit', 'save-exact', 'fund', 'update-notifier', 'min-release-age', 'allow-git']
const FLAT = ['before', 'ignoreExtension', 'minReleaseAgeExclude']
const files = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'))
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npmini-'))
const empty = path.join(dir, 'empty')
fs.writeFileSync(empty, '')
const rc = path.join(dir, 'npmrc')

const show = v => {
  if (v === undefined) return 'undefined'
  if (v instanceof Date && Number.isNaN(v.getTime())) return 'InvalidDate'
  return JSON.stringify(v)
}

async function resolve (env) {
  const c = new Config({
    npmPath: root,
    definitions: defs.definitions,
    shorthands: defs.shorthands,
    flatten: defs.flatten,
    nerfDarts: defs.nerfDarts,
    env,
    argv: [process.execPath, path.join(root, 'bin/npm-cli.js'), '--userconfig', rc, '--globalconfig', empty],
    cwd: dir,
    excludeNpmCwd: true,
    warn: false,
  })
  let error = ''
  try {
    await c.load()
  } catch (e) {
    error = String(e && e.message ? e.message : e).slice(0, 200)
  }
  const user = c.data.get('user')
  const vals = {}
  for (const k of KEYS) {
    if (user && Object.prototype.hasOwnProperty.call(user.data, k)) vals[k] = show(user.data[k])
  }
  const flat = {}
  let flatError = ''
  if (!error) {
    try {
      const fl = c.flat
      if (fl) {
        for (const k of FLAT) {
          if (Object.prototype.hasOwnProperty.call(fl, k)) flat[k] = show(fl[k])
        }
      }
    } catch (e) {
      flatError = String(e && e.message ? e.message : e).slice(0, 200)
    }
  }
  if (user && user.loadError) error = error || ('load: ' + String(user.loadError.code || user.loadError))
  return flatError ? { vals, flat, flatError, error } : { vals, flat, error }
}

;(async () => {
  const out = { npm: require(path.join(root, 'package.json')).version,
    ini: require(path.join(root, 'node_modules/ini/package.json')).version,
    config: require(path.join(root, 'node_modules/@npmcli/config/package.json')).version,
    results: [] }
  // a quiet process: @npmcli/config logs through process 'log' events
  process.removeAllListeners('log')
  for (const f of files) {
    const data = Buffer.from(f.b64, 'base64')
    fs.writeFileSync(rc, data)
    const text = data.toString('utf8')
    const names = new Set()
    for (const m of text.matchAll(/\$\{([^${}]+)\}/g)) {
      const raw = m[1]
      names.add(raw)
      if (raw.length > 1 && raw.endsWith('?') && !raw.slice(0, -1).includes('?')) {
        names.add(raw.slice(0, -1))
      }
    }
    const envA = { HOME: dir }
    const r = { id: f.id, a: await resolve(envA) }
    if (names.size) {
      const envB = { HOME: dir }
      for (const n of names) envB[n] = ''
      r.b = await resolve(envB)
    }
    out.results.push(r)
  }
  fs.writeFileSync(process.argv[4], JSON.stringify(out))
  console.log(`npm ${out.npm} (ini ${out.ini}, @npmcli/config ${out.config}): ${out.results.length} files`)
})()
