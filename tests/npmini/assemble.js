// Assembles internal/npmrc/testdata/npm/resolve.json.gz from mkcorpus's
// corpus.json and resolve.js's output for each npm.
//   node assemble.js <corpus.json> <out.json.gz> <res-npm-A.json> [<res-npm-B.json> ...]
'use strict'
const fs = require('fs')
const zlib = require('zlib')
const corpus = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
const runs = process.argv.slice(4).map(f => JSON.parse(fs.readFileSync(f, 'utf8')))
const byId = runs.map(r => new Map(r.results.map(x => [x.id, x])))
const results = {}
for (const id of byId[0].keys()) {
  const per = byId.map(m => { const x = m.get(id); return JSON.stringify({ a: x.a, b: x.b }) })
  if (per.every(p => p === per[0])) {
    results[id] = { all: JSON.parse(per[0]) }
  } else {
    results[id] = {}
    runs.forEach((r, i) => { results[id][r.npm] = JSON.parse(per[i]) })
  }
}
const out = {
  npm: runs.map(r => ({ version: r.npm, ini: r.ini, config: r.config })),
  inputs: corpus.inputs,
  outputs: corpus.outputs,
  results,
}
fs.writeFileSync(process.argv[3], zlib.gzipSync(Buffer.from(JSON.stringify(out)), { level: 9 }))
const split = Object.values(results).filter(r => !r.all).length
console.log(`${Object.keys(results).length} files; npm versions disagree on ${split}`)
