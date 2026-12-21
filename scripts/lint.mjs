import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'

const root = join(import.meta.dirname, '..')
const files = []

function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist') continue
    const path = join(dir, name)
    if (statSync(path).isDirectory()) walk(path)
    else if (/\.(ts|md|mjs|json)$/.test(name)) files.push(path)
  }
}

walk(root)

let failed = false
for (const file of files) {
  const text = readFileSync(file, 'utf8')
  if (text.includes('\u2014') || text.includes('\u2013')) {
    process.stderr.write(`dash: ${file}\n`)
    failed = true
  }
  if (file.endsWith('.ts') && text.includes('console.log')) {
    process.stderr.write(`console.log: ${file}\n`)
    failed = true
  }
}

if (failed) process.exit(1)
