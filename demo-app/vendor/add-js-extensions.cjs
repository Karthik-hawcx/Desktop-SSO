// One-shot rewriter: walk the vendored @hawcx/core tree and rewrite every
// relative import specifier so a raw browser (no bundler, no jsdelivr +esm)
// can resolve it. Three resolution rules, applied in order:
//
//   1. If `<spec>.js` exists  → rewrite to `<spec>.js`
//   2. Else if `<spec>/index.js` exists → rewrite to `<spec>/index.js`
//   3. Else leave it alone (let the browser surface the 404 verbatim)
//
// Idempotent: the regex matches both `./foo` and `./foo.js`, so re-running
// after a fresh vendor copy normalizes everything in one pass.
//
// Run from this directory:
//   node add-js-extensions.cjs

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, 'hawcx-core');

let rewrites = 0;

function walk(dir) {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const stat = fs.statSync(full);
    if (stat.isDirectory()) walk(full);
    else if (name.endsWith('.js')) rewrite(full);
  }
}

function resolveSpec(fileDir, spec) {
  // Strip a stale `.js` extension (idempotency) so we resolve from the bare
  // name and re-attach the right one.
  const bare = spec.replace(/\.js$/, '');
  const absBare = path.resolve(fileDir, bare);

  if (fs.existsSync(`${absBare}.js`)) return `${bare}.js`;
  if (
    fs.existsSync(absBare) &&
    fs.statSync(absBare).isDirectory() &&
    fs.existsSync(path.join(absBare, 'index.js'))
  ) {
    return `${bare}/index.js`;
  }
  return null;
}

function rewrite(file) {
  const fileDir = path.dirname(file);
  const before = fs.readFileSync(file, 'utf8');
  // Static `import x from "..."` and `export x from "..."`.
  let after = before.replace(
    /((?:from|import)\s+["'])(\.{1,2}\/[^"'\n]+?)(["'])/g,
    (_full, pre, spec, post) => {
      const resolved = resolveSpec(fileDir, spec);
      if (resolved && resolved !== spec) {
        rewrites++;
        return `${pre}${resolved}${post}`;
      }
      return `${pre}${spec}${post}`;
    }
  );
  // Dynamic `import("...")`.
  after = after.replace(
    /(import\s*\(\s*["'])(\.{1,2}\/[^"'\n]+?)(["']\s*\))/g,
    (_full, pre, spec, post) => {
      const resolved = resolveSpec(fileDir, spec);
      if (resolved && resolved !== spec) {
        rewrites++;
        return `${pre}${resolved}${post}`;
      }
      return `${pre}${spec}${post}`;
    }
  );
  if (after !== before) fs.writeFileSync(file, after);
}

walk(ROOT);
console.log(`Resolved ${rewrites} import specifiers.`);
