// Check the packed tarballs against the git tree before they are published.
//
// Usage: node .github/release/check-tarballs.mjs <tarball-dir> <version>
//
// Run it from the repository root, at the release tag. For each of the two packages it fails when:
// - the tarball is missing, or the directory holds a tarball that is not one of the two;
// - package.json in the tarball is not the file in git, or names another package or version;
// - package.json has an install script (preinstall, install, postinstall): npm runs those on
//   every machine that installs the package;
// - a file outside dist/ is not the file that git has in the package's directory, byte for byte.
//   dist/ is the build output, which git does not track.
//
// So everything in a tarball except the build output is the tagged source.

import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";

const [dir, version] = process.argv.slice(2);
if (!dir || !version) {
  console.error("usage: check-tarballs.mjs <tarball-dir> <version>");
  process.exit(2);
}

const gitBlob = (path) => {
  try {
    return execFileSync("git", ["show", `HEAD:${path}`], { maxBuffer: 64 << 20, stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return null;
  }
};
const tarList = (file) =>
  execFileSync("tar", ["-tzf", file], { encoding: "utf8" }).split("\n").filter((n) => n && !n.endsWith("/"));
const tarRead = (file, member) => execFileSync("tar", ["-xOzf", file, member], { maxBuffer: 64 << 20 });

const packages = readdirSync("packages", { withFileTypes: true })
  .filter((d) => d.isDirectory() && gitBlob(`packages/${d.name}/package.json`))
  .map((d) => {
    const manifest = JSON.parse(gitBlob(`packages/${d.name}/package.json`).toString());
    return { dir: `packages/${d.name}`, name: manifest.name, private: manifest.private === true };
  })
  .filter((p) => !p.private);

const tarballName = (name) => `${name.replace(/^@/, "").replace("/", "-")}-${version}.tgz`;
const problems = [];
const expected = new Set(packages.map((p) => tarballName(p.name)));
for (const file of readdirSync(dir)) {
  if (!expected.has(file)) problems.push(`${file} is not one of the packages of this release`);
}

const counts = [];
for (const pkg of packages) {
  const file = join(dir, tarballName(pkg.name));
  let members;
  try {
    members = tarList(file);
  } catch {
    problems.push(`${tarballName(pkg.name)} is missing`);
    continue;
  }
  let distFiles = 0;
  for (const member of members) {
    if (!member.startsWith("package/")) {
      problems.push(`${pkg.name}: ${member} is outside package/`);
      continue;
    }
    const path = member.slice("package/".length);
    if (path.startsWith("dist/")) {
      distFiles++;
      continue;
    }
    const blob = gitBlob(`${pkg.dir}/${path}`);
    if (blob === null) problems.push(`${pkg.name}: ${path} is not tracked in git at ${pkg.dir}/${path}`);
    else if (!blob.equals(tarRead(file, member))) problems.push(`${pkg.name}: ${path} differs from git`);
  }
  if (distFiles === 0) problems.push(`${pkg.name}: no files under dist/ (was it built?)`);
  if (members.includes("package/package.json")) {
    const manifest = JSON.parse(tarRead(file, "package/package.json").toString());
    if (manifest.name !== pkg.name) problems.push(`${pkg.name}: package.json names ${manifest.name}`);
    if (manifest.version !== version) problems.push(`${pkg.name}: package.json says version ${manifest.version}`);
    for (const script of ["preinstall", "install", "postinstall"]) {
      if (manifest.scripts?.[script]) problems.push(`${pkg.name}: package.json has a ${script} script`);
    }
  } else {
    problems.push(`${pkg.name}: no package.json`);
  }
  counts.push(`${pkg.name}: ${members.length - distFiles} files as in git, ${distFiles} in dist/`);
}

if (problems.length) {
  for (const problem of problems) console.log(`::error::${problem}`);
  process.exit(1);
}
for (const line of counts) console.log(line);
