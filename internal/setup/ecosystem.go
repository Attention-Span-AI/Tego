// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// eco is what the package managers of a project add to a contract whose writes are restricted: the folders they write,
// the cache variables pointed inside the project, and the .gitignore lines for what init generates.
type eco struct {
	writes []entry
	env    []entry
	ignore []string
}

// venvFolder is where a Python project keeps its virtualenv.
const venvFolder = "./.venv/"

// ecosystem reads dir's markers: package.json gives ./node_modules/, Cargo.toml ./target/, pyproject.toml or a
// requirements*.txt ./.venv/, and those of caches their variable under ./.tego/cache/ with its write entry. With every
// it adds all of caches: an agent may start a project in an empty folder, and a variable of a tool that is not there
// does nothing.
func ecosystem(dir string, every bool) eco {
	var e eco
	if hasMarker(dir, "package.json") {
		e.writes = append(e.writes, entry{"./node_modules/", "package.json: npm installs here"})
	}
	if hasMarker(dir, "Cargo.toml") {
		e.writes = append(e.writes, entry{"./target/", "Cargo.toml: cargo builds here"})
	}
	if hasMarker(dir, "pyproject.toml") || hasMarker(dir, "requirements*.txt") {
		e.writes = append(e.writes, entry{venvFolder, "pyproject.toml or requirements*.txt: the virtualenv"})
	}
	for _, c := range caches {
		set := slices.ContainsFunc(e.env, func(v entry) bool { return strings.HasPrefix(v.value, c.env+"=") })
		if set || !every && !hasMarker(dir, c.marker) {
			continue
		}
		why := c.marker + ": " + c.what + " inside the writable ./.tego/cache/"
		if every {
			why = ""
		}
		e.env = append(e.env, entry{c.env + "=" + agent.ProjectDirToken + "/.tego/cache/" + c.folder, why})
	}
	if len(e.env) > 0 {
		e.writes = append(e.writes, entry{"./.tego/cache/", "what package managers download"})
		e.ignore = append(e.ignore, ".tego/cache/")
	}
	if every {
		e.env[0].why = "what package managers keep in your home, which a run may not write, goes to ./.tego/cache/"
	}
	return e
}

// caches are the variables that move what an install writes out of the home, where the rules let nothing be written:
// each of these tools stops when it cannot write its own. Every marker of registries has one. pip goes on without a
// cache.
var caches = []struct{ marker, env, folder, what string }{
	{"go.mod", "GOCACHE", "go-build", "the build cache"},
	{"go.mod", "GOMODCACHE", "go-mod", "the module cache"},
	{"go.mod", "GOPATH", "go", "Go's own folder, for the checksums it has seen,"},
	{"package.json", "NPM_CONFIG_CACHE", "npm", "npm's cache"},
	{"pnpm-lock.yaml", "PNPM_HOME", "pnpm", "pnpm's store"},
	{"yarn.lock", "YARN_GLOBAL_FOLDER", "yarn", "Yarn's cache"},
	{"pyproject.toml", "UV_CACHE_DIR", "uv", "uv's cache"},
	{"requirements*.txt", "UV_CACHE_DIR", "uv", "uv's cache"},
	{"setup.py", "UV_CACHE_DIR", "uv", "uv's cache"},
	{"pyproject.toml", "POETRY_CACHE_DIR", "poetry", "Poetry's cache and virtualenvs"},
	{"pyproject.toml", "VIRTUALENV_OVERRIDE_APP_DATA", "virtualenv", "what virtualenv, Poetry and tox keep"},
	{"requirements*.txt", "VIRTUALENV_OVERRIDE_APP_DATA", "virtualenv", "what virtualenv, Poetry and tox keep"},
	{"Cargo.toml", "CARGO_HOME", "cargo", "Cargo's downloads"},
	{"Gemfile", "BUNDLE_PATH", "bundle", "Bundler's gems"},
	{"Gemfile", "BUNDLE_USER_CACHE", "bundle-cache", "Bundler's cache"},
}

// Registry is a package registry a project uses: the marker file that says so, its host group in pkg/spec/presets and
// its name for a person.
type Registry struct{ Marker, Group, Label string }

// registries is the whole of what a project can bring into its rules' hosts. No file of the project is opened: a
// registry that a project's own settings name is a host the project chose, which the person allows by name.
var registries = []Registry{
	{"package.json", "npm", "the npm registry"},
	{"yarn.lock", "yarn", "the Yarn registry"},
	{"pyproject.toml", "pypi", "PyPI"},
	{"requirements*.txt", "pypi", "PyPI"},
	{"setup.py", "pypi", "PyPI"},
	{"go.mod", "go-proxy", "the Go module proxy"},
	{"Cargo.toml", "crates", "crates.io"},
	{"Gemfile", "rubygems", "RubyGems"},
}

// Registries are the package registries the marker files in the project folder dir call for, each once.
func Registries(dir string) []Registry {
	var out []Registry
	for _, r := range registries {
		known := slices.ContainsFunc(out, func(o Registry) bool { return o.Group == r.Group })
		if !known && hasMarker(dir, r.Marker) {
			out = append(out, r)
		}
	}
	return out
}

// RegistryLabel is the name of the registry the net.allow entry host:port belongs to, "" for any other host.
func RegistryLabel(hostPort string) string {
	groups, _ := presets.HostGroups() // compiled in, and its tests keep a malformed one out of a build
	for _, g := range groups {
		if !slices.Contains(g.Hosts, hostPort) {
			continue
		}
		for _, r := range registries {
			if r.Group == g.Name {
				return r.Label
			}
		}
	}
	return ""
}

// maxMarkerNames bounds the names read for a marker with a * in it.
const maxMarkerNames = 4096

// hasMarker reports whether dir holds the marker file name, whose * stands for any characters. A marker is a regular
// file this user can read: a link may lead anywhere, and a folder or a pipe of that name is not the package manager's.
func hasMarker(dir, name string) bool {
	if !strings.Contains(name, "*") {
		return isMarker(filepath.Join(dir, name))
	}
	d, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer func() { _ = d.Close() }() // read only
	names, _ := d.Readdirnames(maxMarkerNames)
	return slices.ContainsFunc(names, func(n string) bool {
		ok, _ := filepath.Match(name, n)
		return ok && isMarker(filepath.Join(dir, n))
	})
}

func isMarker(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && unix.Access(path, unix.R_OK) == nil
}
