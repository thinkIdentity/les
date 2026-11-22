// Package gates holds test-only CI gates (component C20) that turn the
// secure-development rules into failing tests:
//
//   - TestDepsAllowList: only the standard library and golang.org/x/sys.
//   - TestNoNetworkPackages: no networking package is linked into cmd/les.
//   - TestLayering: packages import only same-or-lower layers, and OS access
//     stays in the layer-1 packages that own it.
//   - TestGitignoreHasEnv: secret file patterns are ignored by git.
//
// The package has no production code; nothing may import it.
package gates
