// Package version holds the build version.
package version

import "runtime/debug"

// Version is set at build time with -ldflags "-X ...Version=v0.1.0-beta.1". A binary built
// with `go install module@version` has no such flag and takes the module's version instead.
var Version = "dev"

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok && Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		Version = bi.Main.Version
	}
}
