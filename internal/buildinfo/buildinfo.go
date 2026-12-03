// Package buildinfo provides information about the build environment.
package buildinfo

import "runtime"

// GoVersion returns the Go version used to build the executable.
func GoVersion() string {
	return runtime.Version()
}
