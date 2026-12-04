//go:build !windows && !(aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris)

package sandbox

import "errors"

// ApplyMemoryLimit fails closed on operating systems without a supported
// process memory limit implementation.
func ApplyMemoryLimit(uint64) error {
	return errors.New("hard process memory limits are not supported on this operating system")
}
