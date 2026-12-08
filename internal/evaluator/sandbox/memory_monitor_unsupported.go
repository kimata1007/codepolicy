//go:build !darwin

package sandbox

// ProcessMemoryExceeded reports whether a worker exceeded a separate RSS
// budget. Other supported platforms enforce memory with native OS limits.
func ProcessMemoryExceeded(int, uint64) (bool, error) { return false, nil }
