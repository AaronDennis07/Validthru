// Package version exposes build metadata injected at link time via -ldflags.
package version

import (
	"fmt"
	"runtime"
)

// These variables are overridden at build time, e.g.
//
//	go build -ldflags "-X github.com/AaronDennis07/Validthru/internal/version.Version=v1.2.3"
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a human-readable version string.
func String() string {
	return fmt.Sprintf("%s (commit %s, built %s, %s/%s)", Version, Commit, Date, runtime.GOOS, runtime.GOARCH)
}

// UserAgent returns the User-Agent used for outbound HTTP requests.
func UserAgent(component string) string {
	return fmt.Sprintf("Validthru-%s/%s", component, Version)
}
