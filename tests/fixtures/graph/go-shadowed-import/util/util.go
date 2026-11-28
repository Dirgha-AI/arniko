package util

import "strings"

// Clean is a different function from github.com/acme/util.Clean.
func Clean(value string) string {
	return strings.TrimSpace(value)
}
