// Package deploy automates building/fetching verified RubyBox GitHub Actions
// artifacts, installing/updating them over Xbox Device Portal with strict TLS
// certificate pinning, launching RubyBox, verifying pairing/models, and
// watching main for new builds.
package deploy

import (
	"fmt"
	"strconv"
	"strings"
)

// Version represents a 4-part UWP package version (major.minor.build.revision).
type Version [4]uint16

// ParseVersion parses a strict 4-part numeric UWP version string.
func ParseVersion(raw string) (Version, error) {
	var v Version
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 4 {
		return v, fmt.Errorf("некорректная версия пакета %q (ожидается A.B.C.D)", raw)
	}
	for i, p := range parts {
		if p == "" {
			return v, fmt.Errorf("некорректная версия пакета %q", raw)
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return v, fmt.Errorf("некорректная версия пакета %q: %w", raw, err)
		}
		v[i] = uint16(n)
	}
	return v, nil
}

// String formats the 4-part version.
func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
}

// Compare returns -1 if v < other, 0 if v == other, +1 if v > other.
func (v Version) Compare(other Version) int {
	for i := range 4 {
		if v[i] < other[i] {
			return -1
		}
		if v[i] > other[i] {
			return 1
		}
	}
	return 0
}
