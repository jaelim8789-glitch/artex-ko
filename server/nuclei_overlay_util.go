package server

import (
	"strconv"
	"strings"
)

// Small helpers kept here so the nuclei overlay does not pull extra imports into
// files other agents may be editing concurrently.

func boolStr(v bool) string { return strconv.FormatBool(v) }

func intStr(v int) string { return strconv.Itoa(v) }

func trimSpace(v string) string { return strings.TrimSpace(v) }

func atoiOr(raw string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return def
	}
	return n
}
