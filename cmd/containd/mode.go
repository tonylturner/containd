// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
)

// resolveMode keeps configure a CLI-only entry point, ignoring extra arguments.
// Other invocations prefer a non-empty first argument to the environment mode.
func resolveMode(args []string, envMode string) string {
	if len(args) > 0 && filepath.Base(args[0]) == "configure" {
		return "cli"
	}
	if len(args) > 1 {
		if mode := strings.ToLower(strings.TrimSpace(args[1])); mode != "" {
			return mode
		}
	}
	if mode := strings.ToLower(strings.TrimSpace(envMode)); mode != "" {
		return mode
	}
	return "all"
}
