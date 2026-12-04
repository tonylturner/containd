// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestResolveMode(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  string
		want string
	}{
		{"default", []string{"containd"}, "", "all"},
		{"empty argv", nil, "", "all"},
		{"empty argv with env", nil, "engine", "engine"},
		{"environment", []string{"/usr/bin/containd"}, "mgmt", "mgmt"},
		{"normalize environment", []string{"containd"}, " EnGiNe \t", "engine"},
		{"blank environment", []string{"containd"}, " \t", "all"},
		{"argument wins", []string{"containd", "cli"}, "all", "cli"},
		{"normalize argument", []string{"containd", " MgMt \t"}, "engine", "mgmt"},
		{"empty argument", []string{"containd", ""}, "engine", "engine"},
		{"blank argument", []string{"containd", " \t"}, "mgmt", "mgmt"},
		{"blank argument defaults", []string{"containd", " \t"}, "", "all"},
		{"later args ignored", []string{"containd", "version", "all"}, "engine", "version"},
		{"unknown argument preserved", []string{"containd", "unknown"}, "all", "unknown"},
		{"unknown environment preserved", []string{"containd"}, "unknown", "unknown"},
		{"exact basename only", []string{"/configure/containd"}, "engine", "engine"},
		{"basename case sensitive", []string{"Configure", "mgmt"}, "", "mgmt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveMode(tt.args, tt.env); got != tt.want {
				t.Fatalf("resolveMode(%q, %q) = %q, want %q", tt.args, tt.env, got, tt.want)
			}
		})
	}

	for _, executable := range []string{"configure", "/usr/local/bin/configure"} {
		for _, env := range []string{"", " \t", "all", "mgmt", "engine", "cli", "version", "unknown", " ALL "} {
			for _, arg := range []string{"", " \t", "all", "mgmt", "engine", "cli", "version", "healthcheck", "enginecredentials", "unknown"} {
				t.Run(executable+"/env="+env+"/arg="+arg, func(t *testing.T) {
					args := []string{executable}
					if arg != "" {
						args = append(args, arg, "all")
					}
					if got := resolveMode(args, env); got != "cli" {
						t.Fatalf("resolveMode(%q, %q) = %q, want cli", args, env, got)
					}
				})
			}
		}
	}
}
