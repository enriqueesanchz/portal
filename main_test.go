package main

import (
	"slices"
	"testing"
)

func TestArgsUnderTermuxLinker(t *testing.T) {
	const self = "/data/data/com.termux/files/home/portal"
	for _, tc := range []struct {
		argv []string
		env  string
		want []string
	}{
		{[]string{"portal", "TICKET"}, "", []string{"TICKET"}},
		{[]string{"/system/bin/linker64", self, "TICKET"}, "", []string{"TICKET"}},
		{[]string{"./portal", self, "TICKET"}, "", []string{"TICKET"}},
		{[]string{"whatever", self, "TICKET"}, self, []string{"TICKET"}},
		{[]string{"portal", "--fifo", "/tmp/x"}, "", []string{"--fifo", "/tmp/x"}},
	} {
		if got := args(tc.argv, tc.env); !slices.Equal(got, tc.want) {
			t.Errorf("args(%q, %q) = %q, want %q", tc.argv, tc.env, got, tc.want)
		}
	}
}
