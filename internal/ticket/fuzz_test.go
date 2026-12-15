package ticket

import "testing"

// FuzzParse: arbitrary input never panics, and a ticket that parses
// prints back to one that parses to the same secret.
func FuzzParse(f *testing.F) {
	f.Add(New().String())
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		tk, err := Parse(s)
		if err != nil {
			return
		}
		if again, err := Parse(tk.String()); err != nil || again != tk {
			t.Fatalf("%q parsed, but its String %q gives %v, %v", s, tk.String(), again, err)
		}
	})
}
