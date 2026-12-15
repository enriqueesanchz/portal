package portmap

import (
	"strings"
	"testing"
)

// FuzzLeaves: a router's SOAP reply, however malformed, never panics.
func FuzzLeaves(f *testing.F) {
	f.Add(`<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
	f.Fuzz(func(t *testing.T, s string) {
		_ = leaves(strings.NewReader(s))
	})
}
