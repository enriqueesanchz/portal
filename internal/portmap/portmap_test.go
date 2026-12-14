package portmap

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var public = netip.MustParseAddr("198.51.100.7")

// fakeRouter answers PCP, or only NAT-PMP when legacy is set, on loopback.
type fakeRouter struct {
	conn   *net.UDPConn
	legacy bool
	mu     sync.Mutex
	maps   map[uint16]uint32 // internal port -> lifetime
}

func newFakeRouter(t *testing.T, legacy bool) *fakeRouter {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRouter{conn: conn, legacy: legacy, maps: map[uint16]uint32{}}
	t.Cleanup(func() { conn.Close() })
	go r.serve()
	return r
}

func (r *fakeRouter) addr() netip.AddrPort { return r.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func (r *fakeRouter) serve() {
	buf := make([]byte, 1100)
	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		b := buf[:n]
		var resp []byte
		switch {
		case b[0] == pcpVersion && r.legacy:
			resp = []byte{0, 128 + b[1], 0, 1, 0, 0, 0, 0} // unsupported version
		case b[0] == pcpVersion && len(b) == pcpMapLen:
			resp = append([]byte(nil), b...)
			resp[1] |= pcpReply
			internal := binary.BigEndian.Uint16(b[40:])
			life := binary.BigEndian.Uint32(b[4:])
			r.record(internal, life)
			binary.BigEndian.PutUint16(resp[42:], internal+1) // the router picks another port
			a := public.As16()
			copy(resp[44:], a[:])
		case b[0] == 0 && b[1] == 0: // public address
			resp = append([]byte{0, 128, 0, 0, 0, 0, 0, 0}, public.AsSlice()...)
		case b[0] == 0 && b[1] == 1 && len(b) == 12:
			internal := binary.BigEndian.Uint16(b[4:])
			life := binary.BigEndian.Uint32(b[8:])
			r.record(internal, life)
			resp = make([]byte, 16)
			resp[1] = 129
			binary.BigEndian.PutUint16(resp[8:], internal)
			binary.BigEndian.PutUint16(resp[10:], internal+1)
			binary.BigEndian.PutUint32(resp[12:], life)
		default:
			continue
		}
		r.conn.WriteToUDPAddrPort(resp, from)
	}
}

func (r *fakeRouter) record(port uint16, life uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if life == 0 {
		delete(r.maps, port)
	} else {
		r.maps[port] = life
	}
}

func (r *fakeRouter) mapped(port uint16) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.maps[port]
	return ok
}

func TestPCPAndNATPMP(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		r := newFakeRouter(t, legacy)
		c := &pcp{server: r.addr(), port: 4000}
		ext, granted, err := c.add(t.Context(), lease)
		if err != nil {
			t.Fatalf("legacy=%v: %v", legacy, err)
		}
		if want := netip.AddrPortFrom(public, 4001); ext != want || granted != lease || !r.mapped(4000) {
			t.Fatalf("legacy=%v: got %v for %v, want %v", legacy, ext, granted, want)
		}
		if got := c.String(); (got == "NAT-PMP") != legacy {
			t.Errorf("legacy=%v: spoke %s", legacy, got)
		}
		if err := c.remove(t.Context()); err != nil || r.mapped(4000) {
			t.Fatalf("legacy=%v: remove: %v, still mapped: %v", legacy, err, r.mapped(4000))
		}
	}
}

func TestPCPNoRouter(t *testing.T) {
	// Nobody listens: ICMP port unreachable ends it long before the deadline.
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	conn.Close()
	start := time.Now()
	c := &pcp{server: addr, port: 4000}
	if _, _, err := c.add(t.Context(), lease); err == nil {
		t.Fatal("mapped without a router")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("took %v", d)
	}
}

// fakeIGD is a UPnP gateway's HTTP side.
type fakeIGD struct {
	mu      sync.Mutex
	maps    map[string]string // external port -> lease
	actions []string
}

func (g *fakeIGD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/desc.xml":
		fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0">
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service></serviceList>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>ctl/ip</controlURL></service>
</serviceList></device></deviceList></device></deviceList></device></root>`)
		return
	case "/ctl/ip":
	default:
		http.NotFound(w, r)
		return
	}
	action := strings.TrimSuffix(r.Header.Get("SOAPAction"), `"`)
	action = action[strings.LastIndex(action, "#")+1:]
	body, _ := io.ReadAll(r.Body)
	args := leaves(strings.NewReader(string(body)))
	g.mu.Lock()
	defer g.mu.Unlock()
	g.actions = append(g.actions, action)
	fail := func(code int) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>
<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>no</errorDescription></UPnPError></detail>
</s:Fault></s:Body></s:Envelope>`, code)
	}
	switch action {
	case "GetExternalIPAddress":
		fmt.Fprintf(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewExternalIPAddress>%s</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`, public)
	case "AddPortMapping":
		switch {
		case args["NewLeaseDuration"] != "0":
			fail(upnpOnlyPermanent)
		case args["NewExternalPort"] == "4000": // taken by another host
			fail(upnpConflict)
		case args["NewInternalClient"] != "127.0.0.1" || args["NewInternalPort"] != "4000" || args["NewProtocol"] != "UDP":
			fail(402)
		default:
			g.maps[args["NewExternalPort"]] = args["NewLeaseDuration"]
			fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>`)
		}
	case "DeletePortMapping":
		delete(g.maps, args["NewExternalPort"])
		fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>`)
	default:
		fail(401)
	}
}

func TestUPnP(t *testing.T) {
	g := &fakeIGD{maps: map[string]string{}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	device := netip.MustParseAddr("127.0.0.1")
	u := &upnp{port: 4000, http: srv.Client()}
	if err := u.describe(t.Context(), srv.URL+"/desc.xml", device); err != nil {
		t.Fatal(err)
	}
	if u.service != "urn:schemas-upnp-org:service:WANIPConnection:1" || u.control != srv.URL+"/ctl/ip" {
		t.Fatalf("picked %s at %s", u.service, u.control)
	}
	// Leases refused, then port 4000 taken: a permanent mapping elsewhere.
	ext, granted, err := u.add(t.Context(), lease)
	if err != nil {
		t.Fatal(err)
	}
	if ext.Addr() != public || ext.Port() == 4000 || granted != 0 || len(g.maps) != 1 {
		t.Fatalf("got %v for %v, router has %v", ext, granted, g.maps)
	}
	if err := u.remove(t.Context()); err != nil || len(g.maps) != 0 {
		t.Fatalf("remove: %v, router has %v", err, g.maps)
	}

	// A description may not send us to another host.
	if err := (&upnp{http: srv.Client()}).describe(t.Context(), srv.URL+"/desc.xml",
		netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Error("followed a location that isn't on the device")
	}
}

func TestLeaves(t *testing.T) {
	got := leaves(strings.NewReader(`<a><b> x </b><c><d>y</d></c><e/></a>`))
	if got["b"] != "x" || got["d"] != "y" || got["e"] != "" || len(got) != 3 {
		t.Errorf("leaves = %v", got)
	}
}
