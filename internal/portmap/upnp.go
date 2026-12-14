package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var ssdpAddr = netip.MustParseAddrPort("239.255.255.250:1900")

// ssdpTargets are searched for: gateways answer to their device type, and
// some only to their WAN connection service.
var ssdpTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
}

// upnp is the WAN connection service of one Internet Gateway Device.
type upnp struct {
	control string // SOAP control URL
	service string // service type, e.g. urn:schemas-upnp-org:service:WANIPConnection:1
	client  netip.Addr
	port    uint16 // ours
	http    *http.Client
	ext     netip.AddrPort // the mapping we hold, if any
}

func (u *upnp) String() string { return "UPnP" }

// discover searches the LAN for a gateway with a WAN connection service and
// returns the first one found, or nil after ssdpWait.
func discover(ctx context.Context, port uint16, log *slog.Logger) *upnp {
	ctx, cancel := context.WithTimeout(ctx, ssdpWait)
	defer cancel()
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer conn.Close()
	context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	search := func() {
		for _, st := range ssdpTargets {
			msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
				"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n"
			conn.WriteToUDPAddrPort([]byte(msg), ssdpAddr)
		}
	}
	search()
	resend := time.AfterFunc(300*time.Millisecond, search) // multicast gets lost
	defer resend.Stop()

	client := &http.Client{
		// LAN devices only: no proxy, no redirects elsewhere.
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	tried := map[string]bool{}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil)
		if err != nil {
			continue
		}
		resp.Body.Close() // SSDP answers are headers only
		if resp.StatusCode != http.StatusOK {
			continue
		}
		loc := resp.Header.Get("Location")
		if tried[loc] {
			continue
		}
		tried[loc] = true
		u := &upnp{port: port, http: client}
		if err := u.describe(ctx, loc, from.Addr().Unmap()); err != nil {
			log.Debug("portmap: UPnP device", "location", loc, "err", err)
			continue
		}
		log.Debug("portmap: UPnP gateway", "control", u.control, "service", u.service)
		return u
	}
}

// onDevice parses raw, an http URL that must point at the device itself:
// a LAN device doesn't get to send us anywhere else.
func onDevice(raw string, device netip.Addr) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if host, err := netip.ParseAddr(u.Hostname()); u.Scheme != "http" || err != nil || host.Unmap() != device {
		return nil, fmt.Errorf("URL %q is not on the device %s", raw, device)
	}
	return u, nil
}

type xmlDevice struct {
	Services []struct {
		Type       string `xml:"serviceType"`
		ControlURL string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []xmlDevice `xml:"deviceList>device"`
}

// describe fetches the device description at loc and picks its WAN
// connection service, preferring IP over PPP and IGD version 2.
func (u *upnp) describe(ctx context.Context, loc string, device netip.Addr) error {
	base, err := onDevice(loc, device)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return err
	}
	resp, err := u.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("description: %s", resp.Status)
	}
	var root struct {
		URLBase string    `xml:"URLBase"`
		Device  xmlDevice `xml:"device"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&root); err != nil {
		return fmt.Errorf("description: %w", err)
	}
	if root.URLBase != "" {
		if base, err = onDevice(root.URLBase, device); err != nil {
			return err
		}
	}
	rank := func(t string) int {
		for i, p := range []string{"WANIPConnection:2", "WANIPConnection:1", "WANPPPConnection:1"} {
			if strings.HasPrefix(t, "urn:schemas-upnp-org:service:") && strings.HasSuffix(t, p) {
				return 3 - i
			}
		}
		return 0
	}
	best := 0
	var walk func(d *xmlDevice)
	walk = func(d *xmlDevice) {
		for _, s := range d.Services {
			if r := rank(s.Type); r > best {
				ref, err := url.Parse(strings.TrimSpace(s.ControlURL))
				if err != nil {
					continue
				}
				ctl, err := onDevice(base.ResolveReference(ref).String(), device)
				if err != nil {
					continue
				}
				best, u.service, u.control = r, s.Type, ctl.String()
			}
		}
		for i := range d.Devices {
			walk(&d.Devices[i])
		}
	}
	walk(&root.Device)
	if best == 0 {
		return errors.New("no WAN connection service")
	}
	// Our address as the device sees it, for NewInternalClient.
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(device, 1900)))
	if err != nil {
		return err
	}
	u.client = c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	return nil
}

// UPnP error codes (UPnP IGD WANIPConnection).
const (
	upnpConflict      = 718 // ConflictInMappingEntry
	upnpSamePorts     = 724 // SamePortValuesRequired
	upnpOnlyPermanent = 725 // OnlyPermanentLeasesSupported
)

type upnpError struct {
	code int
	desc string
}

func (e *upnpError) Error() string { return fmt.Sprintf("UPnP error %d %s", e.code, e.desc) }

// call invokes a SOAP action. args are name, value pairs.
func (u *upnp) call(ctx context.Context, action string, args ...string) (map[string]string, error) {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0"?>` + "\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&body, `<u:%s xmlns:u="%s">`, action, u.service)
	for i := 0; i+1 < len(args); i += 2 {
		body.WriteString("<" + args[i] + ">")
		_ = xml.EscapeText(&body, []byte(args[i+1])) // a strings.Builder doesn't fail
		body.WriteString("</" + args[i] + ">")
	}
	fmt.Fprintf(&body, `</u:%s></s:Body></s:Envelope>`, action)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.control, strings.NewReader(body.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+u.service+"#"+action+`"`)
	resp, err := u.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := leaves(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		code, _ := strconv.Atoi(out["errorCode"])
		if code == 0 {
			return nil, fmt.Errorf("UPnP %s: %s", action, resp.Status)
		}
		return nil, &upnpError{code, out["errorDescription"]}
	}
	return out, nil
}

// leaves maps the local name of each element without children to its text.
// SOAP responses are flat enough for that.
func leaves(r io.Reader) map[string]string {
	out := map[string]string{}
	d := xml.NewDecoder(r)
	var name string
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name = t.Name.Local
			text.Reset()
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if name == t.Name.Local {
				out[name] = strings.TrimSpace(text.String())
			}
			name = ""
		}
	}
}

func (u *upnp) add(ctx context.Context, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	ip := u.ext.Addr()
	if !ip.IsValid() {
		out, err := u.call(ctx, "GetExternalIPAddress")
		if err != nil {
			return netip.AddrPort{}, 0, err
		}
		if ip, err = netip.ParseAddr(out["NewExternalIPAddress"]); err != nil || !ip.Is4() {
			return netip.AddrPort{}, 0, fmt.Errorf("UPnP: bad external address %q", out["NewExternalIPAddress"])
		}
	}
	want := u.port
	if u.ext.IsValid() {
		want = u.ext.Port()
	}
	secs := int(lifetime / time.Second)
	for range 4 {
		_, err := u.call(ctx, "AddPortMapping",
			"NewRemoteHost", "",
			"NewExternalPort", strconv.Itoa(int(want)),
			"NewProtocol", "UDP",
			"NewInternalPort", strconv.Itoa(int(u.port)),
			"NewInternalClient", u.client.String(),
			"NewEnabled", "1",
			"NewPortMappingDescription", description,
			"NewLeaseDuration", strconv.Itoa(secs))
		var ue *upnpError
		switch {
		case err == nil:
			u.ext = netip.AddrPortFrom(ip, want)
			return u.ext, time.Duration(secs) * time.Second, nil
		case errors.As(err, &ue) && ue.code == upnpOnlyPermanent && secs != 0:
			secs = 0 // removed on Close; left behind only by a crash
		case errors.As(err, &ue) && ue.code == upnpConflict && !u.ext.IsValid():
			want = uint16(1024 + rand.N(65536-1024)) // someone else has our port
		case errors.As(err, &ue) && ue.code == upnpSamePorts && want != u.port:
			want = u.port
		default:
			return netip.AddrPort{}, 0, err
		}
	}
	return netip.AddrPort{}, 0, errors.New("UPnP: no port could be mapped")
}

func (u *upnp) remove(ctx context.Context) error {
	if !u.ext.IsValid() {
		return nil
	}
	_, err := u.call(ctx, "DeletePortMapping",
		"NewRemoteHost", "",
		"NewExternalPort", strconv.Itoa(int(u.ext.Port())),
		"NewProtocol", "UDP")
	return err
}
