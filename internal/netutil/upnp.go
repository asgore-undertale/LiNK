package netutil

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A minimal UPnP Internet Gateway Device client: enough to ask the user's own
// router for its WAN address and a UDP port mapping, and nothing else.
//
// Only three actions are ever used, all against a device on the local
// network. Replacing a general-purpose UPnP library with this saves about a
// megabyte of binary, almost all of it net/http.

const (
	ssdpAddr      = "239.255.255.250:1900"
	ssdpMX        = 2
	igdDeviceType = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
)

// connectionServices are the service types that can map ports, in the order
// we prefer them.
var connectionServices = []string{
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
}

// igd is a discovered gateway with a usable connection service.
type igd struct {
	// controlURL is the absolute URL SOAP actions are posted to.
	controlURL string
	// serviceType names the service, needed in every SOAP action.
	serviceType string
}

// discoverIGDs finds gateways on the local network by SSDP.
//
// The search is sent from every multicast-capable interface, because a
// machine with several networks would otherwise only ask whichever one the
// routing table happens to prefer.
func discoverIGDs(ctx context.Context) []*igd {
	locations := ssdpSearch(ctx, igdDeviceType)
	var found []*igd
	seen := map[string]bool{}
	for _, loc := range locations {
		if seen[loc] {
			continue
		}
		seen[loc] = true
		if d, err := describeIGD(ctx, loc); err == nil {
			found = append(found, d)
		}
	}
	return found
}

// ssdpSearch performs an M-SEARCH and returns the LOCATION of each responder.
func ssdpSearch(ctx context.Context, target string) []string {
	deadline := time.Now().Add((ssdpMX + 1) * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	request := []byte(strings.Join([]string{
		"M-SEARCH * HTTP/1.1",
		"HOST: " + ssdpAddr,
		`MAN: "ssdp:discover"`,
		"MX: " + strconv.Itoa(ssdpMX),
		"ST: " + target,
		"", "",
	}, "\r\n"))

	dst, err := net.ResolveUDPAddr("udp4", ssdpAddr)
	if err != nil {
		return nil
	}

	var locations []string
	results := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for loc := range results {
			locations = append(locations, loc)
		}
	}()

	var wg sync.WaitGroup
	for _, src := range multicastSourceAddrs() {
		wg.Add(1)
		go func(src net.IP) {
			defer wg.Done()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: src})
			if err != nil {
				return
			}
			defer conn.Close()
			if _, err := conn.WriteToUDP(request, dst); err != nil {
				return
			}
			_ = conn.SetReadDeadline(deadline)
			buf := make([]byte, 2048)
			for {
				n, _, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if loc := ssdpLocation(buf[:n]); loc != "" {
					select {
					case results <- loc:
					default:
					}
				}
			}
		}(src)
	}
	wg.Wait()
	close(results)
	<-done
	return locations
}

// multicastSourceAddrs lists local IPv4 addresses worth sending a search
// from. The unspecified address is included so that a machine with no usable
// interface list still tries the default route.
func multicastSourceAddrs() []net.IP {
	addrs := []net.IP{net.IPv4zero}
	ifaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || isVirtualIface(iface.Name) {
			continue
		}
		list, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range list {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				addrs = append(addrs, ip4)
			}
		}
	}
	return addrs
}

// ssdpLocation extracts the LOCATION header from an SSDP reply.
func ssdpLocation(reply []byte) string {
	for _, line := range strings.Split(string(reply), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "location") {
			continue
		}
		return strings.TrimSpace(value)
	}
	return ""
}

// --- device description -----------------------------------------------------

// deviceDesc mirrors the parts of a UPnP description document we need.
type deviceDesc struct {
	XMLName xml.Name   `xml:"root"`
	Device  nestedDesc `xml:"device"`
}

type nestedDesc struct {
	DeviceType string        `xml:"deviceType"`
	Services   []serviceDesc `xml:"serviceList>service"`
	Devices    []nestedDesc  `xml:"deviceList>device"`
}

type serviceDesc struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

// describeIGD fetches a device description and picks a service that can map
// ports.
func describeIGD(ctx context.Context, location string) (*igd, error) {
	resp, err := httpGet(ctx, location)
	if err != nil {
		return nil, err
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("device description returned status %d", resp.Status)
	}
	var desc deviceDesc
	if err := xml.Unmarshal(resp.Body, &desc); err != nil {
		return nil, fmt.Errorf("device sent an unreadable description: %w", err)
	}

	base, err := url.Parse(location)
	if err != nil {
		return nil, err
	}
	for _, want := range connectionServices {
		if svc := findService(&desc.Device, want); svc != nil {
			control, err := base.Parse(svc.ControlURL)
			if err != nil {
				continue
			}
			return &igd{controlURL: control.String(), serviceType: svc.ServiceType}, nil
		}
	}
	return nil, fmt.Errorf("gateway offers no port-mapping service")
}

// findService walks the device tree for a service type.
func findService(d *nestedDesc, serviceType string) *serviceDesc {
	for i := range d.Services {
		if strings.EqualFold(d.Services[i].ServiceType, serviceType) {
			return &d.Services[i]
		}
	}
	for i := range d.Devices {
		if svc := findService(&d.Devices[i], serviceType); svc != nil {
			return svc
		}
	}
	return nil
}

// --- SOAP -------------------------------------------------------------------

// soapArg is one named action argument. Order matters to UPnP devices, so
// these are passed as a slice rather than a map.
type soapArg struct {
	Name  string
	Value string
}

// soapCall invokes an action and returns the response's named values.
func (d *igd) soapCall(ctx context.Context, action string, args []soapArg) (map[string]string, error) {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0"?>` + "\r\n")
	body.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&body, `<u:%s xmlns:u=%q>`, action, d.serviceType)
	for _, a := range args {
		fmt.Fprintf(&body, "<%s>", a.Name)
		xml.EscapeText(&body, []byte(a.Value))
		fmt.Fprintf(&body, "</%s>", a.Name)
	}
	fmt.Fprintf(&body, `</u:%s></s:Body></s:Envelope>`, action)

	headers := map[string]string{
		"Content-Type": `text/xml; charset="utf-8"`,
		"SOAPAction":   fmt.Sprintf(`"%s#%s"`, d.serviceType, action),
	}
	resp, err := httpPost(ctx, d.controlURL, headers, []byte(body.String()))
	if err != nil {
		return nil, err
	}
	values, fault := parseSOAPResponse(resp.Body)
	if resp.Status != 200 {
		if fault != "" {
			return nil, fmt.Errorf("router refused %s: %s", action, fault)
		}
		return nil, fmt.Errorf("router refused %s with status %d", action, resp.Status)
	}
	return values, nil
}

// parseSOAPResponse collects the leaf elements of the response body, and any
// UPnP error description.
func parseSOAPResponse(body []byte) (values map[string]string, fault string) {
	values = map[string]string{}
	decoder := xml.NewDecoder(strings.NewReader(string(body)))
	var current string
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			current = t.Name.Local
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if current == "" || text == "" {
				continue
			}
			switch current {
			case "errorDescription":
				fault = text
			case "errorCode":
				if fault == "" {
					fault = "error " + text
				}
			default:
				values[current] = text
			}
		case xml.EndElement:
			current = ""
		}
	}
	return values, fault
}

// --- actions ----------------------------------------------------------------

// ExternalIPAddress asks the gateway for its WAN address.
func (d *igd) ExternalIPAddress(ctx context.Context) (string, error) {
	values, err := d.soapCall(ctx, "GetExternalIPAddress", nil)
	if err != nil {
		return "", err
	}
	ip := values["NewExternalIPAddress"]
	if ip == "" {
		return "", fmt.Errorf("router did not report an external address")
	}
	return ip, nil
}

// AddPortMapping forwards an external UDP port to an internal one.
func (d *igd) AddPortMapping(ctx context.Context, extPort uint16, internalIP string, intPort uint16, desc string, lease time.Duration) error {
	_, err := d.soapCall(ctx, "AddPortMapping", []soapArg{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(extPort))},
		{"NewProtocol", "UDP"},
		{"NewInternalPort", strconv.Itoa(int(intPort))},
		{"NewInternalClient", internalIP},
		{"NewEnabled", "1"},
		{"NewPortMappingDescription", desc},
		{"NewLeaseDuration", strconv.Itoa(int(lease.Seconds()))},
	})
	return err
}

// DeletePortMapping removes a mapping previously added.
func (d *igd) DeletePortMapping(ctx context.Context, extPort uint16) error {
	_, err := d.soapCall(ctx, "DeletePortMapping", []soapArg{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(extPort))},
		{"NewProtocol", "UDP"},
	})
	return err
}
