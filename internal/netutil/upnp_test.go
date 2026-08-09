package netutil

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIGD is a stand-in for a home router: it serves a device description and
// answers the three SOAP actions link uses. Testing against it is the only
// way to check this code without owning every brand of router.
type fakeIGD struct {
	srv *httptest.Server

	mu       sync.Mutex
	mappings map[uint16]string // external port -> internal client
	extIP    string
	// failAdd makes AddPortMapping refuse, as a busy router would.
	failAdd bool
	// serviceType lets a test pick which flavour of service is advertised.
	serviceType string
	// descPath is where the description lives, to check relative URLs.
	descPath string
	calls    []string
}

func newFakeIGD(t *testing.T) *fakeIGD {
	t.Helper()
	f := &fakeIGD{
		mappings:    map[uint16]string{},
		extIP:       "203.0.113.7",
		serviceType: "urn:schemas-upnp-org:service:WANIPConnection:1",
		descPath:    "/rootDesc.xml",
	}
	mux := http.NewServeMux()
	mux.HandleFunc(f.descPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		// controlURL is deliberately relative, which real devices do.
		fmt.Fprintf(w, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList>
   <device>
    <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
    <deviceList>
     <device>
      <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
      <serviceList>
       <service>
        <serviceType>%s</serviceType>
        <controlURL>ctl/IPConn</controlURL>
       </service>
      </serviceList>
     </device>
    </deviceList>
   </device>
  </deviceList>
 </device>
</root>`, f.serviceType)
	})
	mux.HandleFunc("/ctl/IPConn", f.soap)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIGD) descURL() string { return f.srv.URL + f.descPath }

func (f *fakeIGD) soap(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	action := r.Header.Get("SOAPAction")

	f.mu.Lock()
	f.calls = append(f.calls, action)
	f.mu.Unlock()

	respond := func(inner string) {
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>%s</s:Body></s:Envelope>`, inner)
	}
	fail := func(code int, desc string) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(500)
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>`+
			`<detail><UPnPError><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail>`+
			`</s:Fault></s:Body></s:Envelope>`, code, desc)
	}

	switch {
	case strings.Contains(action, "GetExternalIPAddress"):
		respond(fmt.Sprintf(`<u:GetExternalIPAddressResponse><NewExternalIPAddress>%s</NewExternalIPAddress></u:GetExternalIPAddressResponse>`, f.extIP))

	case strings.Contains(action, "AddPortMapping"):
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failAdd {
			fail(718, "ConflictInMappingEntry")
			return
		}
		port := extractTag(string(body), "NewExternalPort")
		client := extractTag(string(body), "NewInternalClient")
		if got := extractTag(string(body), "NewProtocol"); got != "UDP" {
			fail(402, "expected UDP, got "+got)
			return
		}
		var p uint16
		fmt.Sscanf(port, "%d", &p)
		if _, taken := f.mappings[p]; taken {
			fail(718, "ConflictInMappingEntry")
			return
		}
		f.mappings[p] = client
		respond(`<u:AddPortMappingResponse/>`)

	case strings.Contains(action, "DeletePortMapping"):
		f.mu.Lock()
		defer f.mu.Unlock()
		var p uint16
		fmt.Sscanf(extractTag(string(body), "NewExternalPort"), "%d", &p)
		delete(f.mappings, p)
		respond(`<u:DeletePortMappingResponse/>`)

	default:
		fail(401, "InvalidAction")
	}
}

// extractTag pulls a value out of the request body without a full parse,
// which is fine for a test fixture.
func extractTag(body, tag string) string {
	open, close := "<"+tag+">", "</"+tag+">"
	i := strings.Index(body, open)
	if i < 0 {
		return ""
	}
	rest := body[i+len(open):]
	j := strings.Index(rest, close)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// --- tests ------------------------------------------------------------------

func TestDescribeIGDFindsRelativeControlURL(t *testing.T) {
	f := newFakeIGD(t)
	d, err := describeIGD(testCtx(t), f.descURL())
	if err != nil {
		t.Fatal(err)
	}
	want := f.srv.URL + "/ctl/IPConn"
	if d.controlURL != want {
		t.Fatalf("controlURL = %q, want %q (relative URLs must resolve against the description)", d.controlURL, want)
	}
	if d.serviceType != f.serviceType {
		t.Fatalf("serviceType = %q", d.serviceType)
	}
}

func TestDescribeIGDPrefersNewerService(t *testing.T) {
	f := newFakeIGD(t)
	f.serviceType = "urn:schemas-upnp-org:service:WANPPPConnection:1"
	d, err := describeIGD(testCtx(t), f.descURL())
	if err != nil {
		t.Fatal(err)
	}
	if d.serviceType != f.serviceType {
		t.Fatalf("PPP service was not accepted: %q", d.serviceType)
	}
}

func TestDescribeIGDRejectsDeviceWithoutService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType></device></root>`)
	}))
	defer srv.Close()
	if _, err := describeIGD(testCtx(t), srv.URL); err == nil {
		t.Fatal("a device with no port-mapping service was accepted")
	}
}

func TestExternalIPAddress(t *testing.T) {
	f := newFakeIGD(t)
	d, err := describeIGD(testCtx(t), f.descURL())
	if err != nil {
		t.Fatal(err)
	}
	ip, err := d.ExternalIPAddress(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if ip != f.extIP {
		t.Fatalf("external IP = %q, want %q", ip, f.extIP)
	}
}

func TestAddAndDeletePortMapping(t *testing.T) {
	f := newFakeIGD(t)
	d, err := describeIGD(testCtx(t), f.descURL())
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	if err := d.AddPortMapping(ctx, 41641, "192.168.1.20", 41641, "link", time.Hour); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	client, ok := f.mappings[41641]
	f.mu.Unlock()
	if !ok {
		t.Fatal("router did not record the mapping")
	}
	if client != "192.168.1.20" {
		t.Fatalf("internal client = %q, want the LAN address", client)
	}

	if err := d.DeletePortMapping(ctx, 41641); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	_, still := f.mappings[41641]
	f.mu.Unlock()
	if still {
		t.Fatal("mapping survived deletion")
	}
}

// TestSOAPFaultIsReported checks that a refusal surfaces as a readable error
// rather than a silent success.
func TestSOAPFaultIsReported(t *testing.T) {
	f := newFakeIGD(t)
	f.failAdd = true
	d, err := describeIGD(testCtx(t), f.descURL())
	if err != nil {
		t.Fatal(err)
	}
	err = d.AddPortMapping(testCtx(t), 41641, "192.168.1.20", 41641, "link", time.Hour)
	if err == nil {
		t.Fatal("a refused mapping looked like success")
	}
	if !strings.Contains(err.Error(), "ConflictInMappingEntry") {
		t.Fatalf("error does not explain the refusal: %v", err)
	}
}

func TestParseSOAPResponse(t *testing.T) {
	values, fault := parseSOAPResponse([]byte(`<?xml version="1.0"?>
<s:Envelope><s:Body><u:GetExternalIPAddressResponse>
<NewExternalIPAddress>198.51.100.4</NewExternalIPAddress>
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>`))
	if fault != "" {
		t.Fatalf("unexpected fault %q", fault)
	}
	if values["NewExternalIPAddress"] != "198.51.100.4" {
		t.Fatalf("values = %v", values)
	}

	_, fault = parseSOAPResponse([]byte(`<s:Envelope><s:Body><s:Fault><detail><UPnPError>
<errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription>
</UPnPError></detail></s:Fault></s:Body></s:Envelope>`))
	if fault != "OnlyPermanentLeasesSupported" {
		t.Fatalf("fault = %q", fault)
	}
}

func TestSSDPLocationHeader(t *testing.T) {
	reply := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\nST: urn:x\r\n\r\n"
	if got := ssdpLocation([]byte(reply)); got != "http://192.168.1.1:5000/desc.xml" {
		t.Fatalf("location = %q", got)
	}
	// Header names are case-insensitive on the wire.
	if got := ssdpLocation([]byte("HTTP/1.1 200 OK\r\nlocation: http://a/b\r\n\r\n")); got != "http://a/b" {
		t.Fatalf("lowercase header not handled: %q", got)
	}
	if got := ssdpLocation([]byte("HTTP/1.1 200 OK\r\nST: urn:x\r\n\r\n")); got != "" {
		t.Fatalf("expected no location, got %q", got)
	}
}

// TestSSDPSearchTerminates guards against the discovery hanging when no
// router answers, which is the common case on a machine without UPnP.
func TestSSDPSearchTerminates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	start := time.Now()
	_ = ssdpSearch(ctx, "urn:link-test:no-such-device:1")
	if elapsed := time.Since(start); elapsed > 7*time.Second {
		t.Fatalf("SSDP search took %s; it must give up promptly", elapsed)
	}
}

func TestMulticastSourceAddrsIncludesDefault(t *testing.T) {
	addrs := multicastSourceAddrs()
	if len(addrs) == 0 {
		t.Fatal("no source addresses at all")
	}
	if !addrs[0].IsUnspecified() {
		t.Errorf("first source should be the default route, got %v", addrs[0])
	}
	for _, ip := range addrs {
		if ip.To4() == nil {
			t.Errorf("non-IPv4 source address %v (SSDP here is IPv4 only)", ip)
		}
	}
}
