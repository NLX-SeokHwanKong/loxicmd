package create

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"loxicmd/pkg/api"
)

type quicRequestTransport func(*http.Request) (*http.Response, error)

func (f quicRequestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func captureQuicRequests(t *testing.T) *[]map[string]json.RawMessage {
	t.Helper()
	before := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = before })
	var requests []map[string]json.RawMessage
	http.DefaultTransport = quicRequestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.Path != "/netlox/v1/config/loadbalancer" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		var body struct {
			Service map[string]json.RawMessage `json:"serviceArguments"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			return nil, err
		}
		requests = append(requests, body.Service)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":"Success"}`))}, nil
	})
	return &requests
}

func TestLoadbalancerAPICallQuicLbInvariant(t *testing.T) {
	tests := []struct {
		name  string
		sel   api.EpSelect
		input *api.LbQuic
		want  *api.LbQuic
		fail  bool
	}{
		{name: "selector 7 requires parameters", sel: 7, fail: true},
		{name: "selector 7 rejects another sidLen", sel: 7, input: &api.LbQuic{SidLen: 3}, fail: true},
		{name: "selector 7 rejects cr 8", sel: 7, input: &api.LbQuic{SidLen: 4, Cr: 8}, fail: true},
		{name: "selector 7 sends explicit zero", sel: 7, input: &api.LbQuic{SidLen: 4}, want: &api.LbQuic{SidLen: 4}},
		{name: "selector 7 sends cr 7", sel: 7, input: &api.LbQuic{SidLen: 4, Cr: 7}, want: &api.LbQuic{SidLen: 4, Cr: 7}},
		{name: "legacy selector omits quicLb", sel: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requests := captureQuicRequests(t)
			rest := &api.RESTOptions{Protocol: "http", ServerIP: "localhost", ServerPort: 11111, Token: "test"}
			model := api.LoadBalancerModel{Service: api.LoadBalancerService{
				ExternalIP: "192.0.2.1", Port: 443, Protocol: "udp", Sel: tc.sel, QuicLb: tc.input,
			}}
			resp, err := LoadbalancerAPICall(rest, model)
			if resp != nil {
				resp.Body.Close()
			}
			if tc.fail {
				if err == nil || len(*requests) != 0 {
					t.Fatalf("expected local rejection, got %d POSTs and error %v", len(*requests), err)
				}
				return
			}
			if err != nil || len(*requests) != 1 {
				t.Fatalf("got %d POSTs and error %v, want one POST", len(*requests), err)
			}
			q := (*requests)[0]["quicLb"]
			if tc.want == nil {
				if q != nil {
					t.Fatalf("legacy selector transmitted quicLb %s", q)
				}
				return
			}
			checkQuicRequest(t, q, *tc.want)
		})
	}
}

func checkQuicRequest(t *testing.T, raw json.RawMessage, want api.LbQuic) {
	t.Helper()
	var q struct {
		SidLen *uint8 `json:"sidLen"`
		Cr     *uint8 `json:"cr"`
	}
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatalf("quicLb = %s, decode error %v", raw, err)
	}
	if q.SidLen == nil || q.Cr == nil || *q.SidLen != want.SidLen || *q.Cr != want.Cr {
		t.Fatalf("quicLb = %s, want explicit %+v", raw, want)
	}
}

func TestCreateQuicCIDFlagsOnWire(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		cr    uint8
		fail  bool
	}{
		{name: "omitted cr", flags: []string{"--select=quic-cid"}},
		{name: "explicit zero", flags: []string{"--select=quic-cid", "--quic-cid-sidlen=4", "--quic-cid-cr=0"}},
		{name: "maximum rotation", flags: []string{"--select=quic-cid", "--quic-cid-cr=7"}, cr: 7},
		{name: "invalid sidLen", flags: []string{"--select=quic-cid", "--quic-cid-sidlen=5"}, fail: true},
		{name: "negative cr", flags: []string{"--select=quic-cid", "--quic-cid-cr=-1"}, fail: true},
		{name: "cr above maximum", flags: []string{"--select=quic-cid", "--quic-cid-cr=8"}, fail: true},
		{name: "QUIC flag on hash", flags: []string{"--select=hash", "--quic-cid-cr=0"}, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := captureQuicRequests(t)
			rest := &api.RESTOptions{Protocol: "http", ServerIP: "localhost", ServerPort: 11111, Token: "test"}
			cmd := NewCreateLoadBalancerCmd(rest)
			cmd.SetArgs(append([]string{"192.0.2.1", "--udp=443:443", "--endpoints=198.51.100.1:1"}, tc.flags...))
			err := cmd.Execute()
			if tc.fail {
				if err == nil || len(*requests) != 0 {
					t.Fatalf("expected flag error, got %d POSTs and error %v", len(*requests), err)
				}
				return
			}
			if err != nil || len(*requests) != 1 {
				t.Fatalf("got %d POSTs and error %v, want one POST", len(*requests), err)
			}
			if string((*requests)[0]["sel"]) != "7" {
				t.Fatalf("expected selector 7 in request, got %s", (*requests)[0]["sel"])
			}
			checkQuicRequest(t, (*requests)[0]["quicLb"], api.LbQuic{SidLen: 4, Cr: tc.cr})
		})
	}
}

func TestLoadBalancerFileRejectsQuicLbWithOtherSelector(t *testing.T) {
	const config = `
spec:
  serviceArguments:
    externalIP: 192.0.2.1
    port: 443
    protocol: udp
    sel: 1
    quicLb:
      sidLen: 4
      cr: 7
  endpoints:
    - endpointIP: 198.51.100.1
      targetPort: 443
      weight: 1
`
	requests := captureQuicRequests(t)
	rest := &api.RESTOptions{Protocol: "http", ServerIP: "localhost", ServerPort: 11111, Token: "test"}
	err := LoadBalancerCreateWithFile(rest, []byte(config))
	if err == nil || err.Error() != "quicLb needs the quic-cid selector" || len(*requests) != 0 {
		t.Fatalf("got %d POSTs and error %v, want local selector error without a POST", len(*requests), err)
	}
}
