package dump

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"loxicmd/cmd/get"
	"loxicmd/pkg/api"
)

type applyQuicTransport func(*http.Request) (*http.Response, error)

func (f applyQuicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSaveApplyLBCIDRotationBoundaries(t *testing.T) {
	const fixture = `{"lbAttr":[
	  {"serviceArguments":{"externalIP":"192.0.2.1","protocol":"udp","port":443,"sel":7,"quicLb":{"sidLen":4,"cr":0}}},
	  {"serviceArguments":{"externalIP":"192.0.2.1","protocol":"udp","port":444,"sel":7,"quicLb":{"sidLen":4,"cr":7}}},
	  {"serviceArguments":{"externalIP":"192.0.2.1","protocol":"udp","port":445,"sel":1}}
	]}`
	type service struct {
		Sel  uint8           `json:"sel"`
		Quic json.RawMessage `json:"quicLb"`
	}
	var requests []service
	before := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = before })
	http.DefaultTransport = applyQuicTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && req.URL.Path == "/netlox/v1/config/loadbalancer/all" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(fixture))}, nil
		}
		if req.Method != http.MethodPost || req.URL.Path != "/netlox/v1/config/loadbalancer" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		var body struct {
			Service service `json:"serviceArguments"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			return nil, err
		}
		requests = append(requests, body.Service)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":"Success"}`))}, nil
	})
	rest := &api.RESTOptions{Protocol: "http", ServerIP: "localhost", ServerPort: 11111, Token: "test"}
	dir := t.TempDir()
	if _, err := get.Lbdump(rest, dir+"/"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "lbconfig.txt")
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"quicLb":{"sidLen":4,"cr":0}`, `"quicLb":{"sidLen":4,"cr":7}`} {
		if !strings.Contains(string(saved), want) {
			t.Errorf("saved file is missing %s: %s", want, saved)
		}
	}
	ApplyLbConfig(file, rest)
	if len(requests) != 3 {
		t.Fatalf("got %d requests, want 3", len(requests))
	}
	for i, want := range []string{`{"sidLen":4,"cr":0}`, `{"sidLen":4,"cr":7}`} {
		if requests[i].Sel != 7 || string(requests[i].Quic) != want {
			t.Errorf("request %d selector = %d, quicLb = %s, want selector 7 and %s", i, requests[i].Sel, requests[i].Quic, want)
		}
	}
	if requests[2].Sel != 1 || requests[2].Quic != nil {
		t.Errorf("legacy request selector = %d, quicLb = %s, want selector 1 and no quicLb", requests[2].Sel, requests[2].Quic)
	}
}
