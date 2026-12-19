package matcher

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"go.uber.org/goleak"
)

func TestDistributionBatch(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var batch osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Error(err)
			}
			if len(batch.Queries) != 2 || batch.Queries[0].Package != (osvPackage{"source", "Debian:12"}) || batch.Queries[0].Version != "1:2.4-3deb12u1" {
				t.Errorf("bad queries %+v", batch)
			}
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"DSA-TEST"},{"id":"DSA-TEST"}]},{"vulns":[{"id":"DSA-TEST"}]}]}`)
		case "/v1/vulns/DSA-TEST":
			calls.Add(1)
			fmt.Fprint(w, `{"id":"DSA-TEST","aliases":["CVE-2026-1234"],"affected":[
 {"package":{"name":"source","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:2.4-3deb12u2"}]}]},
 {"package":{"name":"source","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.0"}]}]},
 {"package":{"name":"other","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9"}]}]}]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	m := &OSVMatcher{client: &http.Client{Transport: &redirectTransport{server: server}}}
	pkgs := []models.Package{
		{Name: "lib1", Origin: "source", Version: "1:2.4-3deb12u1+b2", SourceVersion: "1:2.4-3deb12u1"},
		{Name: "lib2", Origin: "source", Version: "1:2.4-3deb12u1"},
		{Name: "patched", Origin: "source", Version: "1:2.4-3deb12u2"},
	}
	got, err := m.MatchDistribution(t.Context(), "Debian:12", pkgs)
	if err != nil || len(got) != 2 || calls.Load() != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for i, v := range got {
		if v.ID != "DSA-TEST" || v.Package != pkgs[i] || v.FixedIn != "1:2.4-3deb12u2" || v.Aliases[0] != "CVE-2026-1234" {
			t.Errorf("wrong finding %+v", v)
		}
	}
}

func TestRevisionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		eco, version, fixed string
		affected            bool
	}{
		{"Ubuntu:22.04:LTS", "1.2-0ubuntu0.9", "1.2-0ubuntu0.10", true},
		{"Ubuntu:22.04:LTS", "1.2-0ubuntu0.11", "1.2-0ubuntu0.10", false},
		{"Alpine:v3.22", "1.2.3-r9", "1.2.3-r10", true},
		{"Alpine:v3.22", "1.2.3-r10", "1.2.3-r10", false},
		{"Alpine:v3.22", "1.2.3-r11", "1.2.3-r10", false},
		{"Debian:12", "2:1.1-1", "1:9.9-1", false},
		{"Debian:12", "2.1~rc1-1", "2.1-1", true},
	} {
		q := osvQuery{Package: osvPackage{"src", tc.eco}, Version: tc.version}
		r := osvRange{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: tc.fixed}}}
		matched, fix, ok := affectedRevision(q, r)
		if !ok || matched != tc.affected || (matched && fix != tc.fixed) {
			t.Errorf("%+v got %v %s %v", tc, matched, fix, ok)
		}
	}
}

func TestDistributionEvidence(t *testing.T) {
	q := osvQuery{Package: osvPackage{"fixture", "Debian:12"}, Version: "3.0"}
	for _, tc := range []struct {
		events []osvEvent
		match  bool
		fix    string
	}{
		{[]osvEvent{{Introduced: "0"}, {Fixed: "2.0"}, {Introduced: "2.5"}, {Fixed: "4.0"}}, true, "4.0"},
		{[]osvEvent{{Introduced: "0"}, {Fixed: "2.0"}, {Introduced: "4.0"}}, false, ""},
		{[]osvEvent{{Introduced: "0"}, {LastAffected: "3.0"}}, true, ""},
		{[]osvEvent{{Introduced: "0"}, {Limit: "3.0"}}, false, ""},
		{[]osvEvent{{Introduced: "0"}}, true, ""},
		{[]osvEvent{{Introduced: "0"}, {Fixed: "invalid!"}}, true, ""},
		{nil, true, ""},
	} {
		v := osvVuln{Affected: []osvAffected{{Package: q.Package, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: tc.events}}}}}
		got, ok, err := distributionFinding(v, q)
		if err != nil || tc.match != ok || tc.fix != got.FixedIn {
			t.Errorf("%+v: %v %v %s", tc, err, ok, got.FixedIn)
		}
	}
	if _, _, err := distributionFinding(osvVuln{}, q); err == nil {
		t.Fatal("accepted unrelated advisory")
	}
}

func TestDistributionFailure(t *testing.T) {
	for _, body := range []string{`{"results":[]}`, `{"results":[null]}`, `{"results":[{"next_page_token":"more"}]}`, `{"results":[{"vulns":[{"id":"../other"}]}]}`, `{"results":[{"vulns":[{"id":"DSA-test"}]}]}`, strings.Repeat("!", 50)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				http.Error(w, "unavailable", 503)
				return
			}
			fmt.Fprint(w, body)
		}))
		m := &OSVMatcher{client: &http.Client{Transport: &redirectTransport{server: server}}}
		_, err := m.MatchDistribution(t.Context(), "Debian:12", []models.Package{{Origin: "source", Version: "1.0"}})
		server.Close()
		if err == nil {
			t.Errorf("silently accepted %s", body)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewOSVMatcher().MatchDistribution(ctx, "Debian:12", []models.Package{{Origin: "source", Version: "1"}}); err == nil {
		t.Fatal("ignored cancellation")
	}
}

type advisoryTransport func(*http.Request) (*http.Response, error)

func (f advisoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAdvisoryWorkersJoinOnFailure(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	var started, finished atomic.Int32
	client := &http.Client{Transport: advisoryTransport(func(r *http.Request) (*http.Response, error) {
		defer finished.Add(1)
		if started.Add(1) == 3 {
			return nil, fmt.Errorf("fixture detail unavailable")
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	m := &OSVMatcher{client: client}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := m.distributionDetails(ctx, []string{"VENDOR-a", "VENDOR-b", "VENDOR-c"})
	if err == nil || finished.Load() != 3 || ctx.Err() != nil {
		t.Errorf("active workers on return: %v %v", err, finished.Load())
	}
}
