package feeds

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBoundedFeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/unexpected", 302)
			return
		}
		if r.URL.Path == "/unexpected" {
			t.Error("followed redirect")
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	for _, test := range []struct {
		path  string
		limit int64
		pass  bool
	}{{"/", 2, true}, {"/", 1, false}, {"/redirect", 200, false}} {
		if err := Get(t.Context(), Client(), server.URL+test.path, test.limit, new(any)); (err == nil) != test.pass {
			t.Errorf("%v %v", test, err)
		}
	}
	if Decode(strings.NewReader("{}{}"), 10, new(any)) == nil {
		t.Fatal("trailing data")
	}
}
