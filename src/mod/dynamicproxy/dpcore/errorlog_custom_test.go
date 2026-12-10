package dpcore

import "testing"

func TestSetErrorLog(t *testing.T) {
	defer SetErrorLog(nil)
	var got string
	SetErrorLog(func(m string) { got = m })
	(&ReverseProxy{}).logf("proxy error: %v", "x")
	if got != "proxy error: x" {
		t.Errorf("got %q", got)
	}
}
