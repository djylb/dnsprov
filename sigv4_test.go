package dnsprov

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The case get-vanilla of the test suite that Amazon publishes.
func TestSigV4(t *testing.T) {
	t.Parallel()
	s := scoped{alg: "AWS4-HMAC-SHA256", keyPrefix: "AWS4", region: "us-east-1", service: "service", last: "aws4_request", date: "X-Amz-Date"}
	h := http.Header{}
	s.sign(h, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", http.MethodGet, "example.amazonaws.com", "/", "", nil, time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	const sig = "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := h.Get("Authorization"); !strings.HasSuffix(got, sig) {
		t.Fatal(got)
	}
}
