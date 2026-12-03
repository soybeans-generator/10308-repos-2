package kanopy

import (
   "errors"
   "net/http"
   "sync/atomic"
)

var errQuotaExceeded = errors.New("http: request quota exceeded")

// Transport fails every request after the first 1000.
// Base must be set by the caller; use it as a pointer, never copy it (atomic.Int64).
type Transport struct {
   Base http.RoundTripper
   n    atomic.Int64
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
   if t.n.Add(1) > 1000 {
      return nil, errQuotaExceeded
   }
   return t.Base.RoundTrip(req)
}
