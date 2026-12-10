package movistar // sign.go

import (
   "bytes"
   "crypto/hmac"
   "crypto/sha1"
   "encoding/base64"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "sort"
   "strconv"
   "strings"
   "time"
)

// The Android client carries its consumer key pair in native code
// (MockDateConverter: SHA-256 of the package name, truncated and XORed with six
// per-function templates). The six fragments concatenate to these two values,
// which are the same ones the server sees in every phone.android request.
const (
   consumerKey    = "phone_android_2606"
   consumerSecret = "jQaxkQngGsJALAbawvKFCGvSbwXbklbw"
   deviceClass    = "phone.android"
)

// Do logs the request and sends it with http.DefaultClient.
func Do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

// authHeader builds "OPPlus <scheme>=<token>, Signature=<blob>". For Basic the
// token arrives as "user:pass" and is encoded here, since Request.SetBasicAuth
// writes a whole Authorization header and this scheme embeds the credential.
//
// The blob is quoted and unspaced. The client sends it unquoted, but the server
// accepts both, and a space after any comma is rejected.
func authHeader(method, rawURL, token, scheme string, form url.Values) (string, error) {
   u, err := url.Parse(rawURL)
   if err != nil {
      return "", err
   }
   const n = "AAAAAAAAAAAAAAAAAAAAAA=="
   ts := strconv.FormatInt(time.Now().Unix(), 10)

   p := url.Values{}
   for k, v := range u.Query() {
      p[k] = v
   }
   for k, v := range form {
      p[k] = v
   }
   if scheme == "Basic" {
      token = base64.StdEncoding.EncodeToString([]byte(token))
   }
   p.Set(scheme, token) // verbatim
   p.Set("consumer_key", consumerKey)
   p.Set("nonce", n)
   p.Set("signature_method", "HMAC-SHA1")
   p.Set("timestamp", ts)
   p.Set("version", "1.0")

   // values whose decoded form contains '@' are double-encoded
   for k, v := range p {
      if d, err := url.QueryUnescape(v[0]); err == nil && strings.Contains(d, "@") {
         p.Set(k, url.QueryEscape(d))
      }
   }

   // Each side is escaped once and the separators hand-written: values may
   // already contain '%' from the double-encode above, so escaping a joined
   // query string would escape those a second time.
   keys := make([]string, 0, len(p))
   for k := range p {
      keys = append(keys, k)
   }
   sort.Strings(keys)
   pairs := make([]string, len(keys))
   for i, k := range keys {
      pairs[i] = url.QueryEscape(k) + "%3D" + url.QueryEscape(p[k][0])
   }
   base := method + "&" + url.QueryEscape(u.Host+u.Path) + "&" + strings.Join(pairs, "%26")

   mac := hmac.New(sha1.New, []byte(consumerSecret))
   mac.Write([]byte(base))
   sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

   blob := fmt.Sprintf(`consumer_key="%s",nonce="%s",signature_method="HMAC-SHA1",`+
      `signature="%s",timestamp="%s",version="1.0"`,
      consumerKey, n, sig, ts)
   return "OPPlus " + scheme + "=" + token + ", Signature=" +
      base64.StdEncoding.EncodeToString([]byte(blob)), nil
}

// signed sends one signed call and returns the body.
func signed(method, rawURL, token string, body []byte, contentType string) ([]byte, error) {
   var rd io.Reader
   if body != nil {
      rd = bytes.NewReader(body)
   }
   req, err := http.NewRequest(method, rawURL, rd)
   if err != nil {
      return nil, err
   }
   auth, err := authHeader(method, rawURL, token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   if contentType != "" {
      req.Header.Set("Content-Type", contentType)
   }
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   b, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return b, fmt.Errorf("%s %s: %s: %s", method, req.URL.Redacted(), resp.Status, snippet(b))
   }
   return b, nil
}

func snippet(b []byte) string {
   s := string(b)
   if len(s) > 300 {
      s = s[:300] + "…"
   }
   return s
}
