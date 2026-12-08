package movistar

import (
   "bytes"
   "crypto/hmac"
   "crypto/rand"
   "crypto/sha1"
   "encoding/base64"
   "encoding/json"
   "fmt"
   "io"
   "net/http"
   "net/http/cookiejar"
   "net/url"
   "sort"
   "strconv"
   "strings"
   "time"
)

const (
   Origin     = "https://ver.movistarplus.es"
   UserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
   acceptJSON = "application/json, text/javascript, */*; q=0.01"
)

// claims returns the JWT payload without verifying the signature.
func claims(tok string) map[string]any {
   parts := strings.Split(tok, ".")
   if len(parts) != 3 {
      return nil
   }
   raw, err := base64.RawURLEncoding.DecodeString(parts[1])
   if err != nil {
      return nil
   }
   var m map[string]any
   json.Unmarshal(raw, &m)
   return m
}

func nonce() string {
   const cs = "abcdefghijklmnopqrstuvwxyz0123456789"
   b := make([]byte, 11)
   rand.Read(b)
   for i := range b {
      b[i] = cs[int(b[i])%len(cs)]
   }
   return base64.StdEncoding.EncodeToString(
      []byte(string(b) + strconv.FormatInt(time.Now().UnixMilli(), 10)))
}

func snippet(b []byte) string {
   s := strings.TrimSpace(string(b))
   if len(s) > 300 {
      s = s[:300] + "…"
   }
   return s
}

// Session holds the signing keys, the delegated token and the account state.
type Session struct {
   HC            *http.Client
   Key           string
   Secret        string
   Token         string
   AccountNumber string
   Profile       string // from initData, used as id_perfil on the ficha
   ContentID     string // set by MPD
   CasID         string // set by MPD, VodItems[0].CasId
   StreamType    string // set by MPD, VodItems[0].streamType
}

// New pairs a signing key and secret with a cookie-seeded client. Use
// Conf.Session to get one from the encrypted config.
func New(key, secret string) *Session {
   jar, _ := cookiejar.New(nil)
   s := &Session{
      HC:     &http.Client{Timeout: 30 * time.Second, Jar: jar},
      Key:    key,
      Secret: secret,
   }
   seed := strconv.FormatInt(time.Now().UnixMilli(), 10)
   for _, h := range []string{"ver.movistarplus.es", "wl.movistarplus.es"} {
      jar.SetCookies(&url.URL{Scheme: "https", Host: h, Path: "/"}, []*http.Cookie{
         {Name: "mplus_auth", Value: "webplayer", Path: "/", Domain: h},
         {Name: "yomvi_permisos", Value: seed, Path: "/", Domain: h},
      })
   }
   return s
}

func (s *Session) authHeader(method, rawURL, token, scheme string, form url.Values) (string, error) {
   u, err := url.Parse(rawURL)
   if err != nil {
      return "", err
   }
   n, ts := nonce(), strconv.FormatInt(time.Now().Unix(), 10)

   p := url.Values{}
   for k, v := range u.Query() {
      p[k] = v
   }
   for k, v := range form {
      p[k] = v
   }
   p.Set(scheme, token) // verbatim
   p.Set("consumer_key", s.Key)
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

   mac := hmac.New(sha1.New, []byte(s.Secret))
   mac.Write([]byte(base))
   sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

   blob := fmt.Sprintf(`consumer_key="%s",nonce="%s",signature_method="HMAC-SHA1",`+
      `signature="%s",timestamp="%s",version="1.0"`, s.Key, n, sig, ts)
   return "OPPlus " + scheme + "=" + token + ",Signature=" +
      base64.StdEncoding.EncodeToString([]byte(blob)), nil
}

// exec adds the browser headers the API expects and returns the body.
func (s *Session) exec(req *http.Request, accept string) ([]byte, error) {
   req.Header.Set("User-Agent", UserAgent)
   req.Header.Set("Origin", Origin)
   req.Header.Set("Referer", Origin+"/")
   if accept != "" {
      req.Header.Set("Accept", accept)
   }
   resp, err := s.HC.Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return body, fmt.Errorf("%s %s: %s: %s",
         req.Method, req.URL.Redacted(), resp.Status, snippet(body))
   }
   return body, nil
}

// signed sends one OPPlus-signed call; only the query string is signed.
func (s *Session) signed(method, rawURL, token string, body []byte) ([]byte, error) {
   var rd io.Reader
   if body != nil {
      rd = bytes.NewReader(body)
   }
   req, err := http.NewRequest(method, rawURL, rd)
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(method, rawURL, token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   if body != nil {
      req.Header.Set("Content-Type", "application/json")
   }
   return s.exec(req, acceptJSON)
}
