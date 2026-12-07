package movistar

import (
   "bytes"
   "crypto/aes"
   "crypto/cipher"
   "crypto/hmac"
   "crypto/md5"
   "crypto/rand"
   "crypto/sha1"
   "encoding/base64"
   "encoding/hex"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/http/cookiejar"
   "net/url"
   "os"
   "regexp"
   "sort"
   "strconv"
   "strings"
   "time"
)

const (
   confURL     = "https://ver.movistarplus.es/feed/conf.php?id=all"
   tokenURL    = "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token"
   Origin      = "https://ver.movistarplus.es"
   UserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
   acceptJSON  = "application/json, text/javascript, */*; q=0.01"
   clientID    = "491aafabb70d4644954d8fb21e0b93b1"
   clientSec   = "secret"
   deviceClass = "webplayer"
   DeviceID    = "0a4df6ac-e2d4-4f69-a3d4-e000469e9908"
   cacheTTL    = 6 * time.Hour
)

var confRe = regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`)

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

// decrypt is OpenSSL "Salted__" AES-256-CBC keyed by EVP_BytesToKey(md5).
func decrypt(blob []byte, password string) (string, error) {
   salt, ct := []byte(nil), blob
   if bytes.HasPrefix(blob, []byte("Salted__")) && len(blob) >= 16 {
      salt, ct = blob[8:16], blob[16:]
   }
   if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
      return "", fmt.Errorf("ciphertext length %d", len(ct))
   }
   var raw, prev []byte
   for len(raw) < 48 {
      h := md5.New()
      h.Write(prev)
      h.Write([]byte(password))
      h.Write(salt)
      prev = h.Sum(nil)
      raw = append(raw, prev...)
   }
   block, err := aes.NewCipher(raw[:32])
   if err != nil {
      return "", err
   }
   out := make([]byte, len(ct))
   cipher.NewCBCDecrypter(block, raw[32:48]).CryptBlocks(out, ct)
   if n := int(out[len(out)-1]); n >= 1 && n <= 16 && n <= len(out) &&
      bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
      out = out[:len(out)-n]
   }
   return string(out), nil
}

// loadConf returns the ua map and the key-derivation password.
func loadConf(hc *http.Client, file string) (map[string]json.RawMessage, string, error) {
   var c cache
   if b, err := os.ReadFile(file); err == nil &&
      (json.Unmarshal(b, &c) != nil || time.Since(c.At) >= cacheTTL) {
      c = cache{}
   }
   if len(c.Payload) == 0 {
      resp, err := hc.Get(confURL)
      if err != nil {
         return nil, "", err
      }
      b, err := io.ReadAll(resp.Body)
      resp.Body.Close()
      if err != nil {
         return nil, "", err
      }
      m := confRe.FindSubmatch(b)
      if m == nil {
         return nil, "", errors.New("yomvi.setupConf not found")
      }
      c = cache{At: time.Now(), Payload: m[1]}
      if b, err := json.Marshal(c); err == nil {
         os.WriteFile(file, b, 0o600)
      }
   }
   var w struct {
      Config struct {
         Version   string                     `json:"version"`
         Name      string                     `json:"name"`
         Timestamp json.Number                `json:"timestamp"`
         Language  string                     `json:"language"`
         UA        map[string]json.RawMessage `json:"ua"`
      } `json:"config"`
   }
   if err := json.Unmarshal(c.Payload, &w); err != nil {
      return nil, "", err
   }
   k := w.Config
   return k.UA, base64.StdEncoding.EncodeToString(
      []byte(k.Version + k.Name + k.Timestamp.String() + k.Language)), nil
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

// uaValue walks the [[hex chunks, reversed], ...] shape into a plain string.
func uaValue(raw json.RawMessage, password string) (string, error) {
   var s string
   if json.Unmarshal(raw, &s) == nil {
      raw = json.RawMessage(s)
   }
   var segs [][]string
   if json.Unmarshal(raw, &segs) != nil {
      return "", errors.New("unexpected ua shape")
   }
   var out strings.Builder
   for _, seg := range segs {
      var hexStr strings.Builder
      for i := len(seg) - 1; i >= 0; i-- {
         hexStr.WriteString(seg[i])
      }
      blob, err := hex.DecodeString(hexStr.String())
      if err != nil {
         return "", err
      }
      if !bytes.HasPrefix(blob, []byte("Salted__")) {
         d, err := base64.StdEncoding.DecodeString(string(blob))
         if err != nil {
            return "", fmt.Errorf("ua base64: %w", err)
         }
         blob = d
      }
      pt, err := decrypt(blob, password)
      if err != nil {
         return "", err
      }
      out.WriteString(pt)
   }
   return out.String(), nil
}

// Session holds the signing keys, the bearer token and the accountId.
type Session struct {
   HC        *http.Client
   Key       string
   Secret    string
   Token     string
   AccountID string
}

func New(cacheFile string) (*Session, error) {
   jar, _ := cookiejar.New(nil)
   s := &Session{HC: &http.Client{Timeout: 30 * time.Second, Jar: jar}}
   seed := strconv.FormatInt(time.Now().UnixMilli(), 10)
   for _, h := range []string{"ver.movistarplus.es", "wl.movistarplus.es"} {
      jar.SetCookies(&url.URL{Scheme: "https", Host: h, Path: "/"}, []*http.Cookie{
         {Name: "mplus_auth", Value: deviceClass, Path: "/", Domain: h},
         {Name: "yomvi_permisos", Value: seed, Path: "/", Domain: h},
      })
   }
   ua, pw, err := loadConf(s.HC, cacheFile)
   if err != nil {
      return nil, err
   }
   if s.Key, err = uaValue(ua["query"], pw); err != nil {
      return nil, fmt.Errorf("consumer_key: %w", err)
   }
   if s.Secret, err = uaValue(ua["param"], pw); err != nil {
      return nil, fmt.Errorf("consumer_secret: %w", err)
   }
   return s, nil
}

// Login runs the password grant and stores token + accountId.
func (s *Session) Login(user, pass string) (string, error) {
   u := tokenURL + "?deviceClass=" + deviceClass
   form := url.Values{
      "grant_type": {"password"}, "username": {user}, "password": {pass},
      "scope": {"api"}, "client_id": {clientID}, "client_secret": {clientSec},
   }
   req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, u,
      base64.StdEncoding.EncodeToString([]byte(DeviceID+":"+deviceClass)), "Basic", form)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   _, body, err := s.exec(req, acceptJSON)
   if err != nil {
      return "", err
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", err
   }
   s.Token = tk.AccessToken
   s.AccountID, _ = claims(tk.AccessToken)["id"].(string)
   if s.AccountID == "" {
      return "", errors.New("access_token has no accountId claim (id)")
   }
   return tk.AccessToken, nil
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

// exec adds the browser headers the API expects, sends the request and returns
// the response (for its final URL after redirects) plus the body.
func (s *Session) exec(req *http.Request, accept string) (*http.Response, []byte, error) {
   req.Header.Set("User-Agent", UserAgent)
   req.Header.Set("Origin", Origin)
   req.Header.Set("Referer", Origin+"/")
   if accept != "" {
      req.Header.Set("Accept", accept)
   }
   resp, err := s.HC.Do(req)
   if err != nil {
      return nil, nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return resp, nil, err
   }
   if resp.StatusCode/100 != 2 {
      return resp, body, fmt.Errorf("%s %s: %s: %s",
         req.Method, req.URL.Redacted(), resp.Status, snippet(body))
   }
   return resp, body, nil
}

type cache struct {
   At      time.Time       `json:"at"`
   Payload json.RawMessage `json:"payload"`
}
