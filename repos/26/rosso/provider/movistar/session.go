package movistar // session.go

import (
   "bytes"
   "crypto/aes"
   "crypto/cipher"
   "crypto/hmac"
   "crypto/md5"
   "crypto/sha1"
   "encoding/base64"
   "encoding/hex"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "regexp"
   "sort"
   "strconv"
   "strings"
   "time"
)

// Do logs the request and sends it with http.DefaultClient.
func Do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

// decrypt is OpenSSL "Salted__" AES-256-CBC keyed by EVP_BytesToKey(md5).
func decrypt(blob []byte, password string) (string, error) {
   var salt []byte
   if bytes.HasPrefix(blob, []byte("Salted__")) && len(blob) >= 16 {
      salt = blob[8:16]
      blob = blob[16:]
   }
   if len(blob) == 0 || len(blob)%aes.BlockSize != 0 {
      return "", fmt.Errorf("ciphertext length %d", len(blob))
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
   out := make([]byte, len(blob))
   cipher.NewCBCDecrypter(block, raw[32:48]).CryptBlocks(out, blob)
   if n := int(out[len(out)-1]); n >= 1 && n <= 16 && n <= len(out) &&
      bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
      out = out[:len(out)-n]
   }
   return string(out), nil
}

func snippet(b []byte) string {
   s := string(b)
   if len(s) > 300 {
      s = s[:300] + "…"
   }
   return s
}

// uaValue walks the [[hex chunks, reversed], ...] shape into a plain string.
func uaValue(raw string, password string) (string, error) {
   var segs [][]string
   if json.Unmarshal([]byte(raw), &segs) != nil {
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

// Account is accountInfo's result: the account number that the cdn token URL
// takes as a path segment. Cached because a cdn refresh can outlive the login.
type Account struct {
   Number string `xml:"number"`
}

// CachePath lets a maya.Cache store the account number.
func (Account) CachePath() string { return "rosso/provider/movistar/Account" }

// Config is the part of feed/conf.php the signer needs. It is a cache value, so
// callers store it like any other.
//
// There is no expiry. The payload is stamped per release and served unchanged
// between releases: both captures carry version 26.06.300 with
// timestamp 1795448364732 (2026-11-23) and the same script cache buster
// 1795448406-26.06.300.00-1464ffe, 15 days apart. The max-age values on the
// response (266 and 300 seconds) describe CDN freshness, not how long the body
// stays valid. It stops being valid when the consumer key behind it rotates, and
// the symptom of that is a 401 on the first signed call, not the passage of time.
//
// UA is a struct rather than the payload's map because encoding/xml, which the
// cache uses, cannot marshal maps; only these two entries are ever read.
type Config struct {
   Version   string `xml:"version"   json:"version"`
   Name      string `xml:"name"      json:"name"`
   Timestamp string `xml:"timestamp" json:"timestamp"`
   Language  string `xml:"language"  json:"language"`
   UA        struct {
      Param string `xml:"param" json:"param"`
      Query string `xml:"query" json:"query"`
   } `xml:"ua" json:"ua"`
}

// FetchConfig retrieves feed/conf.php and returns the config it carries. One
// request.
func FetchConfig() (*Config, error) {
   req, err := http.NewRequest(http.MethodGet,
      "https://ver.movistarplus.es/feed/conf.php?id=all", nil)
   if err != nil {
      return nil, err
   }
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("feed/conf.php: %s", resp.Status)
   }
   m := regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`).FindSubmatch(body)
   if m == nil {
      return nil, errors.New("yomvi.setupConf not found")
   }
   var w struct {
      Config Config `json:"config"`
   }
   if err := json.Unmarshal(m[1], &w); err != nil {
      return nil, fmt.Errorf("config: %w", err)
   }
   return &w.Config, nil
}

func (Config) CachePath() string { return "rosso/provider/movistar/Config" }

// Session decrypts the consumer key and secret and returns a session that signs
// with them.
func (c *Config) Session() (*Session, error) {
   pw := base64.StdEncoding.EncodeToString(
      []byte(c.Version + c.Name + c.Timestamp + c.Language))
   key, err := uaValue(c.UA.Query, pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_key: %w", err)
   }
   sec, err := uaValue(c.UA.Param, pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_secret: %w", err)
   }
   return &Session{Key: key, Secret: sec}, nil
}

// Device is devices' result: the 32-hex id the grant was not signed with. Only
// initData's body needs it, so it is not cached.
type Device struct {
   ID string
}

// Grant is the password grant's result. Its token is accepted only by the three
// delegation calls; the CDN refuses it (401 40105).
type Grant struct {
   Token string
}

// Login is initData's result: the delegated token the cdn token and c-token
// services accept. Cached because it outlives the grant.
type Login struct {
   Token string `xml:"token"`
}

// CachePath lets a maya.Cache store the delegated token.
func (Login) CachePath() string { return "rosso/provider/movistar/Login" }

// Session is the signing keys and nothing else; Config.Session derives them.
type Session struct {
   Key    string `xml:"key"`
   Secret string `xml:"secret"`
}

// AccountInfo reads the account number the grant token belongs to. One request.
func (s *Session) AccountInfo(g *Grant) (*Account, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/webplayer/accountInfo"
   req, err := http.NewRequest(http.MethodGet, rawURL, nil)
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(http.MethodGet, rawURL, g.Token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("accountInfo: %s: %s", resp.Status, snippet(body))
   }
   var info struct {
      Ofertas []struct {
         AccountNumber string `json:"accountNumber"`
      } `json:"ofertas"`
   }
   if err := json.Unmarshal(body, &info); err != nil {
      return nil, fmt.Errorf("accountInfo: %w", err)
   }
   if len(info.Ofertas) == 0 || info.Ofertas[0].AccountNumber == "" {
      return nil, errors.New("accountInfo: no accountNumber")
   }
   return &Account{Number: info.Ofertas[0].AccountNumber}, nil
}

// CachePath lets a maya.Cache store the derived keys.
func (*Session) CachePath() string { return "rosso/provider/movistar/Session" }

// Grant runs the password grant. One request.
func (s *Session) Grant(user, pass string) (*Grant, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token"
   form := url.Values{
      "username":      {user},
      "password":      {pass},
      "grant_type":    {"password"},
      "scope":         {"api"},
      "client_id":     {"491aafabb70d4644954d8fb21e0b93b1"},
      "client_secret": {"secret"},
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, "0a4df6ac-e2d4-4f69-a3d4-e000469e9908:webplayer", "Basic", form)
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("grant: %s: %s", resp.Status, snippet(body))
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return nil, fmt.Errorf("grant: %w", err)
   }
   if tk.AccessToken == "" {
      return nil, errors.New("grant: empty access_token")
   }
   return &Grant{Token: tk.AccessToken}, nil
}

// InitData exchanges the grant token for the delegated one. One request.
func (s *Session) InitData(g *Grant, d *Device) (*Login, error) {
   payload, err := json.Marshal(map[string]any{"deviceId": d.ID})
   if err != nil {
      return nil, err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/json")
   auth, err := s.authHeader(http.MethodPost, rawURL, g.Token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("initData: %s: %s", resp.Status, snippet(body))
   }
   var d2 struct {
      AccessToken string `json:"accessToken"`
   }
   if err := json.Unmarshal(body, &d2); err != nil {
      return nil, fmt.Errorf("initData: %w", err)
   }
   if d2.AccessToken == "" {
      return nil, errors.New("initData: empty accessToken")
   }
   return &Login{Token: d2.AccessToken}, nil
}

// RegisterDevice registers this client. One request.
func (s *Session) RegisterDevice(g *Grant) (*Device, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=webplayer"
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, g.Token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("devices: %s: %s", resp.Status, snippet(body))
   }
   var id string
   if err := json.Unmarshal(body, &id); err != nil || id == "" {
      return nil, fmt.Errorf("devices: no deviceId (%v)", err)
   }
   return &Device{ID: id}, nil
}

// authHeader builds "OPPlus <scheme>=<token>,Signature=<blob>". For Basic the
// token arrives as "user:pass" and is encoded here, since Request.SetBasicAuth
// writes a whole Authorization header and this scheme embeds the credential.
//
// nonce is constant: every captured call carries a different one and all are
// accepted, so the server only checks that the value in the base string matches
// the one in the header. timestamp is still real, since a stale one would be a
// replay the server can reject on its own terms.
func (s *Session) authHeader(method, rawURL, token, scheme string, form url.Values) (string, error) {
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
