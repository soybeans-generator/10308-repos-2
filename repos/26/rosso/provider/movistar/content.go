package movistar // content.go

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
   "net/url"
   "regexp"
   "sort"
   "strconv"
   "strings"
   "time"
)

// License posts a Widevine challenge and returns the licence as the server sent
// it (a signed Widevine licence, to be handed straight to the CDM). One
// request, unsigned: auth is ContentToken's result. The header name is plural;
// the singular form is answered with a 401.
func License(auth string, challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   req, err := http.NewRequest(http.MethodPost,
      "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses",
      bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set("nv-authorizations", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   lic, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("licence: %s: %s", resp.Status, snippet(lic))
   }
   return lic, nil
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

// Track is the ficha's result: the manifest URL and the ids the licence call
// needs. Everything here comes from one response.
type Track struct {
   ContentID  int    `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
   Manifest   string `xml:"manifest"`
}

// Ficha reads the content page and returns the manifest URL and the ids the
// licence needs. One request, unsigned: the page needs nothing but the
// permission cookie. It asks ver directly rather than wl: Go drops Cookie when
// a redirect crosses hosts, and the wl hop
// (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, landing on
// /login with no datos_ficha.
func Ficha(id int) (*Track, error) {
   q := url.Values{"id": {strconv.Itoa(id)}}
   req, err := http.NewRequest(http.MethodGet, "https://ver.movistarplus.es/ficha?"+q.Encode(), nil)
   if err != nil {
      return nil, err
   }
   req.Header.Add("Cookie", "mplus_auth=webplayer")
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
      return nil, fmt.Errorf("ficha: %s: %s", resp.Status, snippet(body))
   }
   loc := regexp.MustCompile(`datos_ficha\s*=\s*\{`).FindIndex(body)
   if loc == nil {
      return nil, errors.New("datos_ficha not found (login page?)")
   }
   var d fichaData
   // Decoder reads one value and stops at the matching brace; trailing HTML ignored.
   if err := json.NewDecoder(bytes.NewReader(body[loc[1]-1:])).Decode(&d); err != nil {
      return nil, fmt.Errorf("datos_ficha: %w", err)
   }
   if len(d.VodItems) == 0 {
      return nil, errors.New("no VodItems: not playable or not entitled")
   }
   vi := d.VodItems[0]
   t := &Track{ContentID: id, CasID: vi.CasId, StreamType: vi.StreamType}
   if t.Manifest = vi.UrlVideo; t.Manifest == "" {
      t.Manifest = vi.UrlsVideo.Dash
   }
   if t.Manifest == "" {
      return nil, errors.New("no dash manifest url")
   }
   return t, nil
}

// CachePath lets a maya.Cache store the resolved track.
func (Track) CachePath() string { return "rosso/provider/movistar/Track" }

type fichaData struct {
   VodItems []struct {
      UrlVideo   string `json:"UrlVideo"`
      CasId      string `json:"CasId"`
      StreamType string `json:"streamType"`
      UrlsVideo  struct {
         Dash string `json:"dash"`
      } `json:"UrlsVideo"`
   } `json:"VodItems"`
}

// authHeader builds "OPPlus <scheme>=<token>,Signature=<blob>". For Basic the
// token arrives as "user:pass" and is encoded here, since Request.SetBasicAuth
// writes a whole Authorization header and this scheme embeds the credential.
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

// CdnToken refreshes the x-tcdn-token the manifest host requires. One request.
// Returns the token alone: it is short lived, so it is not cached with the track.
func (s *Session) CdnToken(a *Account, l *Login) (string, error) {
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh", a.Number)
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, l.Token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode/100 != 2 {
      return "", fmt.Errorf("cdn token: %s: %s", resp.Status, snippet(body))
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", fmt.Errorf("cdn token: %w", err)
   }
   if tk.AccessToken == "" {
      return "", errors.New("cdn token: empty access_token")
   }
   return tk.AccessToken, nil
}

// ContentToken authorises one content id, keyed on casId (typ:"ContentAuthZ").
// One request. The result is what License sends as its header. The body takes
// contentId as a string, which is how the player sends it.
func (s *Session) ContentToken(l *Login, t *Track) (string, error) {
   payload, err := json.Marshal(map[string]any{
      "casId":      t.CasID,
      "contentId":  strconv.Itoa(t.ContentID),
      "streamType": t.StreamType,
   })
   if err != nil {
      return "", err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return "", err
   }
   req.Header.Set("Content-Type", "application/json")
   auth, err := s.authHeader(http.MethodPost, rawURL, l.Token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode/100 != 2 {
      return "", fmt.Errorf("c-token: %s: %s", resp.Status, snippet(body))
   }
   var tok struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tok); err != nil {
      return "", fmt.Errorf("c-token: %w", err)
   }
   if tok.AccessToken == "" {
      return "", errors.New("c-token: empty access_token")
   }
   return tok.AccessToken, nil
}
