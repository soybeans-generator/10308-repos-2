package movistar // content.go

import (
   "bytes"
   "crypto/aes"
   "crypto/cipher"
   "crypto/md5"
   "encoding/base64"
   "encoding/hex"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "regexp"
   "strconv"
   "strings"
)

// ParseID accepts a bare id or a /ficha?id=... URL.
func ParseID(in string) (string, error) {
   if isNum(in) {
      return in, nil
   }
   if u, err := url.Parse(in); err == nil {
      if v := u.Query().Get("id"); isNum(v) {
         return v, nil
      }
   }
   return "", fmt.Errorf("no content id in %q", in)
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

func isNum(s string) bool {
   _, err := strconv.ParseUint(s, 10, 64)
   return err == nil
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

// Track is what the licence call needs from the ficha. It is a separate value
// because the login token expires long before the manifest does.
type Track struct {
   Tcdn       string `xml:"tcdn"`
   ContentID  string `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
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

// ContentToken authorises one content id, keyed on casId (typ:"ContentAuthZ").
// One request. The result is what License sends as its header.
func (s *Session) ContentToken() error {
   if s.Account == nil || s.Account.Token == "" {
      return errors.New("login first")
   }
   if s.ContentID == "" || s.CasID == "" {
      return errors.New("call Ficha first: no contentId/casId")
   }

   payload, err := json.Marshal(map[string]any{
      "casId":      s.CasID,
      "contentId":  s.ContentID,
      "streamType": s.StreamType,
   })
   if err != nil {
      return err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return err
   }
   req.Header.Set("Content-Type", "application/json")
   auth, err := s.authHeader(http.MethodPost, rawURL, s.Account.Token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("c-token: %s: %s", resp.Status, snippet(body))
   }
   var tok struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tok); err != nil {
      return fmt.Errorf("c-token: %w", err)
   }
   if tok.AccessToken == "" {
      return errors.New("c-token: empty access_token")
   }
   s.ContentAuth = tok.AccessToken
   return nil
}

// License posts a Widevine challenge and returns the licence as the server sent
// it (a signed Widevine licence, to be handed straight to the CDM). One
// request. ContentToken must have run first. The header name is plural; the
// singular form is answered with a 401.
func (s *Session) License(challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   if s.ContentAuth == "" {
      return nil, errors.New("call ContentToken first")
   }
   req, err := http.NewRequest(http.MethodPost,
      "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses",
      bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set("nv-authorizations", s.ContentAuth)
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

// Ficha reads the content page and records the manifest URL and the ids the
// licence needs. One request. It asks ver directly rather than wl: Go drops
// Cookie when a redirect crosses hosts, and the wl hop
// (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, landing on
// /login with no datos_ficha.
func (s *Session) Ficha(rawID string) error {
   id, err := ParseID(rawID)
   if err != nil {
      return err
   }
   q := url.Values{"id": {id}}
   req, err := http.NewRequest(http.MethodGet, "https://ver.movistarplus.es/ficha?"+q.Encode(), nil)
   if err != nil {
      return err
   }
   req.Header.Add("Cookie", "mplus_auth=webplayer")
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("ficha: %s: %s", resp.Status, snippet(body))
   }
   loc := regexp.MustCompile(`datos_ficha\s*=\s*\{`).FindIndex(body)
   if loc == nil {
      return errors.New("datos_ficha not found (login page?)")
   }
   var d fichaData
   // Decoder reads one value and stops at the matching brace; trailing HTML ignored.
   if err := json.NewDecoder(bytes.NewReader(body[loc[1]-1:])).Decode(&d); err != nil {
      return fmt.Errorf("datos_ficha: %w", err)
   }
   if len(d.VodItems) == 0 {
      return errors.New("no VodItems: not playable or not entitled")
   }
   vi := d.VodItems[0]
   if s.Manifest = vi.UrlVideo; s.Manifest == "" {
      s.Manifest = vi.UrlsVideo.Dash
   }
   if s.Manifest == "" {
      return errors.New("no dash manifest url")
   }
   s.ContentID, s.CasID, s.StreamType = id, vi.CasId, vi.StreamType
   return nil
}

// CdnToken refreshes the x-tcdn-token that the manifest host requires. One
// request. The account number is a path segment here, so unlike the other
// endpoints it cannot be dropped.
func (s *Session) CdnToken() error {
   if s.Account == nil || s.Account.AccountNumber == "" {
      return errors.New("login first")
   }
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh", s.Account.AccountNumber)
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, s.Account.Token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("cdn token: %s: %s", resp.Status, snippet(body))
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return fmt.Errorf("cdn token: %w", err)
   }
   if tk.AccessToken == "" {
      return errors.New("cdn token: empty access_token")
   }
   s.Tcdn = tk.AccessToken
   return nil
}
