package movistar

import (
   "bytes"
   "crypto/aes"
   "crypto/cipher"
   "crypto/md5"
   "encoding/base64"
   "encoding/hex"
   "encoding/json"
   "encoding/xml"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "os"
   "path/filepath"
   "regexp"
   "strconv"
   "strings"
   "time"
)

const (
   confURL  = "https://ver.movistarplus.es/feed/conf.php?id=all"
   cacheTTL = 6 * time.Hour
)

const (
   cTokenURL  = "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   licenseURL = "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses"
   licenseHdr = "nv-authorizations"
)

const (
   // ficha_sintitulo from conf.php. Asking ver directly keeps the permission
   // cookie: Go drops Cookie when a redirect crosses hosts, and the wl hop
   // (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, which lands
   // on /login and yields no datos_ficha.
   fichaURL = "https://ver.movistarplus.es/ficha/"
   tcdnURL  = "https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh"
)

var confRe = regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`)

var fichaRe = regexp.MustCompile(`datos_ficha\s*=\s*\{`)

// ParseID accepts a bare id or a /ficha?id=... URL.
func ParseID(in string) (string, error) {
   in = strings.TrimSpace(in)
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

// Conf is the consumer-key source: the feed/conf.php payload and when it was
// fetched. It is a cache value, so callers store it like any other.
type Conf struct {
   At      time.Time `xml:"at"`
   Payload string    `xml:"payload"`
}

// FetchConf retrieves and parses the config payload. One request.
func FetchConf() (*Conf, error) {
   req, err := http.NewRequest(http.MethodGet, confURL, nil)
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
      return nil, fmt.Errorf("conf.php: %s", resp.Status)
   }
   m := confRe.FindSubmatch(body)
   if m == nil {
      return nil, errors.New("yomvi.setupConf not found")
   }
   return &Conf{At: time.Now(), Payload: string(m[1])}, nil
}

// LoadConf returns the config stored in dir, fetching and writing it there when
// the file is absent, unreadable or stale.
func LoadConf(dir string) (*Conf, error) {
   path := filepath.Join(dir, Conf{}.CachePath())
   b, err := os.ReadFile(path)
   if err != nil && !os.IsNotExist(err) {
      return nil, err
   }
   if err == nil {
      var cached Conf
      if xml.Unmarshal(b, &cached) == nil && !cached.Expired() {
         return &cached, nil
      }
   }
   fresh, err := FetchConf()
   if err != nil {
      return nil, err
   }
   if b, err := xml.Marshal(fresh); err == nil {
      os.WriteFile(path, b, 0o600)
   }
   return fresh, nil
}

func (Conf) CachePath() string { return "rosso/provider/movistar/Conf" }

func (c *Conf) Expired() bool { return time.Since(c.At) >= cacheTTL }

// Restore returns a session for a previously stored login.
func (c *Conf) Restore(a Account) (*Session, error) {
   s, err := c.Session()
   if err != nil {
      return nil, err
   }
   s.Token, s.AccountNumber, s.Profile = a.Token, a.AccountNumber, a.Profile
   return s, nil
}

// Session decrypts the keys and returns a session that signs with them.
func (c *Conf) Session() (*Session, error) {
   key, sec, err := c.keys()
   if err != nil {
      return nil, err
   }
   return New(key, sec), nil
}

// keys decrypts the consumer key and secret from the payload.
func (c *Conf) keys() (string, string, error) {
   var w struct {
      Config struct {
         Version   string                     `json:"version"`
         Name      string                     `json:"name"`
         Timestamp json.Number                `json:"timestamp"`
         Language  string                     `json:"language"`
         UA        map[string]json.RawMessage `json:"ua"`
      } `json:"config"`
   }
   if err := json.Unmarshal([]byte(c.Payload), &w); err != nil {
      return "", "", err
   }
   k := w.Config
   pw := base64.StdEncoding.EncodeToString(
      []byte(k.Version + k.Name + k.Timestamp.String() + k.Language))
   key, err := uaValue(k.UA["query"], pw)
   if err != nil {
      return "", "", fmt.Errorf("consumer_key: %w", err)
   }
   sec, err := uaValue(k.UA["param"], pw)
   if err != nil {
      return "", "", fmt.Errorf("consumer_secret: %w", err)
   }
   return key, sec, nil
}

// Track is what the manifest and the licence need once the ficha has been read.
// It is a separate value because the login token expires long before the
// manifest URL does.
type Track struct {
   Tcdn       string `xml:"tcdn"`
   ContentID  string `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
   Manifest   string `xml:"manifest"`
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
   if s.Token == "" {
      return errors.New("login first")
   }
   if s.ContentID == "" || s.CasID == "" {
      return errors.New("call Ficha first: no contentId/casId")
   }
   payload, err := json.Marshal(map[string]any{
      "casId": s.CasID, "contentId": s.ContentID,
      "streamType": s.StreamType, "storable": false,
   })
   if err != nil {
      return err
   }
   body, err := s.signed(http.MethodPost, cTokenURL, s.Token, payload)
   if err != nil {
      return fmt.Errorf("c-token: %w", err)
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
// request. ContentToken must have run first.
func (s *Session) License(challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   if s.ContentAuth == "" {
      return nil, errors.New("call ContentToken first")
   }
   req, err := http.NewRequest(http.MethodPost, licenseURL, bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set(licenseHdr, s.ContentAuth)
   req.Header.Set("Content-Type", "application/octet-stream")
   lic, err := s.exec(req, "*/*")
   if err != nil {
      return nil, fmt.Errorf("licence: %w", err)
   }
   return lic, nil
}

// Ficha reads the content page and records the manifest URL and the ids the
// licence needs. One request.
func (s *Session) Ficha(rawID string) error {
   id, err := ParseID(rawID)
   if err != nil {
      return err
   }
   q := url.Values{"id": {id}, "origin": {"WEB"}}
   if s.Profile != "" {
      q.Set("id_perfil", s.Profile)
   }
   req, err := http.NewRequest(http.MethodGet, fichaURL+"?"+q.Encode(), nil)
   if err != nil {
      return err
   }
   body, err := s.exec(req, "text/html,application/xhtml+xml,*/*;q=0.8")
   if err != nil {
      return err
   }
   loc := fichaRe.FindIndex(body)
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
// request.
func (s *Session) CdnToken() error {
   if s.AccountNumber == "" {
      return errors.New("login first")
   }
   body, err := s.signed(http.MethodPost, fmt.Sprintf(tcdnURL, s.AccountNumber), s.Token, []byte("{}"))
   if err != nil {
      return fmt.Errorf("cdn token: %w", err)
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

// Track returns the cached-value form of what the session holds.
func (s *Session) Track() Track {
   return Track{
      Tcdn:       s.Tcdn,
      ContentID:  s.ContentID,
      CasID:      s.CasID,
      StreamType: s.StreamType,
      Manifest:   s.Manifest,
   }
}

// Restore copies a cached Track back into the session so the licence call can
// run without reading the ficha again.
func (s *Session) Restore(t Track) {
   s.Tcdn, s.ContentID, s.CasID = t.Tcdn, t.ContentID, t.CasID
   s.StreamType, s.Manifest = t.StreamType, t.Manifest
}
