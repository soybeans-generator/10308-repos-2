package movistar // conf.go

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
   "os"
   "path/filepath"
   "regexp"
   "strings"
   "time"
)

const confURL = "https://ver.movistarplus.es/feed/conf.php?id=all"

var confRe = regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`)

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
//
// There is no expiry. The payload is stamped per release and served unchanged
// between releases: both captures carry version 26.06.300 with
// timestamp 1795448364732 (2026-11-23) and the same script cache buster
// 1795448406-26.06.300.00-1464ffe, 15 days apart. The max-age values on the
// response (266 and 300 seconds) describe CDN freshness, not how long the body
// stays valid. It stops being valid when the consumer key behind it rotates, and
// the symptom of that is a 401 on the first signed call, not the passage of time.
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
// the file is missing or unreadable. Delete the cached file to force a refetch
// after a release rotates the consumer key.
func LoadConf(dir string) (*Conf, error) {
   path := filepath.Join(dir, Conf{}.CachePath())
   b, err := os.ReadFile(path)
   if err != nil && !os.IsNotExist(err) {
      return nil, err
   }
   if err == nil {
      var cached Conf
      if xml.Unmarshal(b, &cached) == nil && cached.Payload != "" {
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
