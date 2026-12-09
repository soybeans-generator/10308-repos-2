package movistar // config.go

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
   "regexp"
   "strings"
)

const configURL = "https://ver.movistarplus.es/feed/conf.php?id=all"

var configRe = regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`)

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
   Version   string      `xml:"version"   json:"version"`
   Name      string      `xml:"name"      json:"name"`
   Timestamp json.Number `xml:"timestamp" json:"timestamp"`
   Language  string      `xml:"language"  json:"language"`
   UA        struct {
      Param string `xml:"param" json:"param"`
      Query string `xml:"query" json:"query"`
   } `xml:"ua" json:"ua"`
}

// FetchConfig retrieves feed/conf.php and returns the config it carries. One
// request.
func FetchConfig() (*Config, error) {
   req, err := http.NewRequest(http.MethodGet, configURL, nil)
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
   m := configRe.FindSubmatch(body)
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
      []byte(c.Version + c.Name + c.Timestamp.String() + c.Language))
   key, err := uaValue(json.RawMessage(c.UA.Query), pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_key: %w", err)
   }
   sec, err := uaValue(json.RawMessage(c.UA.Param), pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_secret: %w", err)
   }
   return New(key, sec), nil
}
