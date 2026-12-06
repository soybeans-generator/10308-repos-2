package main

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
   "flag"
   "fmt"
   "io"
   "log"
   "net/http"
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
   origin      = "https://ver.movistarplus.es"
   uaString    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
   clientID    = "491aafabb70d4644954d8fb21e0b93b1"
   clientSec   = "secret"
   deviceClass = "webplayer"
   deviceID    = "0a4df6ac-e2d4-4f69-a3d4-e000469e9908"
   cacheFile   = "conf.json"
   cacheTTL    = 6 * time.Hour
)

var confRe = regexp.MustCompile(`(?s)yomvi\.setupConf\((\{.*?\})\);`)

// ---------------------------------------------------------------- keys

func decrypt(blob []byte, password string) (string, error) {
   var salt, ct []byte
   if bytes.HasPrefix(blob, []byte("Salted__")) && len(blob) >= 16 {
      salt, ct = blob[8:16], blob[16:]
   } else {
      ct = blob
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

// ---------------------------------------------------------------- main

func main() {
   user := flag.String("user", "", "account email")
   pass := flag.String("pass", "", "account password")
   flag.Parse()
   if *user == "" || *pass == "" {
      flag.Usage()
      os.Exit(2)
   }

   for attempt := 0; attempt < 2; attempt++ {
      s, err := newSession(attempt > 0)
      if err != nil {
         log.Fatal(err)
      }
      tok, err := s.login(*user, *pass)
      if err == nil {
         fmt.Println(tok)
         return
      }
      if attempt == 1 || !strings.Contains(err.Error(), "401") {
         log.Fatal(err)
      }
      log.Print("401 on cached config, refetching")
   }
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

// ua["query"] / ua["param"] are JSON strings: [[hex chunks, reversed], ...]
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
      rev := make([]string, len(seg))
      for i, chunk := range seg {
         rev[len(seg)-1-i] = chunk
      }
      blob, err := hex.DecodeString(strings.Join(rev, ""))
      if err != nil {
         return "", err
      }
      pt, err := decrypt(blob, password)
      if err != nil {
         return "", err
      }
      out.WriteString(pt)
   }
   return out.String(), nil
}

// ---------------------------------------------------------------- config cache

type cache struct {
   At      time.Time       `json:"at"`
   Payload json.RawMessage `json:"payload"`
}

type cfg struct {
   Version, Name, Timestamp, Language string
   UA                                 map[string]json.RawMessage
}

func loadCfg(hc *http.Client, forceFetch bool) (*cfg, error) {
   var c cache
   if !forceFetch {
      if b, err := os.ReadFile(cacheFile); err == nil {
         if json.Unmarshal(b, &c) == nil && time.Since(c.At) < cacheTTL {
            log.Printf("config: cache (%s)", time.Since(c.At).Round(time.Second))
         } else {
            c = cache{}
         }
      }
   }
   if len(c.Payload) == 0 {
      resp, err := hc.Get(confURL)
      if err != nil {
         return nil, err
      }
      body, err := io.ReadAll(resp.Body)
      resp.Body.Close()
      if err != nil {
         return nil, err
      }
      m := confRe.FindSubmatch(body)
      if m == nil {
         return nil, errors.New("yomvi.setupConf not found")
      }
      c = cache{At: time.Now(), Payload: m[1]}
      if b, err := json.Marshal(c); err == nil {
         os.WriteFile(cacheFile, b, 0o600)
      }
      log.Print("config: fetched")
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
      return nil, err
   }
   return &cfg{w.Config.Version, w.Config.Name, w.Config.Timestamp.String(),
      w.Config.Language, w.Config.UA}, nil
}

// ---------------------------------------------------------------- signer

type session struct {
   hc          *http.Client
   key, secret string
}

func newSession(forceFetch bool) (*session, error) {
   hc := &http.Client{Timeout: 20 * time.Second}
   c, err := loadCfg(hc, forceFetch)
   if err != nil {
      return nil, err
   }
   pw := base64.StdEncoding.EncodeToString(
      []byte(c.Version + c.Name + c.Timestamp + c.Language))
   k, err := uaValue(c.UA["query"], pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_key: %w", err)
   }
   s, err := uaValue(c.UA["param"], pw)
   if err != nil {
      return nil, fmt.Errorf("consumer_secret: %w", err)
   }
   log.Printf("config: v%s consumer_key=%s", c.Version, k)
   return &session{hc, k, s}, nil
}

func (s *session) authHeader(method, rawURL, token, scheme string, form url.Values) (string, error) {
   u, err := url.Parse(rawURL)
   if err != nil {
      return "", err
   }
   n, ts := nonce(), strconv.FormatInt(time.Now().Unix(), 10)

   p := map[string]string{}
   for k, v := range form {
      p[k] = v[0]
   }
   for k, v := range u.Query() {
      p[k] = v[0]
   }
   p[scheme] = token // verbatim
   p["consumer_key"], p["nonce"] = s.key, n
   p["signature_method"], p["timestamp"], p["version"] = "HMAC-SHA1", ts, "1.0"

   // values whose decoded form contains '@' are double-encoded
   for k, v := range p {
      if d, err := url.QueryUnescape(v); err == nil && strings.Contains(d, "@") {
         p[k] = url.QueryEscape(d)
      }
   }

   keys := make([]string, 0, len(p))
   for k := range p {
      keys = append(keys, k)
   }
   sort.Strings(keys)
   pairs := make([]string, len(keys))
   for i, k := range keys {
      pairs[i] = url.QueryEscape(k) + "%3D" + url.QueryEscape(p[k])
   }
   base := method + "&" + url.QueryEscape(u.Host+u.Path) + "&" + strings.Join(pairs, "%26")

   mac := hmac.New(sha1.New, []byte(s.secret))
   mac.Write([]byte(base))
   sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

   blob := fmt.Sprintf(`consumer_key="%s",nonce="%s",signature_method="HMAC-SHA1",`+
      `signature="%s",timestamp="%s",version="1.0"`, s.key, n, sig, ts)
   return "OPPlus " + scheme + "=" + token + ",Signature=" +
      base64.StdEncoding.EncodeToString([]byte(blob)), nil
}

func (s *session) login(user, pass string) (string, error) {
   u := tokenURL + "?deviceClass=" + deviceClass
   form := url.Values{
      "grant_type": {"password"}, "username": {user}, "password": {pass},
      "scope": {"api"}, "client_id": {clientID}, "client_secret": {clientSec},
   }
   req, err := http.NewRequest("POST", u, strings.NewReader(form.Encode()))
   if err != nil {
      return "", err
   }
   h, err := s.authHeader("POST", u,
      base64.StdEncoding.EncodeToString([]byte(deviceID+":"+deviceClass)), "Basic", form)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", h)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
   req.Header.Set("Origin", origin)
   req.Header.Set("Referer", origin+"/")
   req.Header.Set("User-Agent", uaString)

   resp, err := s.hc.Do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode != http.StatusOK {
      return "", fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
   }
   var tk struct {
      AccessToken string `json:"access_token"`
      TokenType   string `json:"token_type"`
      ExpiresIn   int    `json:"expires_in"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", err
   }
   log.Printf("token_type=%s expires_in=%ds", tk.TokenType, tk.ExpiresIn)
   return tk.AccessToken, nil
}
