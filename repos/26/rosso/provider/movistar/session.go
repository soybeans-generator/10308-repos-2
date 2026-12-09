package movistar // session.go

import (
   "bytes"
   "crypto/hmac"
   "crypto/rand"
   "crypto/sha1"
   "encoding/base64"
   "encoding/json"
   "errors"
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

// Do logs the request and sends it with http.DefaultClient.
func Do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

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

// Account is what Login hands back; Token is the delegated one.
type Account struct {
   AccountNumber string `xml:"accountNumber"`
   DeviceID      string `xml:"deviceId"`
   Profile       string `xml:"profile"`
   Token         string `xml:"token"`
}

// Session holds the signing keys, the delegated token and the account state.
// It is a cache value: --email/--password writes it and every later command
// reads it, so the keys are derived once instead of on each run. The fields
// tagged "-" are per-content or short lived and are never persisted.
type Session struct {
   Key           string `xml:"key"`
   Secret        string `xml:"secret"`
   Token         string `xml:"token"`
   AccountNumber string `xml:"accountNumber"`
   Profile       string `xml:"profile"` // from initData, used as id_perfil on the ficha
   ContentID     string `xml:"-"`       // set by Ficha
   CasID         string `xml:"-"`       // set by Ficha, VodItems[0].CasId
   StreamType    string `xml:"-"`       // set by Ficha, VodItems[0].streamType
   Manifest      string `xml:"-"`       // set by Ficha, VodItems[0].UrlVideo
   Tcdn          string `xml:"-"`       // set by CdnToken
   ContentAuth   string `xml:"-"`       // set by ContentToken
}

// AccountInfo reads the account number the grant token belongs to. One request.
func (s *Session) AccountInfo(token string) (*Account, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/webplayer/accountInfo?legacy=true"
   req, err := http.NewRequest(http.MethodGet, rawURL, nil)
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(http.MethodGet, rawURL, token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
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
   return &Account{AccountNumber: info.Ofertas[0].AccountNumber}, nil
}

// Adopt copies a finished login into the session.
func (s *Session) Adopt(a *Account) {
   s.Token, s.AccountNumber, s.Profile = a.Token, a.AccountNumber, a.Profile
}

// CachePath lets a maya.Cache store the login and the derived keys.
func (*Session) CachePath() string { return "rosso/provider/movistar/Session" }

// Grant runs the password grant. One request. It returns a token that only the
// delegation calls accept; the CDN refuses it (401 40105).
func (s *Session) Grant(user, pass string) (string, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token?deviceClass=webplayer"
   form := url.Values{
      "grant_type":    {"password"},
      "username":      {user},
      "password":      {pass},
      "scope":         {"api"},
      "client_id":     {"491aafabb70d4644954d8fb21e0b93b1"},
      "client_secret": {"secret"},
   }
   auth, err := s.authHeader(http.MethodPost, rawURL,
      "0a4df6ac-e2d4-4f69-a3d4-e000469e9908:webplayer", "Basic", form)
   if err != nil {
      return "", err
   }
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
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
      return "", fmt.Errorf("grant: %s: %s", resp.Status, snippet(body))
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", fmt.Errorf("grant: %w", err)
   }
   if tk.AccessToken == "" {
      return "", errors.New("grant: empty access_token")
   }
   return tk.AccessToken, nil
}

// InitData exchanges the grant token for the delegated one. One request. Only
// initData's accessToken carries amr=delegation.
func (s *Session) InitData(token, accountNumber, deviceID string) (*Account, error) {
   payload, err := json.Marshal(map[string]any{
      "accountNumber": accountNumber, "sessionUserProfile": 0,
      "isKidProfile": false, "deviceId": deviceID,
      "streamMiscellanea": "HTTPS", "deviceManufacturerProduct": "Firefox",
      "streamDRM": "Widevine", "streamFormat": "DASH",
   })
   if err != nil {
      return nil, err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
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
   var d struct {
      AccessToken string `json:"accessToken"`
      Profile     string `json:"id_perfil"`
   }
   if err := json.Unmarshal(body, &d); err != nil {
      return nil, fmt.Errorf("initData: %w", err)
   }
   // a grant token would carry amr=["password"] and be refused downstream
   if amr, _ := claims(d.AccessToken)["amr"].([]any); len(amr) == 0 || amr[0] != "delegation" {
      return nil, fmt.Errorf("initData: token not delegated (amr=%v)", amr)
   }
   return &Account{
      AccountNumber: accountNumber,
      DeviceID:      deviceID,
      Profile:       d.Profile,
      Token:         d.AccessToken,
   }, nil
}

// RegisterDevice registers this client and returns the 32-hex device id, which
// is not the UUID the grant was signed with. One request.
func (s *Session) RegisterDevice(token, accountNumber string) (string, error) {
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=webplayer&accountId=%s", accountNumber)
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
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
      return "", fmt.Errorf("devices: %s: %s", resp.Status, snippet(body))
   }
   var id string
   if err := json.Unmarshal(body, &id); err != nil || id == "" {
      return "", fmt.Errorf("devices: no deviceId (%v)", err)
   }
   return id, nil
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
