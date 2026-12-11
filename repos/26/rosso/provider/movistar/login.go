package movistar // login.go

import (
   "bytes"
   "crypto/hmac"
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

// authHeader builds "OPPlus <scheme>=<token>, Signature=<blob>". For Basic the
// token arrives as "user:pass" and is encoded here, since Request.SetBasicAuth
// writes a whole Authorization header and this scheme embeds the credential.
//
// The key pair is the Android client's: MockDateConverter hashes the package
// name with SHA-256 and XORs the truncated hex with six per-function templates,
// and the fragments concatenate to these two values.
//
// The blob is quoted and unspaced. The client sends it unquoted, but the server
// accepts both, and a space after any comma is rejected.
func authHeader(method, rawURL, token, scheme string, form url.Values) (string, error) {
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
   p.Set("consumer_key", "phone_android_2606")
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

   mac := hmac.New(sha1.New, []byte("jQaxkQngGsJALAbawvKFCGvSbwXbklbw"))
   mac.Write([]byte(base))
   sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

   blob := fmt.Sprintf(`consumer_key="%s",nonce="%s",signature_method="HMAC-SHA1",`+
      `signature="%s",timestamp="%s",version="1.0"`,
      "phone_android_2606", n, sig, ts)
   return "OPPlus " + scheme + "=" + token + ", Signature=" +
      base64.StdEncoding.EncodeToString([]byte(blob)), nil
}

func snippet(b []byte) string {
   s := string(b)
   if len(s) > 300 {
      s = s[:300] + "…"
   }
   return s
}

// Account is accountInfo's result: the account number that the cdn token URL
// takes as a path segment. Cached because a cdn refresh can outlive the login.
type Account struct {
   Number string `xml:"number"`
}

// AccountInfo reads the account number the grant token belongs to. One request.
func AccountInfo(g *GrantResult) (*Account, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/phone.android/accountInfo"
   req, err := http.NewRequest(http.MethodGet, rawURL, nil)
   if err != nil {
      return nil, err
   }
   auth, err := authHeader(http.MethodGet, rawURL, g.Token, "Bearer", nil)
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

// CachePath lets a maya.Cache store the account number.
func (Account) CachePath() string { return "rosso/provider/movistar/Account" }

// Device is devices' result: the 32-hex id the grant was not signed with. Only
// initData's body needs it, so it is not cached.
type Device struct {
   ID string
}

// RegisterDevice registers this client. One request.
func RegisterDevice(g *GrantResult) (*Device, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=phone.android"
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return nil, err
   }
   auth, err := authHeader(http.MethodPost, rawURL, g.Token, "Bearer", nil)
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

// GrantResult is the password grant's result. Its token is accepted only by the
// three delegation calls; the CDN refuses it.
type GrantResult struct {
   Token string
}

// Login runs the password grant. One request.
func Login(user, pass string) (*GrantResult, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token"
   form := url.Values{
      "password":      {pass},
      "username":      {user},
      "client_id":     {"491aafabb70d4644954d8fb21e0b93b1"},
      "client_secret": {"secret"},
      "grant_type":    {"password"},
      "scope":         {"api"},
   }
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
   if err != nil {
      return nil, err
   }
   auth, err := authHeader(http.MethodPost, rawURL, "7856d08f-d28a-4138-b309-21085a750d11:phone.android", "Basic", form)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
   return &GrantResult{Token: tk.AccessToken}, nil
}

// LoginResult is initData's result: the delegated token the cdn token and c-token
// services accept. Cached because it outlives the grant.
type LoginResult struct {
   Token string `xml:"token"`
}

// InitData exchanges the grant token for the delegated one. One request.
func InitData(g *GrantResult, a *Account, d *Device) (*LoginResult, error) {
   payload, err := json.Marshal(map[string]any{
      "accountNumber":             a.Number,
      "sessionUserProfile":        0,
      "deviceType":                "ANS_OTT",
      "isKidProfile":              false,
      "streamFormat":              "DASH",
      "streamDRM":                 "Widevine",
      "streamMiscellanea":         "HTTPS",
      "deviceManufacturerProduct": "Android",
      "deviceId":                  d.ID,
   })
   if err != nil {
      return nil, err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true&status=login"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return nil, err
   }
   auth, err := authHeader(http.MethodPost, rawURL, g.Token, "Bearer", nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/json")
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
   return &LoginResult{Token: d2.AccessToken}, nil
}

// CachePath lets a maya.Cache store the delegated token.
func (LoginResult) CachePath() string { return "rosso/provider/movistar/Login" }
