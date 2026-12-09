package movistar // session.go

import (
   "bytes"
   "encoding/base64"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "strings"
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

// CachePath lets a maya.Cache store the account number.
func (Account) CachePath() string { return "rosso/provider/movistar/Account" }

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

// InitData exchanges the grant token for the delegated one. One request. Only
// initData's accessToken carries amr=delegation.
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
   // a grant token would carry amr=["password"] and be refused downstream
   if amr, _ := claims(d2.AccessToken)["amr"].([]any); len(amr) == 0 || amr[0] != "delegation" {
      return nil, fmt.Errorf("initData: token not delegated (amr=%v)", amr)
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
