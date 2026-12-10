package movistar // login.go

import (
   "bytes"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "strings"
)

// Account is accountInfo's result: the account number that the cdn token URL
// takes as a path segment. Cached because a cdn refresh can outlive the login.
type Account struct {
   Number string `xml:"number"`
}

// AccountInfo reads the account number the grant token belongs to. One request.
func AccountInfo(g *GrantResult) (*Account, error) {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/phone.android/accountInfo?legacy=true"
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
func RegisterDevice(g *GrantResult, a *Account) (*Device, error) {
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?accountId=%s&deviceType=phone.android", a.Number)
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
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token?deviceClass=phone.android"
   form := url.Values{
      "client_id":     {"491aafabb70d4644954d8fb21e0b93b1"},
      "client_secret": {"secret"},
      "grant_type":    {"password"},
      "password":      {pass},
      "scope":         {"api"},
      "username":      {user},
   }
   auth, err := authHeader(http.MethodPost, rawURL,
      "7856d08f-d28a-4138-b309-21085a750d11:phone.android", "Basic", form)
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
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
