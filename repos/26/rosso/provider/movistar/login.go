package movistar

import (
   "encoding/base64"
   "encoding/json"
   "errors"
   "fmt"
   "net/http"
   "net/url"
   "strings"
)

const (
   tokenURL       = "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token"
   accountInfoURL = "https://soter-pf.sve.video.telefonicaservices.com/service/login/webplayer/accountInfo?legacy=true"
   devicesURL     = "https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=webplayer&accountId=%s"
   initDataURL    = "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true"
   clientID       = "491aafabb70d4644954d8fb21e0b93b1"
   clientSec      = "secret"
   deviceClass    = "webplayer"
   DeviceID       = "0a4df6ac-e2d4-4f69-a3d4-e000469e9908"
)

// Account is what initData hands back; Token is the delegated one.
type Account struct {
   AccountNumber string `json:"accountNumber"`
   DeviceID      string `json:"deviceId"`
   Profile       string `json:"profile"`
   Token         string `json:"token"`
}

// CachePath lets a maya.Cache store the login result.
func (Account) CachePath() string { return "account.xml" }

// Login runs the delegation chain. The password grant alone yields a token the
// CDN rejects (401 40105); only initData's accessToken carries amr=delegation.
func (s *Session) Login(user, pass string) (*Account, error) {
   // 146 password grant
   u := tokenURL + "?deviceClass=" + deviceClass
   form := url.Values{
      "grant_type": {"password"}, "username": {user}, "password": {pass},
      "scope": {"api"}, "client_id": {clientID}, "client_secret": {clientSec},
   }
   req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
   if err != nil {
      return nil, err
   }
   auth, err := s.authHeader(http.MethodPost, u,
      base64.StdEncoding.EncodeToString([]byte(DeviceID+":"+deviceClass)), "Basic", form)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   body, err := s.exec(req, acceptJSON)
   if err != nil {
      return nil, fmt.Errorf("grant: %w", err)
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
   a := &Account{}

   // 148 accountInfo -> accountNumber
   var info struct {
      Ofertas []struct {
         AccountNumber string `json:"accountNumber"`
      } `json:"ofertas"`
   }
   if body, err = s.signed(http.MethodGet, accountInfoURL, tk.AccessToken, nil); err != nil {
      return nil, fmt.Errorf("accountInfo: %w", err)
   }
   if err := json.Unmarshal(body, &info); err != nil {
      return nil, fmt.Errorf("accountInfo: %w", err)
   }
   if len(info.Ofertas) == 0 || info.Ofertas[0].AccountNumber == "" {
      return nil, errors.New("accountInfo: no accountNumber")
   }
   a.AccountNumber = info.Ofertas[0].AccountNumber

   // 151 devices -> 32-hex deviceId (not the UUID used for the grant)
   if body, err = s.signed(http.MethodPost, fmt.Sprintf(devicesURL, a.AccountNumber), tk.AccessToken, nil); err != nil {
      return nil, fmt.Errorf("devices: %w", err)
   }
   if err := json.Unmarshal(body, &a.DeviceID); err != nil || a.DeviceID == "" {
      return nil, fmt.Errorf("devices: no deviceId (%v)", err)
   }

   // 154 initData -> delegated token + profile
   payload, err := json.Marshal(map[string]any{
      "accountNumber": a.AccountNumber, "sessionUserProfile": 0,
      "isKidProfile": false, "deviceId": a.DeviceID,
      "streamMiscellanea": "HTTPS", "deviceManufacturerProduct": "Firefox",
      "streamDRM": "Widevine", "streamFormat": "DASH",
   })
   if err != nil {
      return nil, err
   }
   var d struct {
      AccessToken string `json:"accessToken"`
      Profile     string `json:"id_perfil"`
   }
   if body, err = s.signed(http.MethodPost, initDataURL, tk.AccessToken, payload); err != nil {
      return nil, fmt.Errorf("initData: %w", err)
   }
   if err := json.Unmarshal(body, &d); err != nil {
      return nil, fmt.Errorf("initData: %w", err)
   }
   // a grant token would carry amr=["password"] and be refused downstream
   if amr, _ := claims(d.AccessToken)["amr"].([]any); len(amr) == 0 || amr[0] != "delegation" {
      return nil, fmt.Errorf("initData: token not delegated (amr=%v)", amr)
   }
   a.Token, a.Profile = d.AccessToken, d.Profile

   s.Token, s.AccountNumber, s.Profile = a.Token, a.AccountNumber, a.Profile
   return a, nil
}
