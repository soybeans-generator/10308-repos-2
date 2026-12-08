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
   grantURL       = "https://soter-pf.sve.video.telefonicaservices.com/service/oidc/connect/token"
   accountInfoURL = "https://soter-pf.sve.video.telefonicaservices.com/service/login/webplayer/accountInfo?legacy=true"
   devicesURL     = "https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=webplayer&accountId=%s"
   initDataURL    = "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true"
   clientID       = "491aafabb70d4644954d8fb21e0b93b1"
   clientSec      = "secret"
   deviceClass    = "webplayer"
   DeviceID       = "0a4df6ac-e2d4-4f69-a3d4-e000469e9908"
)

// Account is what Login hands back; Token is the delegated one.
type Account struct {
   AccountNumber string `xml:"accountNumber"`
   DeviceID      string `xml:"deviceId"`
   Profile       string `xml:"profile"`
   Token         string `xml:"token"`
}

// CachePath lets a maya.Cache store the login result.
func (Account) CachePath() string { return "account.xml" }

// Grant runs the password grant. One request. It returns a token that only the
// delegation calls accept; the CDN refuses it (401 40105).
func (s *Session) Grant(user, pass string) (string, error) {
   u := grantURL + "?deviceClass=" + deviceClass
   form := url.Values{
      "grant_type": {"password"}, "username": {user}, "password": {pass},
      "scope": {"api"}, "client_id": {clientID}, "client_secret": {clientSec},
   }
   req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, u,
      base64.StdEncoding.EncodeToString([]byte(DeviceID+":"+deviceClass)), "Basic", form)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   body, err := s.exec(req, acceptJSON)
   if err != nil {
      return "", fmt.Errorf("grant: %w", err)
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

// AccountInfo reads the account number the grant token belongs to. One request.
func (s *Session) AccountInfo(token string) (*Account, error) {
   body, err := s.signed(http.MethodGet, accountInfoURL, token, nil)
   if err != nil {
      return nil, fmt.Errorf("accountInfo: %w", err)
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

// RegisterDevice registers this client and returns the 32-hex device id, which
// is not the UUID the grant was signed with. One request.
func (s *Session) RegisterDevice(token, accountNumber string) (string, error) {
   body, err := s.signed(http.MethodPost, fmt.Sprintf(devicesURL, accountNumber), token, nil)
   if err != nil {
      return "", fmt.Errorf("devices: %w", err)
   }
   var id string
   if err := json.Unmarshal(body, &id); err != nil || id == "" {
      return "", fmt.Errorf("devices: no deviceId (%v)", err)
   }
   return id, nil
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
   body, err := s.signed(http.MethodPost, initDataURL, token, payload)
   if err != nil {
      return nil, fmt.Errorf("initData: %w", err)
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
