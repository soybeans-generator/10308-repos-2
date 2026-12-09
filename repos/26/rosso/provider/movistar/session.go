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

// Account is the login result; Token is the delegated one.
type Account struct {
   AccountNumber string `xml:"accountNumber"` // path segment of the cdn token URL
   DeviceID      string `xml:"deviceId"`
   Token         string `xml:"token"`
}

// Session is the signing keys plus the login chain's result. Nothing from a
// ficha or a licence response lives here; that is a Track.
type Session struct {
   Account *Account `xml:"account"`
   Key     string   `xml:"key"`
   Secret  string   `xml:"secret"`
}

// AccountInfo records the account number the grant token belongs to. One
// request. Only the cdn token URL needs it, and only as a path segment.
func (s *Session) AccountInfo(token string) error {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/webplayer/accountInfo"
   req, err := http.NewRequest(http.MethodGet, rawURL, nil)
   if err != nil {
      return err
   }
   auth, err := s.authHeader(http.MethodGet, rawURL, token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("accountInfo: %s: %s", resp.Status, snippet(body))
   }
   var info struct {
      Ofertas []struct {
         AccountNumber string `json:"accountNumber"`
      } `json:"ofertas"`
   }
   if err := json.Unmarshal(body, &info); err != nil {
      return fmt.Errorf("accountInfo: %w", err)
   }
   if len(info.Ofertas) == 0 || info.Ofertas[0].AccountNumber == "" {
      return errors.New("accountInfo: no accountNumber")
   }
   s.Account = &Account{AccountNumber: info.Ofertas[0].AccountNumber}
   return nil
}

// CachePath lets a maya.Cache store the login and the derived keys.
func (*Session) CachePath() string { return "rosso/provider/movistar/Session" }

// Grant runs the password grant. One request. It returns a token that only the
// delegation calls accept; the CDN refuses it (401 40105).
func (s *Session) Grant(user, pass string) (string, error) {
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
      return "", err
   }
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
   if err != nil {
      return "", err
   }
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
   req.Header.Set("Authorization", auth)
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

// InitData exchanges the grant token for the delegated one, writing the token
// into the session. One request. Only initData's accessToken carries
// amr=delegation. The body carries nothing but the device id.
func (s *Session) InitData(token string) error {
   payload, err := json.Marshal(map[string]any{"deviceId": s.Account.DeviceID})
   if err != nil {
      return err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/initData?legacy=true"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return err
   }
   req.Header.Set("Content-Type", "application/json")
   auth, err := s.authHeader(http.MethodPost, rawURL, token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("initData: %s: %s", resp.Status, snippet(body))
   }
   var d struct {
      AccessToken string `json:"accessToken"`
   }
   if err := json.Unmarshal(body, &d); err != nil {
      return fmt.Errorf("initData: %w", err)
   }
   // a grant token would carry amr=["password"] and be refused downstream
   if amr, _ := claims(d.AccessToken)["amr"].([]any); len(amr) == 0 || amr[0] != "delegation" {
      return fmt.Errorf("initData: token not delegated (amr=%v)", amr)
   }
   s.Account.Token = d.AccessToken
   return nil
}

// RegisterDevice records the 32-hex device id, which is not the UUID the grant
// was signed with. One request.
func (s *Session) RegisterDevice(token string) error {
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/login/devices?deviceType=webplayer"
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("devices: %s: %s", resp.Status, snippet(body))
   }
   var id string
   if err := json.Unmarshal(body, &id); err != nil || id == "" {
      return fmt.Errorf("devices: no deviceId (%v)", err)
   }
   s.Account.DeviceID = id
   return nil
}
