package amc // auth.go

import (
   "bytes"
   "encoding/base64"
   "encoding/json"
   "fmt"
   "io"
   "log"
   "net/http"
   "strings"
   "time"
)

// AMC+ runs on the Dice platform (web.api.onvesper.com): no x-amcn-* headers,
// no response envelope, and the client fingerprint below.
const (
   baseURL = "https://web.api.onvesper.com"
   apiKey  = "857a1e5d-e35e-4fdf-805b-a87b6f8364bf"
   appVar  = "6.60.0.10e64bb"
   origin  = "https://watch.amcplus.com"
)

// License posts a DRM challenge to streams[].drm.url. The header is
// "Bearer " + drm.jwtToken; the body is raw CDM bytes and the captured request
// carries no content-type or realm.
func License(licenseURL, authz string, challenge []byte) ([]byte, error) {
   resp, err := request("POST", licenseURL, map[string]string{
      "accept":        "*/*",
      "authorization": authz,
      "origin":        origin,
      "referer":       origin + "/",
   }, challenge)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("license request failed with status: %d", resp.StatusCode)
   }
   return io.ReadAll(resp.Body)
}

// Every web.api.onvesper.com call needs exactly one realm header, including
// login - omitting it returns 401 "Must have exactly one 'Realm' header".
func headers() map[string]string {
   return map[string]string{
      "accept":       "application/json, text/plain, */*",
      "content-type": "application/json",
      "x-api-key":    apiKey,
      "app":          "dice",
      "x-app-var":    appVar,
      "realm":        "dce.amcplus",
      "origin":       origin,
      "referer":      origin + "/",
   }
}

// request is the only place a call goes out, so it is the only place that logs.
func request(method, rawUrl string, h map[string]string, body []byte) (*http.Response, error) {
   req, err := http.NewRequest(method, rawUrl, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   for key, val := range h {
      req.Header.Set(key, val)
   }
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

// AuthData is the flat payload of /api/v2/login, which answers 201 with no
// prior session - the old Unauth bootstrap is gone.
type AuthData struct {
   AuthorisationToken string `json:"authorisationToken"`
   DeviceID           string `json:"deviceId"`
}

func Login(email, password string) (*AuthData, error) {
   body, err := json.Marshal(map[string]string{"id": email, "secret": password})
   if err != nil {
      return nil, err
   }
   resp, err := request("POST", baseURL+"/api/v2/login", headers(), body)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != http.StatusCreated {
      // {"status":401,"code":"UNAUTHORIZED","messages":[...],"requestId":...}
      var e struct {
         Code     string   `json:"code"`
         Messages []string `json:"messages"`
      }
      json.NewDecoder(resp.Body).Decode(&e)
      return nil, fmt.Errorf("login failed with status: %d %s %s",
         resp.StatusCode, e.Code, strings.Join(e.Messages, "; "))
   }
   var data AuthData
   if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
      return nil, err
   }
   return &data, nil
}

func (*AuthData) CachePath() string { return "rosso/provider/amc/AuthData" }

// Expired reads exp from the authorisation token (1h lifetime in the capture).
// There is no refresh endpoint, so the caller re-logs in instead.
func (a *AuthData) Expired() bool {
   parts := strings.Split(a.AuthorisationToken, ".")
   if len(parts) != 3 {
      return true
   }
   payload, err := base64.RawURLEncoding.DecodeString(parts[1])
   if err != nil {
      return true
   }
   var claims struct {
      Exp int64 `json:"exp"`
   }
   if json.Unmarshal(payload, &claims) != nil || claims.Exp == 0 {
      return true
   }
   return time.Now().Unix() >= claims.Exp
}

// authed adds the session headers. The server binds the token to the device id
// issued by Login, so both travel together.
func (a *AuthData) authed() map[string]string {
   h := headers()
   if a == nil {
      return h
   }
   if a.AuthorisationToken != "" {
      h["authorization"] = "Bearer " + a.AuthorisationToken
   }
   if a.DeviceID != "" {
      h["x-device-id"] = a.DeviceID
   }
   return h
}
