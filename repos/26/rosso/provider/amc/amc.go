package amc // amc.go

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

// drmInfo is the X-DRM-INFO header shield-drm requires: base64 of the key
// system, built by the player as btoa(JSON.stringify({system: ...})). The value
// is the EME name "com.widevine.alpha" - the plain "WIDEVINE" is rejected with
// code 1001 "Unsupported DRM system". Without the header at all the endpoint
// answers 3007 "No DRM Info provided" before reading the body.
var drmInfo = base64.StdEncoding.EncodeToString([]byte(`{"system":"com.widevine.alpha"}`))

// License posts a DRM challenge to streams[].drm.url. Widevine sends the raw
// challenge - unlike Fairplay, whose player config wraps it in JSON with
// content_id/device_id/cro - and the reply is the raw license bytes.
func License(licenseURL, authz string, challenge []byte) ([]byte, error) {
   resp, err := request("POST", licenseURL, map[string]string{
      "accept":        "*/*",
      "authorization": authz,
      "x-drm-info":    drmInfo,
      "origin":        origin,
      "referer":       origin + "/",
   }, challenge)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != http.StatusOK {
      body, _ := io.ReadAll(resp.Body)
      return nil, fmt.Errorf("license request failed with status: %d %s",
         resp.StatusCode, body)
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

type DRM struct {
   URL            string   `json:"url"`
   JWTToken       string   `json:"jwtToken"`
   EncryptionMode string   `json:"encryptionMode,omitempty"`
   KeySystems     []string `json:"keySystems,omitempty"` // WIDEVINE, PLAYREADY, FAIRPLAY
}

// Authorization is what License expects: the capture sends "Bearer " + jwtToken.
func (d *DRM) Authorization() string { return "Bearer " + d.JWTToken }

// Stream is one playback manifest. Its DRM token carries a sid claim bound to
// this session, so it must be the one used when licensing.
type Stream struct {
   URL      string `json:"url"`
   Protocol string `json:"protocol"` // DASH, HLS
   DRM      *DRM   `json:"drm,omitempty"`
}

// GetStream resolves a Vod.PlayerURLCallback url into its DASH entry.
func GetStream(a *AuthData, playbackURL string) (*Stream, error) {
   resp, err := request("GET", playbackURL, a.authed(), nil)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("playback callback failed with status: %d", resp.StatusCode)
   }
   var callback struct {
      Dash []Stream `json:"dash"`
   }
   if err := json.NewDecoder(resp.Body).Decode(&callback); err != nil {
      return nil, err
   }
   if len(callback.Dash) == 0 {
      return nil, fmt.Errorf("no DASH entry in playback callback")
   }
   stream := callback.Dash[0]
   if stream.DRM == nil || stream.DRM.JWTToken == "" {
      return nil, fmt.Errorf("DASH entry has no DRM token")
   }
   return &stream, nil
}

func (*Stream) CachePath() string { return "rosso/provider/amc/Stream" }

// The manifest endpoint (/api/v5/manifest/video) hands back a MediaTailor SSAI
// url that answers 504 "Unable to obtain template manifest", so playback is
// resolved through /api/v4/vod: its playerUrlCallback serves the same asset
// straight from dve-streams, already carrying a DASH entry.
type Vod struct {
   ID                int    `json:"id"`
   Title             string `json:"title"`
   Duration          int    `json:"duration"`
   PlayerURLCallback string `json:"playerUrlCallback"`
}

func GetVod(a *AuthData, videoID int) (*Vod, error) {
   rawUrl := fmt.Sprintf("%s/api/v4/vod/%d?includePlaybackDetails=URL", baseURL, videoID)
   resp, err := request("GET", rawUrl, a.authed(), nil)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("vod failed with status: %d", resp.StatusCode)
   }
   var vod Vod
   if err := json.NewDecoder(resp.Body).Decode(&vod); err != nil {
      return nil, err
   }
   if vod.PlayerURLCallback == "" {
      return nil, fmt.Errorf("no playerUrlCallback for %d", videoID)
   }
   return &vod, nil
}

func (*Vod) CachePath() string { return "rosso/provider/amc/Vod" }
