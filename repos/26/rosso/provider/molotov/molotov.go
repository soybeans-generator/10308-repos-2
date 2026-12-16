package molotov

import (
   "bytes"
   "encoding/json/v2"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
)

// Client identity values observed from the current web client.
const (
   DeviceID      = "x-device-id"
   ClientVersion = "6.22.0"
   PlayerVersion = "8.9.3"
)

// doRequest logs the method and URL, then performs the HTTP request.
func doRequest(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   client := &http.Client{}
   return client.Do(req)
}

type APIError struct {
   Code    string `json:"code"`
   Country string `json:"country"`
   Message string `json:"message"`
}

func (e *APIError) Error() string {
   return fmt.Sprintf("%s (%s): %s", e.Code, e.Country, e.Message)
}

type AssetResponse struct {
   Stream struct {
      URL string `json:"url"` // The MPD URL
   } `json:"stream"`
   DRM struct {
      Provider          string            `json:"provider"`
      Scheme            string            `json:"scheme"`
      LicenseURL        string            `json:"licenseUrl"`
      LicenseURLHeaders map[string]string `json:"licenseUrlHeaders"`
      Token             string            `json:"token"`
   } `json:"drm"`
}

func (*AssetResponse) CachePath() string {
   return "rosso/provider/molotov/AssetResponse"
}

// GetLicense requests the DRM license using the headers returned in the asset response.
func (a *AssetResponse) GetLicense(challenge []byte) ([]byte, error) {
   if a.DRM.LicenseURL == "" {
      return nil, fmt.Errorf("missing license URL")
   }
   req, err := http.NewRequest("POST", a.DRM.LicenseURL, bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }

   for k, v := range a.DRM.LicenseURLHeaders {
      req.Header.Set(k, v)
   }
   if req.Header.Get("Content-Type") == "" {
      req.Header.Set("Content-Type", "application/octet-stream")
   }
   if req.Header.Get("x-dt-auth-token") == "" && a.DRM.Token != "" {
      req.Header.Set("x-dt-auth-token", a.DRM.Token)
   }

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("license request failed with status: %d", resp.StatusCode)
   }

   licenseData, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   return licenseData, nil
}

type MFAChallenge struct {
   Type    string     `json:"type"`
   Payload MFAPayload `json:"payload"`
}

// Signin starts authentication and returns the MFA challenge.
func Signin(username, password string) (*MFAChallenge, error) {
   reqBody, err := json.Marshal(&SigninRequest{
      Username: username,
      Password: password,
   })
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest(
      "PUT", "https://api-eu.fubo.tv/v2/signin", bytes.NewBuffer(reqBody),
   )
   if err != nil {
      return nil, err
   }

   req.Header.Set("x-application-id", "molotov")
   req.Header.Set("x-device-type", "desktop")
   req.Header.Set("x-device-group", "desktop")
   req.Header.Set("x-device-app", "web")
   req.Header.Set("x-device-platform", "desktop")
   req.Header.Set("x-device-id", DeviceID)
   req.Header.Set("x-client-version", ClientVersion)
   req.Header.Set("x-player-version", PlayerVersion)
   req.Header.Set("x-drm-scheme", "widevine")
   req.Header.Set("x-supported-streaming-protocols", "hls,dash")
   req.Header.Set("Content-Type", "application/json")

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error   APIError   `json:"error"`
      Type    string     `json:"type"`
      Payload MFAPayload `json:"payload"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if resp.StatusCode != http.StatusOK {
      if result.Error.Code != "" || result.Error.Message != "" {
         return nil, &result.Error
      }
      return nil, fmt.Errorf("signin failed with status: %d", resp.StatusCode)
   }
   if result.Type != "MFA" || result.Payload.Token == "" {
      return nil, fmt.Errorf("signin returned no MFA challenge")
   }
   return &MFAChallenge{
      Type:    result.Type,
      Payload: result.Payload,
   }, nil
}

func (*MFAChallenge) CachePath() string {
   return "rosso/provider/molotov/MFAChallenge"
}

// VerifyMFA submits the emailed code using the challenge token.
func (m *MFAChallenge) VerifyMFA(code string) (*SigninResponse, error) {
   if m.Payload.Token == "" {
      return nil, fmt.Errorf("missing MFA token")
   }
   reqBody, err := json.Marshal(&struct {
      Code string `json:"code"`
   }{Code: code})
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest(
      "PUT", "https://api-eu.fubo.tv/mfa/verify", bytes.NewBuffer(reqBody),
   )
   if err != nil {
      return nil, err
   }

   req.Header.Set("x-application-id", "molotov")
   req.Header.Set("x-device-type", "desktop")
   req.Header.Set("x-device-group", "desktop")
   req.Header.Set("x-device-app", "web")
   req.Header.Set("x-device-platform", "desktop")
   req.Header.Set("x-device-id", DeviceID)
   req.Header.Set("x-client-version", ClientVersion)
   req.Header.Set("x-player-version", PlayerVersion)
   req.Header.Set("x-drm-scheme", "widevine")
   req.Header.Set("x-supported-streaming-protocols", "hls,dash")
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("x-mfa-token", m.Payload.Token)

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error        APIError `json:"error"`
      AccessToken  string   `json:"access_token"`
      RefreshToken string   `json:"refresh_token"`
      IDToken      string   `json:"id_token"`
      TokenType    string   `json:"token_type"`
      ExpiresIn    int      `json:"expires_in"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if resp.StatusCode != http.StatusOK {
      if result.Error.Code != "" || result.Error.Message != "" {
         return nil, &result.Error
      }
      return nil, fmt.Errorf("mfa verify failed with status: %d", resp.StatusCode)
   }
   if result.AccessToken == "" {
      return nil, fmt.Errorf("mfa verify returned no access token")
   }
   return &SigninResponse{
      AccessToken:  result.AccessToken,
      RefreshToken: result.RefreshToken,
      IDToken:      result.IDToken,
      TokenType:    result.TokenType,
      ExpiresIn:    result.ExpiresIn,
   }, nil
}

type MFAPayload struct {
   Type  string `json:"type"`
   Token string `json:"token"`
}

type SigninRequest struct {
   Username string `json:"username"`
   Password string `json:"password"`
}

type SigninResponse struct {
   AccessToken  string `json:"access_token"`
   RefreshToken string `json:"refresh_token"`
   IDToken      string `json:"id_token,omitempty"`
   TokenType    string `json:"token_type,omitempty"`
   ExpiresIn    int    `json:"expires_in,omitempty"`
}

func (*SigninResponse) CachePath() string {
   return "rosso/provider/molotov/SigninResponse"
}

// GetAsset retrieves the asset playback details using the signin context.
func (s *SigninResponse) GetAsset(assetID string) (*AssetResponse, error) {
   req, err := http.NewRequest("GET", "https://api-eu.fubo.tv/vapi/asset/v1", nil)
   if err != nil {
      return nil, err
   }
   query := url.Values{}
   query.Set("id", assetID)
   query.Set("type", "vod")
   req.URL.RawQuery = query.Encode()

   req.Header.Set("x-application-id", "molotov")
   req.Header.Set("x-device-type", "desktop")
   req.Header.Set("x-device-group", "desktop")
   req.Header.Set("x-device-app", "web")
   req.Header.Set("x-device-platform", "desktop")
   req.Header.Set("x-device-id", DeviceID)
   req.Header.Set("x-client-version", ClientVersion)
   req.Header.Set("x-player-version", PlayerVersion)
   req.Header.Set("x-drm-scheme", "widevine")
   req.Header.Set("x-supported-streaming-protocols", "hls,dash")
   req.Header.Set("Authorization", "Bearer "+s.AccessToken)

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("get asset failed with status: %d", resp.StatusCode)
   }

   var result AssetResponse
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result, nil
}
