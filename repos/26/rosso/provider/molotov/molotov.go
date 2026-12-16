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

const DeviceID = "x-device-id"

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
   req, err := http.NewRequest("POST", a.DRM.LicenseURL, bytes.NewReader(challenge))
   if err != nil {
      return nil, err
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

   // MFA challenge fields. Non-empty Token means the account is awaiting MFA.
   Type  string `json:"type,omitempty"`
   Token string `json:"token,omitempty"`
}

// Signin starts authentication. It returns either tokens or the MFA challenge.
func Signin(username, password string) (*SigninResponse, error) {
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

   req.Header.Set("x-device-id", DeviceID)

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error   APIError       `json:"error"`
      Payload SigninResponse `json:"payload"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if resp.StatusCode != http.StatusOK {
      return nil, &result.Error
   }
   return &result.Payload, nil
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
   req.Header.Set("x-device-type", "desktop")
   req.Header.Set("x-device-app", "web")
   req.Header.Set("x-drm-scheme", "widevine")
   req.Header.Set("Authorization", "Bearer "+s.AccessToken)

   req.URL.RawQuery = query.Encode()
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

// VerifyMFA submits the emailed code using the challenge token and returns tokens.
func (s *SigninResponse) VerifyMFA(code string) (*SigninResponse, error) {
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

   req.Header.Set("x-mfa-token", s.Token)
   req.Header.Set("x-device-id", DeviceID)

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error APIError `json:"error"`
      SigninResponse
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if resp.StatusCode != http.StatusOK {
      return nil, &result.Error
   }
   return &result.SigninResponse, nil
}
