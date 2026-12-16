package molotov

import (
   "bytes"
   "encoding/json/v2"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "strings"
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

// setClientHeaders applies the headers the current web client sends on API calls.
func setClientHeaders(req *http.Request) {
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
}

type APIError struct {
   Code    string `json:"code"`
   Country string `json:"country"`
   Message string `json:"message"`
}

func (e APIError) Error() string {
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
      RefreshURL        string            `json:"refreshUrl"`
   } `json:"drm"`
}

// GetAsset retrieves the asset playback details using the auth and user contexts.
func GetAsset(assetID string, signinResp *SigninResponse) (*AssetResponse, error) {
   req, err := http.NewRequest("GET", "https://api-eu.fubo.tv/vapi/asset/v1", nil)
   if err != nil {
      return nil, err
   }
   query := url.Values{}
   query.Set("id", assetID)
   query.Set("type", "vod")
   req.URL.RawQuery = query.Encode()

   setClientHeaders(req)
   req.Header.Set("Authorization", "Bearer "+signinResp.AccessToken)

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

type MFAPayload struct {
   Type  string `json:"type"`
   Token string `json:"token"`
}

type SearchComponent struct {
   Endpoint struct {
      Payload struct {
         Payload struct {
            UiElement string `json:"ui.element"`
            AssetId   string `json:"asset.asset_id"`
         } `json:"payload"`
      } `json:"payload"`
   } `json:"endpoint"`
}

// Search searches for content (VODs or Live Streams) using a query string.
// Not observed in the captured HAR; endpoint/parsing left unchanged.
func Search(query string, signinResp *SigninResponse) ([]SearchComponent, error) {
   baseURL := "https://api-eu.fubo.tv/papi/v1/search/content"
   params := url.Values{}
   params.Set("query", query)
   fullURL := fmt.Sprintf("%s?%s", baseURL, params.Encode())
   req, err := http.NewRequest("GET", fullURL, nil)
   if err != nil {
      return nil, err
   }
   setClientHeaders(req)
   req.Header.Set("authorization", "Bearer "+signinResp.AccessToken)

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error struct {
         Code      string `json:"code"`
         Message   string `json:"message"`
         LcMessage string `json:"lc_message"`
      } `json:"error"`
      Content struct {
         Sections []struct {
            Components []struct {
               Body struct {
                  Actions struct {
                     OnClick []SearchComponent `json:"on_click"`
                  } `json:"actions"`
               } `json:"body"`
            } `json:"components"`
         } `json:"sections"`
      } `json:"content"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if result.Error.Code != "" {
      return nil, fmt.Errorf("code: %s, message: %s, lc_message: %s",
         result.Error.Code, result.Error.Message, result.Error.LcMessage)
   }
   if len(result.Content.Sections) == 0 {
      return nil, fmt.Errorf("no sections found in response")
   }

   var results []SearchComponent
   for _, section := range result.Content.Sections {
      for _, comp := range section.Components {
         for _, action := range comp.Body.Actions.OnClick {
            if action.Endpoint.Payload.Payload.UiElement != "" && action.Endpoint.Payload.Payload.AssetId != "" {
               results = append(results, action)
            }
         }
      }
   }
   return results, nil
}

func (s *SearchComponent) String() string {
   var data strings.Builder
   data.WriteString("ui.element: ")
   data.WriteString(s.Endpoint.Payload.Payload.UiElement)
   data.WriteString("\nasset.asset_id: ")
   data.WriteString(s.Endpoint.Payload.Payload.AssetId)
   return data.String()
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

   // Populated when the server responds with an MFA challenge.
   Type    string     `json:"type,omitempty"`
   Payload MFAPayload `json:"payload,omitempty"`
}

// Signin starts authentication. If the account requires MFA, the returned
// response has NeedsMFA() == true; call VerifyMFA with the emailed code.
func Signin(username, password string) (*SigninResponse, error) {
   reqBody, err := json.Marshal(SigninRequest{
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
   setClientHeaders(req)
   req.Header.Set("Content-Type", "application/json")

   resp, err := doRequest(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Error   APIError `json:"error"`
      Type    string   `json:"type"`
      Payload struct {
         Type         string `json:"type"`
         Token        string `json:"token"`
         AccessToken  string `json:"access_token"`
         RefreshToken string `json:"refresh_token"`
         IDToken      string `json:"id_token"`
         TokenType    string `json:"token_type"`
         ExpiresIn    int    `json:"expires_in"`
      } `json:"payload"`
      AccessToken  string `json:"access_token"`
      RefreshToken string `json:"refresh_token"`
      IDToken      string `json:"id_token"`
      TokenType    string `json:"token_type"`
      ExpiresIn    int    `json:"expires_in"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if resp.StatusCode != http.StatusOK {
      if result.Error.Code != "" || result.Error.Message != "" {
         return nil, result.Error
      }
      return nil, fmt.Errorf("signin failed with status: %d", resp.StatusCode)
   }

   out := &SigninResponse{
      AccessToken:  result.AccessToken,
      RefreshToken: result.RefreshToken,
      IDToken:      result.IDToken,
      TokenType:    result.TokenType,
      ExpiresIn:    result.ExpiresIn,
      Type:         result.Type,
      Payload: MFAPayload{
         Type:  result.Payload.Type,
         Token: result.Payload.Token,
      },
   }

   // Compatibility with the non-MFA response, which put tokens under payload.
   if result.Payload.AccessToken != "" {
      out.AccessToken = result.Payload.AccessToken
      out.RefreshToken = result.Payload.RefreshToken
      out.IDToken = result.Payload.IDToken
      out.TokenType = result.Payload.TokenType
      out.ExpiresIn = result.Payload.ExpiresIn
   }

   if out.AccessToken == "" && !out.NeedsMFA() {
      return nil, fmt.Errorf("signin returned neither tokens nor an MFA challenge")
   }
   return out, nil
}

func (*SigninResponse) CachePath() string {
   return "rosso/provider/molotov/SigninResponse"
}

func (s *SigninResponse) NeedsMFA() bool {
   return s.Type == "MFA" && s.Payload.Token != ""
}

// Refresh obtains a new access and refresh token. Not observed in the captured
// HAR; endpoint/body left unchanged, with client headers added.
func (s *SigninResponse) Refresh() error {
   if s.RefreshToken == "" {
      return fmt.Errorf("missing refresh token")
   }
   req, err := http.NewRequest("POST", "https://api-eu.fubo.tv/refresh", nil)
   if err != nil {
      return err
   }
   setClientHeaders(req)
   req.Header.Set("Authorization", "Bearer "+s.RefreshToken)

   resp, err := doRequest(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return fmt.Errorf("refresh failed with status: %d", resp.StatusCode)
   }
   return json.UnmarshalRead(resp.Body, s)
}

// VerifyMFA submits the emailed code using the token from the signin challenge
// and stores the resulting tokens in the receiver.
func (s *SigninResponse) VerifyMFA(code string) error {
   if s.Payload.Token == "" {
      return fmt.Errorf("missing MFA token")
   }
   reqBody, err := json.Marshal(struct {
      Code string `json:"code"`
   }{Code: code})
   if err != nil {
      return err
   }
   req, err := http.NewRequest(
      "PUT", "https://api-eu.fubo.tv/mfa/verify", bytes.NewBuffer(reqBody),
   )
   if err != nil {
      return err
   }
   setClientHeaders(req)
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("x-mfa-token", s.Payload.Token)

   resp, err := doRequest(req)
   if err != nil {
      return err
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
      return err
   }

   if resp.StatusCode != http.StatusOK {
      if result.Error.Code != "" || result.Error.Message != "" {
         return result.Error
      }
      return fmt.Errorf("mfa verify failed with status: %d", resp.StatusCode)
   }
   if result.AccessToken == "" {
      return fmt.Errorf("mfa verify returned no access token")
   }

   s.AccessToken = result.AccessToken
   s.RefreshToken = result.RefreshToken
   s.IDToken = result.IDToken
   s.TokenType = result.TokenType
   s.ExpiresIn = result.ExpiresIn
   s.Type = ""
   s.Payload = MFAPayload{}
   return nil
}
