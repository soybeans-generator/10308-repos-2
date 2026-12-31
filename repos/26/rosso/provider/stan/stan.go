package stan

import (
   "bytes"
   "encoding/json/v2"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "strings"
)

var BaseUrl = []string{
   "aws.stan.video",
   "gec.stan.video",
   // these are geo block
   "023-stan.akamaized.net",
   "666-stan.akamaized.net",
}

type ActivationCode struct {
   Code string `json:"code"`
   Url  string `json:"url"`
}

func FetchActivationCode() (*ActivationCode, error) {
   req, err := http.NewRequest(
      "POST", "https://api.stan.com.au/login/v1/activation-codes?generate=true", nil,
   )
   if err != nil {
      return nil, err
   }

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   var code ActivationCode
   if err = json.UnmarshalRead(resp.Body, &code); err != nil {
      return nil, err
   }
   return &code, nil
}

func (a *ActivationCode) FetchToken() (*WebToken, error) {
   req, err := http.NewRequest("GET", a.Url, nil)
   if err != nil {
      return nil, err
   }
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("stan: activation code not yet authorized (HTTP %d)", resp.StatusCode)
   }

   var web WebToken
   if err = json.UnmarshalRead(resp.Body, &web); err != nil {
      return nil, err
   }
   return &web, nil
}

func (a *ActivationCode) String() string {
   var data strings.Builder
   data.WriteString("Stan.\n")
   data.WriteString("Log in with code\n")
   data.WriteString("1. Visit stan.com.au/activate\n")
   data.WriteString("2. Enter the code:\n")
   data.WriteString(a.Code)
   return data.String()
}

// BaseUrl rewrites the video URL onto the given host and returns it.
func (m *Media) BaseUrl(host string) (string, error) {
   video, err := url.Parse(m.VideoUrl)
   if err != nil {
      return "", err
   }
   video.Host = host
   return video.String(), nil
}

// LicensePlayReady requests a PlayReady license. The response is raw XML.
func (m *Media) LicensePlayReady(data []byte) ([]byte, error) {
   req, err := http.NewRequest(
      "POST", m.Drm.LicenseServerUrl, bytes.NewReader(data),
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("dt-custom-data", m.Drm.CustomData)
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   return io.ReadAll(resp.Body)
}

// LicenseWidevine requests a Widevine license. The response is JSON-wrapped.
func (m *Media) LicenseWidevine(data []byte) ([]byte, error) {
   req, err := http.NewRequest(
      "POST", m.Drm.LicenseServerUrl, bytes.NewReader(data),
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("dt-custom-data", m.Drm.CustomData)
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, errors.New(resp.Status)
   }

   var result struct {
      License []byte `json:"license"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return result.License, nil
}
