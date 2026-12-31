package stan

import (
   "encoding/json/v2"
   "fmt"
   "log"
   "net/http"
   "net/url"
   "strconv"
   "strings"
)

// Australia
const x_forwarded_for = "202.0.0.0"

func do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

type ApiError struct {
   Code string `json:"code"`
}

type ApiErrors []ApiError

func (e ApiErrors) Error() string {
   var builder strings.Builder
   builder.WriteString("stan: ")
   for i, err := range e {
      if i > 0 {
         builder.WriteString(", ")
      }
      builder.WriteString(err.Code)
   }
   return builder.String()
}

// AppSession is the full session response from /login/v1/sessions/app.
type AppSession struct {
   JwToken string    `json:"jwToken"`
   Renew   int64     `json:"renew"`
   Now     int64     `json:"now"`
   UserId  string    `json:"userId"`
   Errors  ApiErrors `json:"errors"`
}

// DRM options: "widevine" or "playready"
func (a *AppSession) FetchMedia(id int, quality, drm string) (*Media, error) {
   req, err := http.NewRequest(
      "GET", "https://api.stan.com.au/concurrency/v1/streams", nil,
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("x-forwarded-for", x_forwarded_for)
   req.URL.RawQuery = url.Values{
      "capabilities.drm": {drm},
      "format":           {"dash"}, // hls
      "jwToken":          {a.JwToken},
      "programId":        {strconv.Itoa(id)},
      "quality":          {quality},
   }.Encode()
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Media  Media     `json:"media"`
      Errors ApiErrors `json:"errors"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if len(result.Errors) > 0 {
      return nil, result.Errors
   }

   // Fail if the stream response didn't include DRM info
   if result.Media.Drm == nil {
      return nil, fmt.Errorf("stan: no DRM data in stream response")
   }

   return &result.Media, nil
}

type Media struct {
   Drm *struct {
      CustomData       string `json:"customData"`
      KeyId            string `json:"keyId"`
      LicenseServerUrl string `json:"licenseServerUrl"`
   } `json:"drm"`
   VideoUrl string `json:"videoUrl"`
}

// Quality is the device profile requested when fetching a session.
type Quality int

const (
   QualityHd Quality = iota
   QualityUhd
   QualityUhdHdr
)

// sd, high, ultra, auto
func (q Quality) String() string {
   if q == QualityHd {
      return "high"
   }
   return "ultra"
}

// WebToken is the intermediate token returned from the activation URL.
// It is used as the payload for the session request.
type WebToken struct {
   JwToken string `json:"jwToken"`
}

// FetchSession exchanges the WebToken for a full AppSession.
//
//   includes device data in the payload,
//   and handles error responses.
func (w *WebToken) FetchSession(q Quality) (*AppSession, error) {

   params := url.Values{
      "jwToken":  {w.JwToken},
      "stanName": {"Stan-AndroidTV"},
   }

   if q != QualityHd {
      params.Set("hdcpVersion", "2.3")         // need for UHD
      params.Set("manufacturer", "NVIDIA")     // need for UHD
      params.Set("model", "SHIELD Android TV") // need for UHD
      params.Set("screenSize", "9999x9999")    // need for UHD
      params.Set("stanVersion", "9")           // need for UHD
   }

   if q == QualityUhdHdr {
      params.Set("colorSpace", "hdr10")
   }

   req, err := http.NewRequest(
      "POST", "https://api.stan.com.au/login/v1/sessions/app",
      strings.NewReader(params.Encode()),
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result AppSession
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   if len(result.Errors) > 0 {
      return nil, result.Errors
   }

   return &result, nil
}
