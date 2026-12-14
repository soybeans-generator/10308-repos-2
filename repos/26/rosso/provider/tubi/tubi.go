package tubi

import (
   "bytes"
   "crypto/hmac"
   "crypto/rand"
   "crypto/sha256"
   "encoding/base64"
   "encoding/hex"
   "encoding/json/v2"
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "strconv"
   "time"
)

func do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

func hmacSHA256(key, msg []byte) []byte {
   m := hmac.New(sha256.New, key)
   m.Write(msg)
   return m.Sum(nil)
}

// signToken returns the X-Tubi-Date and X-Tubi-Signature for a token request body.
func signToken(key, body []byte, now time.Time) (date, signature string) {
   date = now.UTC().Format("20060102T150405Z")

   bodySum := sha256.Sum256(body)
   canonical := "POST\n/device/anonymous/token\n\ncontent-type:application/json\n\ncontent-type\n" + hex.EncodeToString(bodySum[:])
   canonicalSum := sha256.Sum256([]byte(canonical))
   toSign := "TUBI-HMAC-SHA256\n" + date + "\n" + hex.EncodeToString(canonicalSum[:])

   material := append([]byte("TUBI"), key...)
   material = hmacSHA256(material, []byte(date[:8]))
   material = hmacSHA256(material, []byte("tubi_request"))
   return date, hex.EncodeToString(hmacSHA256(material, []byte(toSign)))
}

type ContentResponse struct {
   VideoResources []VideoResource `json:"video_resources"`
}

// PlayReady returns the PlayReady resource, or the first resource when the
// content has no DRM variant.
func (c *ContentResponse) PlayReady() VideoResource {
   for _, v := range c.VideoResources {
      if v.Type == "hlsv6_playready_psshv0" {
         return v
      }
   }
   return c.VideoResources[0]
}

type Device struct {
   Id       string
   Verifier string
}

// NewDevice generates the anonymous device id the web client stores in its
// deviceId cookie, plus the verifier used for the signing-key challenge.
func NewDevice() (*Device, error) {
   var u [16]byte
   if _, err := rand.Read(u[:]); err != nil {
      return nil, err
   }
   u[6] = u[6]&0x0f | 0x40
   u[8] = u[8]&0x3f | 0x80

   var v [16]byte
   if _, err := rand.Read(v[:]); err != nil {
      return nil, err
   }

   return &Device{
      Id:       fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]),
      Verifier: hex.EncodeToString(v[:]),
   }, nil
}

// RequestSigningKey registers the anonymous device. One POST.
func (d *Device) RequestSigningKey() (*SigningKey, error) {
   sum := sha256.Sum256([]byte(d.Verifier))
   challenge := base64.URLEncoding.EncodeToString(sum[:])

   body, err := json.Marshal(map[string]string{
      "version":   "1.0.0",
      "platform":  "web",
      "device_id": d.Id,
      "challenge": challenge,
   })
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest(
      "POST", "https://account.production-public.tubi.io/device/anonymous/signing_key",
      bytes.NewReader(body),
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/json")

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status)
   }

   var out SigningKey
   if err := json.UnmarshalRead(resp.Body, &out); err != nil {
      return nil, err
   }
   return &out, nil
}

// RequestToken exchanges the signing key for an access token. One POST.
func (d *Device) RequestToken(sk *SigningKey) (*Token, error) {
   body, err := json.Marshal(map[string]string{
      "verifier":  d.Verifier,
      "id":        sk.Id,
      "device_id": d.Id,
      "platform":  "web",
   })
   if err != nil {
      return nil, err
   }
   key, err := base64.StdEncoding.DecodeString(sk.Key)
   if err != nil {
      return nil, err
   }
   date, signature := signToken(key, body, time.Now())
   target := "https://account.production-public.tubi.io/device/anonymous/token?" + url.Values{
      "X-Tubi-Signature":     {signature},
      "X-Tubi-Date":          {date},
      "X-Tubi-Expires":       {"30"},
      "X-Tubi-SignedHeaders": {"content-type"},
      "X-Tubi-Algorithm":     {"TUBI-HMAC-SHA256"},
   }.Encode()
   req, err := http.NewRequest("POST", target, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/json")

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status)
   }

   var out Token
   if err := json.UnmarshalRead(resp.Body, &out); err != nil {
      return nil, err
   }
   if out.AccessToken == "" {
      return nil, errors.New("tubi: empty access token")
   }
   return &out, nil
}

type LicenseServer struct {
   Url             string `json:"url"`
   HdcpVersion     string `json:"hdcp_version"`
   AuthHeaderKey   string `json:"auth_header_key"`
   AuthHeaderValue string `json:"auth_header_value"`
}

// AcquireLicense posts the challenge to the license server. One POST.
func (l *LicenseServer) AcquireLicense(body []byte) ([]byte, error) {
   req, err := http.NewRequest("POST", l.Url, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status)
   }
   return io.ReadAll(resp.Body)
}

func (*LicenseServer) CachePath() string {
   return "rosso/provider/tubi/LicenseServer"
}

type Manifest struct {
   Url string `json:"url"`
}

type SigningKey struct {
   Id  string `json:"id"`
   Key string `json:"key"`
}

type Token struct {
   AccessToken string `json:"access_token"`
}

// GetContent fetches the content record. One GET.
func (t *Token) GetContent(contentId int) (*ContentResponse, error) {
   target := "https://content-cdn.production-public.tubi.io/api/v3/content?" + url.Values{
      "content_id":          {strconv.Itoa(contentId)},
      "limit_resolutions[]": {"h265_1080p"},
      "video_resources[]": {
         "hlsv6",
         "hlsv6_playready_psshv0",
      },
   }.Encode()

   req, err := http.NewRequest("GET", target, nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", "Bearer "+t.AccessToken)

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status)
   }

   var content ContentResponse
   if err := json.UnmarshalRead(resp.Body, &content); err != nil {
      return nil, err
   }
   if len(content.VideoResources) == 0 {
      return nil, errors.New("no video resources found for this content")
   }
   return &content, nil
}

type VideoResource struct {
   Type          string        `json:"type"`
   Manifest      Manifest      `json:"manifest"`
   LicenseServer LicenseServer `json:"license_server"`
}
