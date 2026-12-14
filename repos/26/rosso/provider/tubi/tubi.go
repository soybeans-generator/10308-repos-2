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
   "io"
   "log"
   "net/http"
   "net/url"
   "strconv"
   "time"
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"

func AcquireLicense(server *LicenseServer, body []byte) ([]byte, error) {
   req, err := http.NewRequest("POST", server.Url, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   if server.AuthHeaderKey != "" {
      req.Header.Set(server.AuthHeaderKey, server.AuthHeaderValue)
   }

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status + ": " + string(data))
   }
   return data, nil
}

// NewVerifier returns the client nonce that ties the two handshake requests together.
func NewVerifier() (string, error) {
   var v [16]byte
   if _, err := rand.Read(v[:]); err != nil {
      return "", err
   }
   return hex.EncodeToString(v[:]), nil
}

func do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

func hmacSHA256(key, msg []byte) []byte {
   m := hmac.New(sha256.New, key)
   m.Write(msg)
   return m.Sum(nil)
}

func signedTokenUrl(key, body []byte, now time.Time) string {
   path := "/device/anonymous/token"
   date := now.UTC().Format("20060102T150405Z")

   bodySum := sha256.Sum256(body)
   canonical := "POST\n" + path + "\n\ncontent-type:application/json\n\ncontent-type\n" + hex.EncodeToString(bodySum[:])
   canonicalSum := sha256.Sum256([]byte(canonical))
   toSign := "TUBI-HMAC-SHA256\n" + date + "\n" + hex.EncodeToString(canonicalSum[:])

   material := append([]byte("TUBI"), key...)
   material = hmacSHA256(material, []byte(date[:8]))
   material = hmacSHA256(material, []byte("tubi_request"))
   signature := hex.EncodeToString(hmacSHA256(material, []byte(toSign)))

   q := url.Values{
      "X-Tubi-Algorithm":     {"TUBI-HMAC-SHA256"},
      "X-Tubi-Date":          {date},
      "X-Tubi-Expires":       {"30"},
      "X-Tubi-SignedHeaders": {"content-type"},
      "X-Tubi-Signature":     {signature},
   }
   return "https://account.production-public.tubi.io" + path + "?" + q.Encode()
}

type ContentResponse struct {
   VideoResources []VideoResource `json:"video_resources"`
}

// GetContent fetches the content record. One GET.
func GetContent(tok *Token, deviceId string, contentId int) (*ContentResponse, error) {
   target := "https://content-cdn.production-public.tubi.io/api/v3/content?" + url.Values{
      "app_id":                    {"tubitv"},
      "platform":                  {"web"},
      "content_id":                {strconv.Itoa(contentId)},
      "device_id":                 {deviceId},
      "include_available_sibling": {"true"},
      "include_channels":          {"true"},
      "limit_resolutions[]":       {"h264_1080p"},
      "video_resource_tag":        {"with_fallback"},
      "video_resources[]": {
         "hlsv6_widevine_nonclearlead",
         "hlsv6_playready_psshv0",
         "hlsv6_fairplay",
         "hlsv6",
      },
   }.Encode()

   req, err := http.NewRequest("GET", target, nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
   req.Header.Set("Accept-Version", "~5.0.0")
   req.Header.Set("X-Capability", `{"content_types":["se"]}`)
   req.Header.Set("User-Agent", userAgent)

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status + ": " + string(data))
   }

   var content ContentResponse
   if err := json.Unmarshal(data, &content); err != nil {
      return nil, err
   }
   if len(content.VideoResources) == 0 {
      return nil, errors.New("no video resources found for this content")
   }
   return &content, nil
}

type LicenseServer struct {
   Url             string `json:"url"`
   HdcpVersion     string `json:"hdcp_version"`
   AuthHeaderKey   string `json:"auth_header_key"`
   AuthHeaderValue string `json:"auth_header_value"`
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

// RequestSigningKey registers the anonymous device. One POST.
func RequestSigningKey(deviceId, verifier string) (*SigningKey, error) {
   sum := sha256.Sum256([]byte(verifier))
   challenge := base64.URLEncoding.EncodeToString(sum[:])

   body, err := json.Marshal(map[string]string{
      "challenge": challenge,
      "version":   "1.0.0",
      "platform":  "web",
      "device_id": deviceId,
   })
   if err != nil {
      return nil, err
   }

   req, err := http.NewRequest("POST", "https://account.production-public.tubi.io/device/anonymous/signing_key", bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent", userAgent)

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status + ": " + string(data))
   }

   var out SigningKey
   if err := json.Unmarshal(data, &out); err != nil {
      return nil, err
   }
   return &out, nil
}

type Token struct {
   AccessToken string `json:"access_token"`
}

// RequestToken exchanges the signing key for an access token. One POST.
func RequestToken(sk *SigningKey, deviceId, verifier string) (*Token, error) {
   body, err := json.Marshal(map[string]string{
      "verifier":  verifier,
      "id":        sk.Id,
      "platform":  "web",
      "device_id": deviceId,
   })
   if err != nil {
      return nil, err
   }

   key, err := base64.StdEncoding.DecodeString(sk.Key)
   if err != nil {
      return nil, err
   }

   req, err := http.NewRequest("POST", signedTokenUrl(key, body, time.Now()), bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent", userAgent)

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return nil, errors.New(resp.Status + ": " + string(data))
   }

   var out Token
   if err := json.Unmarshal(data, &out); err != nil {
      return nil, err
   }
   if out.AccessToken == "" {
      return nil, errors.New("tubi: empty access token")
   }
   return &out, nil
}

type VideoResource struct {
   Manifest      Manifest      `json:"manifest"`
   LicenseServer LicenseServer `json:"license_server"`
}
