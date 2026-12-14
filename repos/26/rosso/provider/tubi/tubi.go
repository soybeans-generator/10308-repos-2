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

// deviceToken exchanges the signing key for an anonymous access token.
func deviceToken(deviceId, verifier, id string, key []byte) (string, error) {
   body, err := json.Marshal(map[string]string{
      "verifier":  verifier,
      "id":        id,
      "platform":  "web",
      "device_id": deviceId,
   })
   if err != nil {
      return "", err
   }

   req, err := http.NewRequest("POST", signedTokenUrl(key, body, time.Now()), bytes.NewReader(body))
   if err != nil {
      return "", err
   }
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")

   resp, err := do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return "", errors.New(resp.Status + ": " + string(data))
   }

   var out struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(data, &out); err != nil {
      return "", err
   }
   if out.AccessToken == "" {
      return "", errors.New("tubi: empty access token")
   }
   return out.AccessToken, nil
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

// signingKey registers the anonymous device and returns the key id and the
// base64 HMAC key.
func signingKey(deviceId, challenge string) (string, string, error) {
   body, err := json.Marshal(map[string]string{
      "challenge": challenge,
      "version":   "1.0.0",
      "platform":  "web",
      "device_id": deviceId,
   })
   if err != nil {
      return "", "", err
   }

   req, err := http.NewRequest("POST", "https://account.production-public.tubi.io/device/anonymous/signing_key", bytes.NewReader(body))
   if err != nil {
      return "", "", err
   }
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")

   resp, err := do(req)
   if err != nil {
      return "", "", err
   }
   defer resp.Body.Close()

   data, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", "", err
   }
   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return "", "", errors.New(resp.Status + ": " + string(data))
   }

   var out struct {
      Id  string `json:"id"`
      Key string `json:"key"`
   }
   if err := json.Unmarshal(data, &out); err != nil {
      return "", "", err
   }
   return out.Id, out.Key, nil
}

type ContentResponse struct {
   VideoResources []VideoResource `json:"video_resources"`
}

func GetContent(contentId int) (*ContentResponse, error) {
   var u [16]byte
   if _, err := rand.Read(u[:]); err != nil {
      return nil, err
   }
   u[6] = u[6]&0x0f | 0x40
   u[8] = u[8]&0x3f | 0x80
   deviceId := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

   var v [16]byte
   if _, err := rand.Read(v[:]); err != nil {
      return nil, err
   }
   verifier := hex.EncodeToString(v[:])
   sum := sha256.Sum256([]byte(verifier))
   challenge := base64.URLEncoding.EncodeToString(sum[:])

   id, keyBase64, err := signingKey(deviceId, challenge)
   if err != nil {
      return nil, err
   }
   key, err := base64.StdEncoding.DecodeString(keyBase64)
   if err != nil {
      return nil, err
   }
   token, err := deviceToken(deviceId, verifier, id, key)
   if err != nil {
      return nil, err
   }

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
   req.Header.Set("Authorization", "Bearer "+token)
   req.Header.Set("Accept-Version", "~5.0.0")
   req.Header.Set("X-Capability", `{"content_types":["se"]}`)
   req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")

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

type VideoResource struct {
   Manifest      Manifest      `json:"manifest"`
   LicenseServer LicenseServer `json:"license_server"`
}
