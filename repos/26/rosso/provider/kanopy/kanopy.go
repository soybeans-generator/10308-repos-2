package kanopy

import (
   "bytes"
   "encoding/json/v2"
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "path"
   "strconv"
   "strings"
   "sync/atomic"
)

var errQuotaExceeded = errors.New("http: request quota exceeded")

func CreateLicense(loginData *Login, manifestData *Manifest, challenge []byte) ([]byte, error) {
   endpoint := &url.URL{
      Scheme: "https",
      Host:   "www.kanopy.com",
      Path:   "/kapi/licenses/widevine/" + manifestData.DrmLicenseId,
   }
   req, err := http.NewRequest("POST", endpoint.String(), bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", "Bearer "+loginData.Jwt)
   req.Header.Set("x-version", "web/undefined/undefined/undefined")
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   return io.ReadAll(resp.Body)
}

func do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

type Caption struct {
   Language string `json:"language"`
   Files    []File `json:"files"`
   Label    string `json:"label"`
}

type File struct {
   Type string `json:"type"`
   Url  string `json:"url"`
}

type Login struct {
   Jwt               string `json:"jwt"`
   VisitorId         string `json:"visitorId"`
   UserId            int    `json:"userId"`
   KanopyKidsEnabled bool   `json:"kanopyKidsEnabled"`
   WebshopId         int    `json:"webshopId"`
   WebshopCode       string `json:"webshopCode"`
   UserRole          string `json:"userRole"`
}

func LoginUser(email string, password string) (*Login, error) {
   body, err := json.Marshal(map[string]any{
      "credentialType": "email",
      "emailUser": map[string]string{
         "email":    email,
         "password": password,
      },
   })
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest("POST", "https://www.kanopy.com/kapi/login", bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("content-type", "application/json")
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Login
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   return &result, nil
}

func (*Login) CachePath() string {
   return "rosso/provider/kanopy/Login"
}

type Manifest struct {
   Url            string `json:"url"`
   ManifestType   string `json:"manifestType"`
   DrmType        string `json:"drmType"`
   StorageService string `json:"storageService"`
   Cdn            string `json:"cdn"`
   DrmLicenseId   string `json:"drmLicenseID"`
}

type Membership struct {
   IdentityId         int    `json:"identityId"`
   DomainId           int    `json:"domainId"`
   UserId             int    `json:"userId"`
   Status             string `json:"status"`
   IsDefault          bool   `json:"isDefault"`
   Sitename           string `json:"sitename"`
   Subdomain          string `json:"subdomain"`
   TicketsAvailable   int    `json:"ticketsAvailable"`
   MaxTicketsPerMonth int    `json:"maxTicketsPerMonth"`
}

func GetMemberships(loginData *Login) ([]Membership, error) {
   endpoint := &url.URL{
      Scheme: "https",
      Host:   "www.kanopy.com",
      Path:   "/kapi/memberships",
   }

   query := url.Values{}
   query.Set("userId", strconv.Itoa(loginData.UserId))
   endpoint.RawQuery = query.Encode()

   req, err := http.NewRequest("GET", endpoint.String(), nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", "Bearer "+loginData.Jwt)
   req.Header.Set("x-version", "web/undefined/undefined/undefined")

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   var result struct {
      List []Membership `json:"list"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return result.List, nil
}

func (*Membership) CachePath() string {
   return "rosso/provider/kanopy/Membership"
}

type PlayRequest struct {
   DomainId int `json:"domainId"`
   UserId   int `json:"userId"`
   VideoId  int `json:"videoId"`
}

type PlayResponse struct {
   Captions  []Caption  `json:"captions"`
   Manifests []Manifest `json:"manifests"`
   PlayId    string     `json:"playId"`

   HttpCode     int    `json:"httpCode"`       // 2026-08-17: error status code from API
   ErrorMsgLong string `json:"error_msg_long"` // 2026-08-17: error description from API
}

func CreatePlay(loginData *Login, membershipData *Membership, videoData *Video) (*PlayResponse, error) {
   body, err := json.Marshal(PlayRequest{
      DomainId: membershipData.DomainId,
      UserId:   loginData.UserId,
      VideoId:  videoData.VideoId,
   })
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest("POST", "https://www.kanopy.com/kapi/plays", bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", "Bearer "+loginData.Jwt)
   req.Header.Set("content-type", "application/json")
   req.Header.Set("x-version", "web/undefined/undefined/undefined")

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result PlayResponse
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }

   // 2026-08-17: check error response from API
   if result.HttpCode != 0 {
      return nil, &result
   }

   return &result, nil
}

func (p *PlayResponse) Error() string {
   return fmt.Sprintf("kanopy: plays request failed: %d: %s",
      p.HttpCode, p.ErrorMsgLong)
}

func (p *PlayResponse) GetDash() (*Manifest, error) {
   for _, manifest_data := range p.Manifests {
      if manifest_data.ManifestType == "dash" {
         return &manifest_data, nil
      }
   }
   return nil, errors.New("dash manifest not found")
}

// Transport fails every chunk request after the first 100.
// Base must be set by the caller; use it as a pointer, never copy it (atomic.Int64).
type Transport struct {
   Base http.RoundTripper
   n    atomic.Int64
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
   if strings.HasPrefix(req.URL.Path, "/chunk-guard/") {
      if t.n.Add(1) > 100 {
         return nil, errQuotaExceeded
      }
   }
   return t.Base.RoundTrip(req)
}

type Video struct {
   VideoId         int    `json:"videoId"`
   Title           string `json:"title"`
   DescriptionHtml string `json:"descriptionHtml"`
   DurationSeconds int    `json:"durationSeconds"`
   Alias           string `json:"alias"`
}

func GetVideo(loginData *Login, alias string) (*Video, error) {
   endpoint := &url.URL{
      Scheme: "https",
      Host:   "www.kanopy.com",
      Path:   "/kapi/videos/alias/" + alias,
   }

   req, err := http.NewRequest("GET", endpoint.String(), nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", "Bearer "+loginData.Jwt)

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   var result struct {
      Video Video `json:"video"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result.Video, nil
}

// https://kanopy.com/product/6440418
// https://kanopy.com/en/product/6440418
// https://kanopy.com/video/6440418
// https://kanopy.com/en/irving/product/6440418
// https://kanopy.com/en/irving/product/genius-party
// https://kanopy.com/en/irving/video/6440418
// https://kanopy.com/en/irving/video/genius-party
// https://kanopy.com/en/irving/video/justwatch-6440418
// https://kanopy.com/en/product/genius-party
// https://kanopy.com/en/video/6440418
// https://kanopy.com/en/video/genius-party
// https://kanopy.com/en/video/justwatch-6440418
// https://kanopy.com/irving/product/6440418
// https://kanopy.com/irving/product/genius-party
// https://kanopy.com/irving/video/6440418
// https://kanopy.com/irving/video/genius-party
// https://kanopy.com/irving/video/justwatch-6440418
// https://kanopy.com/product/genius-party
// https://kanopy.com/product/justwatch-6440418
// https://kanopy.com/video/genius-party
// https://kanopy.com/video/justwatch-6440418
func ParseVideo(rawUrl string) (*Video, error) {
   parsedUrl, err := url.Parse(rawUrl)
   if err != nil {
      return nil, err
   }
   slug := path.Base(parsedUrl.Path)
   video := &Video{}
   idStr := strings.TrimPrefix(slug, "justwatch-")
   if id, err := strconv.Atoi(idStr); err == nil {
      video.VideoId = id
   } else {
      video.Alias = slug
   }
   return video, nil
}

func (v *Video) CachePath() string {
   return "rosso/provider/kanopy/Video"
}
