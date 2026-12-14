package canal

import (
   "bytes"
   "crypto/hmac"
   "crypto/sha256"
   "encoding/base64"
   "encoding/json/v2"
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"
   "strconv"
   "strings"
   "time"
)

// Global variables for authentication
const (
   client_key = "web.NhFyz4KsZ54"
   secret_key = "OXh0-pIwu3gEXz1UiJtqLPscZQot3a0q"
)

const device_serial = "!!!!"

const user_agent = "Mozilla/5.0 Windows"

func Do(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

func doGet(rawUrl string, headers map[string]string) (*http.Response, error) {
   req, err := http.NewRequest("GET", rawUrl, nil)
   if err != nil {
      return nil, err
   }
   for key, val := range headers {
      req.Header.Set(key, val)
   }
   return Do(req)
}

func doPost(rawUrl string, headers map[string]string, body []byte) (*http.Response, error) {
   req, err := http.NewRequest("POST", rawUrl, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   for key, val := range headers {
      req.Header.Set(key, val)
   }
   return Do(req)
}

func get_client(target string, body []byte) (string, error) {
   encoding := base64.RawURLEncoding
   // 1. base64 raw URL decode secret key
   decoded_key, err := encoding.DecodeString(secret_key)
   if err != nil {
      return "", err
   }
   // Prepare timestamp as string immediately
   timestamp := strconv.FormatInt(time.Now().Unix(), 10)
   body_checksum := sha256.Sum256(body)
   encoded_body_hash := encoding.EncodeToString(body_checksum[:])
   // 2. hmac.New(sha256.New, secret key)
   hash := hmac.New(sha256.New, decoded_key)
   // 3, 4, 5. Write components to the hasher
   io.WriteString(hash, target)
   io.WriteString(hash, encoded_body_hash)
   io.WriteString(hash, timestamp)
   // 6. base64 raw URL encode the hmac sum
   signature := encoding.EncodeToString(hash.Sum(nil))
   // Construct final result string using strings.Builder
   var data strings.Builder
   data.WriteString("Client key=")
   data.WriteString(client_key)
   data.WriteString(",time=")
   data.WriteString(timestamp)
   data.WriteString(",sig=")
   data.WriteString(signature)
   return data.String(), nil
}

type Asset struct {
   Title  string `json:"title"`
   Images []struct {
      Size string `json:"size"`
      Type string `json:"type"`
      Url  string `json:"url"`
   } `json:"images"`
   Id string `json:"id"`
}

func (a *Asset) String() string {
   var data strings.Builder
   data.WriteString("title: ")
   data.WriteString(a.Title)
   for _, image := range a.Images {
      if image.Size == "lg" {
         if image.Type == "la" {
            data.WriteString("\nimage: ")
            data.WriteString(image.Url)
         }
      }
   }
   data.WriteString("\nid: ")
   data.WriteString(a.Id)
   return data.String()
}

type Episode struct {
   Desc   string `json:"desc"`
   Id     string `json:"id"`
   Params struct {
      SeriesEpisode int `json:"seriesEpisode"`
   } `json:"params"`
   Title string `json:"title"`
}

func (e *Episode) String() string {
   data := &strings.Builder{}
   fmt.Fprintln(data, "episode:", e.Params.SeriesEpisode)
   fmt.Fprintln(data, "title:", e.Title)
   fmt.Fprintln(data, "desc:", e.Desc)
   fmt.Fprint(data, "tracking: ", e.Id)
   return data.String()
}

type Login struct {
   SsoToken string `json:"ssoToken"` // this last one day
}

type Player struct {
   Drm struct {
      LicenseUrl string `json:"licenseUrl"`
   } `json:"drm"`
   Subtitles []struct {
      Url string `json:"url"`
   } `json:"subtitles"`
   Url string `json:"url"` // MPD
}

func (*Player) CachePath() string {
   return "rosso/provider/canal/Player"
}

func (p *Player) FetchWidevine(body []byte) ([]byte, error) {
   resp, err := doPost(p.Drm.LicenseUrl, nil, body)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   return io.ReadAll(resp.Body)
}

type Session struct {
   SsoToken string `json:"ssoToken"`
   Token    string `json:"token"` // this last one hour
}

func FetchSession(ssoToken string) (*Session, error) {
   body, err := json.Marshal(map[string]string{
      "brand":        "m7cp",
      "deviceSerial": device_serial,
      "deviceType":   "PC",
      "ssoToken":     ssoToken,
   })
   if err != nil {
      return nil, err
   }
   resp, err := doPost(
      "https://tvapi-hlm2.solocoo.tv/v1/session",
      nil,
      body,
   )
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Session
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result, nil
}

func (*Session) CachePath() string {
   return "rosso/provider/canal/Session"
}

func (s *Session) Episodes(tracking string, season int) ([]Episode, error) {
   location := &url.URL{
      Scheme: "https",
      Host:   "tvapi-hlm2.solocoo.tv",
      Path:   "/v1/assets",
      RawQuery: url.Values{
         "limit": {"99"},
         "query": {fmt.Sprintf("episodes,%v,season,%v", tracking, season)},
      }.Encode(),
   }
   resp, err := doGet(location.String(), map[string]string{"authorization": "Bearer " + s.Token})
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Assets []Episode `json:"assets"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return result.Assets, nil
}

func (s *Session) Player(tracking string) (*Player, error) {
   body, err := json.Marshal(map[string]any{
      "player": map[string]any{
         "capabilities": map[string]any{
            "drmSystems": []string{"Widevine"},
            "mediaTypes": []string{"DASH"},
         },
      },
   })
   if err != nil {
      return nil, err
   }
   resp, err := doPost(
      fmt.Sprintf("https://tvapi-hlm2.solocoo.tv/v1/assets/%v/play", tracking),
      map[string]string{
         "authorization": "Bearer " + s.Token,
         "content-type":  "application/json",
      },
      body,
   )
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Player
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result, nil
}

func (s *Session) Search(query string) ([]Asset, error) {
   location := &url.URL{
      Scheme:   "https",
      Host:     "tvapi-hlm2.solocoo.tv",
      Path:     "/v1/search",
      RawQuery: url.Values{"query": {query}}.Encode(),
   }
   resp, err := doGet(location.String(), map[string]string{"authorization": "Bearer " + s.Token})
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Collection []struct {
         Assets []Asset `json:"assets"`
         Label  string  `json:"label"`
      } `json:"collection"`
      Message string `json:"message"` // 2026-05-30
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if result.Message != "" {
      return nil, errors.New(result.Message)
   }
   for _, collection := range result.Collection {
      if collection.Label == "sg.ui.search.vod" {
         return collection.Assets, nil
      }
   }
   return nil, errors.New("no vod found")
}

type Ticket struct {
   Ticket string `json:"ticket"`
}

func FetchTicket() (*Ticket, error) {
   body, err := json.Marshal(map[string]any{
      "deviceInfo": map[string]string{
         "brand":        "m7cp", // sg.ui.sso.fatal.internal_error
         "deviceModel":  "Firefox",
         "deviceOem":    "Firefox",
         "deviceSerial": device_serial,
         "deviceType":   "PC",
         "osVersion":    "Windows 10",
      },
   })
   if err != nil {
      return nil, err
   }
   target := "https://m7cp.login.solocoo.tv/login"
   client, err := get_client(target, body)
   if err != nil {
      return nil, err
   }
   resp, err := doPost(
      target,
      map[string]string{
         "authorization": client,
         "user-agent":    user_agent,
      },
      body,
   )
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Ticket
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result, nil
}

func (t *Ticket) Login(username, password string) (*Login, error) {
   body, err := json.Marshal(map[string]any{
      "ticket": t.Ticket,
      "userInput": map[string]string{
         "username": username,
         "password": password,
      },
   })
   if err != nil {
      return nil, err
   }
   target := "https://m7cp.login.solocoo.tv/login"
   client, err := get_client(target, body)
   if err != nil {
      return nil, err
   }
   resp, err := doPost(
      target,
      map[string]string{
         "authorization": client,
         "user-agent":    user_agent,
      },
      body,
   )
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Login
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if resp.StatusCode != http.StatusOK {
      return nil, errors.New(resp.Status)
   }
   return &result, nil
}
