package amc // content.go

import (
   "encoding/json"
   "fmt"
   "net/url"
   "strings"
)

type DRM struct {
   URL            string   `json:"url"`
   JWTToken       string   `json:"jwtToken"`
   EncryptionMode string   `json:"encryptionMode,omitempty"`
   KeySystems     []string `json:"keySystems,omitempty"` // WIDEVINE, PLAYREADY, FAIRPLAY
}

// Authorization is what License expects: the capture sends "Bearer " + jwtToken.
func (d *DRM) Authorization() string { return "Bearer " + d.JWTToken }

type Element struct {
   Type       string          `json:"$type"`
   Zone       string          `json:"$zone,omitempty"`
   Key        string          `json:"key,omitempty"`
   API        *ElementAPI     `json:"api,omitempty"`
   Attributes json.RawMessage `json:"attributes,omitempty"`
}

// ElementAPI marks a bucket the client can page.
type ElementAPI struct {
   TemplateType  string `json:"templateType,omitempty"`
   ID            int    `json:"id,omitempty"`
   ComponentName string `json:"componentName,omitempty"`
   ItemsKey      string `json:"itemsKey,omitempty"`
}

// Playback is the /api/v5/manifest/video response.
type Playback struct {
   ID       int      `json:"id"`
   Type     string   `json:"type"` // VOD, LIVE
   Title    string   `json:"title"`
   Duration int      `json:"duration"` // seconds
   Streams  []Stream `json:"streams"`
}

// GetPlayback asks for playback details, advertising what a web player can
// decode. The capture returned HLS only despite DASH being offered.
func GetPlayback(a *AuthData, videoID int) (*Playback, error) {
   body, err := json.Marshal(map[string]any{
      "mediaCapabilities": []capability{
         {
            Protocols:   []string{"HLS", "DASH"},
            AudioCodecs: []string{"aac"},
            VideoCodecs: []string{"h264"},
         },
         {
            KeySystem:      "WIDEVINE",
            Robustness:     "software",
            Protocols:      []string{"HLS", "DASH"},
            AudioCodecs:    []string{"aac"},
            VideoCodecs:    []string{"h264"},
            EncryptionMode: []string{"CBC", "CTR"},
         },
      },
      "macros": map[string]string{
         "CM-APP-NAME":    "Website",
         "CM-APP-VERSION": appVar,
         "CM-DVC-DNT":     "0",
         "CM-DVC-H":       "900",
         "CM-DVC-W":       "1600",
         "CM-DVC-LANG":    "en-US",
         "CM-DVC-OS":      "28",
         "CM-DVC-TYPE":    "2",
         "CM-WEB-MBL":     "0",
         "CM-WEB-PAGE":    fmt.Sprintf("/video/%d", videoID),
      },
   })
   if err != nil {
      return nil, err
   }
   rawUrl := fmt.Sprintf("%s/api/v5/manifest/video/%d"+
      "?includePlaybackDetails=URL&displayGeoblocked=SHOW", baseURL, videoID)
   resp, err := request("POST", rawUrl, a.authed(), body)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("manifest failed with status: %d", resp.StatusCode)
   }
   var playback Playback
   if err := json.NewDecoder(resp.Body).Decode(&playback); err != nil {
      return nil, err
   }
   return &playback, nil
}

func (*Playback) CachePath() string { return "rosso/provider/amc/Playback" }

func (p *Playback) GetDash() (*Stream, error) {
   for i := range p.Streams {
      if strings.EqualFold(p.Streams[i].Protocol, "DASH") {
         return &p.Streams[i], nil
      }
   }
   return nil, fmt.Errorf("DASH stream not found")
}

// Stream replaces the old Source: the manifest url plus the DRM block that
// carries the license url and the token to present with it.
type Stream struct {
   URL      string `json:"url"`
   Protocol string `json:"protocol"` // HLS, DASH
   DRM      *DRM   `json:"drm,omitempty"`
}

func (*Stream) CachePath() string { return "rosso/provider/amc/Stream" }

// View is one /api/v1/view page: a flat element list whose children live in
// attributes.* rather than in a children field.
type View struct {
   Source     string    `json:"source"`
   DeviceType string    `json:"deviceType"`
   Elements   []Element `json:"elements"`
   Metadata   struct {
      PageTitle string `json:"pageTitle"`
   } `json:"metadata"`
}

// GetView fetches a page. contentType is the ?type= value, "vod" for movies.
func GetView(a *AuthData, contentType string, id int, timezone string) (*View, error) {
   if timezone == "" {
      timezone = "America/Chicago"
   }
   rawUrl := fmt.Sprintf("%s/api/v1/view?type=%s&id=%d&timezone=%s",
      baseURL, url.QueryEscape(contentType), id, url.QueryEscape(timezone))
   resp, err := request("GET", rawUrl, a.authed(), nil)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("view failed with status: %d", resp.StatusCode)
   }
   var view View
   if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
      return nil, err
   }
   return &view, nil
}

type capability struct {
   Protocols      []string `json:"protocols,omitempty"`
   AudioCodecs    []string `json:"audioCodecs,omitempty"`
   VideoCodecs    []string `json:"videoCodecs,omitempty"`
   KeySystem      string   `json:"keySystem,omitempty"`
   Robustness     string   `json:"robustness,omitempty"`
   EncryptionMode []string `json:"encryptionMode,omitempty"`
}
