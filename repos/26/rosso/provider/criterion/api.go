package criterion // api.go

import (
   "bytes"
   "encoding/json/v2"
   "fmt"
   "io"
   "net/http"
)

// APIBase is the Next.js app that serves the catalogue and playback endpoints.
const APIBase = "https://www.criterionchannel.com"

// Playback is GET /api/playback/{media_id}. The signed tokens in it are what
// make manifest.mpd playable, so this is the request that must follow Media.
type Playback struct {
   Playlist []struct {
      MediaID  string   `json:"mediaid"`
      Title    string   `json:"title"`
      Duration int      `json:"duration"`
      DRM      bool     `json:"drm"`
      Sources  []Source `json:"sources"`
   } `json:"playlist"`
}

// GetDash picks the DASH variant, which carries the Widevine licence URL.
func (p *Playback) GetDash() (*Source, error) {
   for _, item := range p.Playlist {
      for index := range item.Sources {
         if item.Sources[index].Type == "application/dash+xml" {
            return &item.Sources[index], nil
         }
      }
   }
   return nil, fmt.Errorf("DASH media file not found")
}

// Session authenticates the criterionchannel.com API. Token is the Auth0 access
// token from the device grant, sent as a bearer.
type Session struct {
   Token string `json:"access_token"`
}

// CachePath reports where the session is cached.
func (*Session) CachePath() string {
   return "rosso/provider/criterion/Session"
}

// FetchPlayback returns the signed playback entries for one media id. This is
// the only authenticated request in the package: the bearer comes straight off
// Session.Token.
func (s *Session) FetchPlayback(mediaID string) (*Playback, error) {
   req, err := http.NewRequest("GET", APIBase+"/api/playback/"+mediaID, nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set("accept", "application/json")
   if s.Token != "" {
      req.Header.Set("authorization", "Bearer "+s.Token)
   }

   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, fmt.Errorf("playback: %v", resp.Status)
   }

   var result Playback
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result, nil
}

// Source is one playback variant from /api/playback. File is the signed
// manifest URL; Drm holds the licence endpoints for that same variant.
type Source struct {
   File string `json:"file"`
   Type string `json:"type"`
   Drm  struct {
      Widevine struct {
         URL string `json:"url"`
      } `json:"widevine"`
      PlayReady struct {
         URL string `json:"url"`
      } `json:"playready"`
   } `json:"drm"`
}

// CachePath reports where the picked source is cached.
func (*Source) CachePath() string {
   return "rosso/provider/criterion/Source"
}

// FetchWidevine posts a Widevine challenge to the licence URL from playback and
// returns the raw licence response. The request is unchanged from the old host;
// only the URL now comes from the playback JSON, so headers can be added here
// once the licence exchange is captured.
func (s *Source) FetchWidevine(body []byte) ([]byte, error) {
   if s.Drm.Widevine.URL == "" {
      return nil, fmt.Errorf("no widevine URL for %v", s.Type)
   }
   req, err := http.NewRequest("POST", s.Drm.Widevine.URL, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   resp, err := do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   return io.ReadAll(resp.Body)
}
