package amc // content.go

import (
   "encoding/json"
   "fmt"
)

type DRM struct {
   URL            string   `json:"url"`
   JWTToken       string   `json:"jwtToken"`
   EncryptionMode string   `json:"encryptionMode,omitempty"`
   KeySystems     []string `json:"keySystems,omitempty"` // WIDEVINE, PLAYREADY, FAIRPLAY
}

// Authorization is what License expects: the capture sends "Bearer " + jwtToken.
func (d *DRM) Authorization() string { return "Bearer " + d.JWTToken }

// Stream is one playback manifest. Its DRM token carries a sid claim bound to
// this session, so it must be the one used when licensing.
type Stream struct {
   URL      string `json:"url"`
   Protocol string `json:"protocol"` // DASH, HLS
   DRM      *DRM   `json:"drm,omitempty"`
}

// GetStream resolves a Vod.PlayerURLCallback url into its DASH entry.
func GetStream(a *AuthData, playbackURL string) (*Stream, error) {
   resp, err := request("GET", playbackURL, a.authed(), nil)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("playback callback failed with status: %d", resp.StatusCode)
   }
   var callback struct {
      Dash []Stream `json:"dash"`
   }
   if err := json.NewDecoder(resp.Body).Decode(&callback); err != nil {
      return nil, err
   }
   if len(callback.Dash) == 0 {
      return nil, fmt.Errorf("no DASH entry in playback callback")
   }
   stream := callback.Dash[0]
   if stream.DRM == nil || stream.DRM.JWTToken == "" {
      return nil, fmt.Errorf("DASH entry has no DRM token")
   }
   return &stream, nil
}

func (*Stream) CachePath() string { return "rosso/provider/amc/Stream" }

// The manifest endpoint (/api/v5/manifest/video) hands back a MediaTailor SSAI
// url that answers 504 "Unable to obtain template manifest", so playback is
// resolved through /api/v4/vod: its playerUrlCallback serves the same asset
// straight from dve-streams, already carrying a DASH entry.
type Vod struct {
   ID                int    `json:"id"`
   Title             string `json:"title"`
   Duration          int    `json:"duration"`
   PlayerURLCallback string `json:"playerUrlCallback"`
}

func GetVod(a *AuthData, videoID int) (*Vod, error) {
   rawUrl := fmt.Sprintf("%s/api/v4/vod/%d?includePlaybackDetails=URL", baseURL, videoID)
   resp, err := request("GET", rawUrl, a.authed(), nil)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   if resp.StatusCode != 200 {
      return nil, fmt.Errorf("vod failed with status: %d", resp.StatusCode)
   }
   var vod Vod
   if err := json.NewDecoder(resp.Body).Decode(&vod); err != nil {
      return nil, err
   }
   if vod.PlayerURLCallback == "" {
      return nil, fmt.Errorf("no playerUrlCallback for %d", videoID)
   }
   return &vod, nil
}

func (*Vod) CachePath() string { return "rosso/provider/amc/Vod" }
