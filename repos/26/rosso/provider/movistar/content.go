package movistar

import (
   "bytes"
   "encoding/json"
   "errors"
   "fmt"
   "net/http"
   "net/url"
   "regexp"
   "strconv"
   "strings"
)

const (
   fichaURL = "https://wl.movistarplus.es/ficha"
   tcdnURL  = "https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh"
)

var fichaRe = regexp.MustCompile(`datos_ficha\s*=\s*\{`)

// ParseID accepts a bare id or a /ficha?id=... URL.
func ParseID(in string) (string, error) {
   in = strings.TrimSpace(in)
   if isNum(in) {
      return in, nil
   }
   if u, err := url.Parse(in); err == nil {
      if v := u.Query().Get("id"); isNum(v) {
         return v, nil
      }
   }
   return "", fmt.Errorf("no content id in %q", in)
}

func isNum(s string) bool {
   _, err := strconv.ParseUint(s, 10, 64)
   return err == nil
}

// Track is what the manifest and the licence need once MPD has resolved a
// content id. It is a separate value because the login token expires long
// before the manifest URL does.
type Track struct {
   Tcdn       string `xml:"tcdn"`
   ContentID  string `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
}

// CachePath lets a maya.Cache store the resolved track.
func (Track) CachePath() string { return "track.xml" }

type fichaData struct {
   VodItems []struct {
      UrlVideo   string `json:"UrlVideo"`
      CasId      string `json:"CasId"`
      StreamType string `json:"streamType"`
      UrlsVideo  struct {
         Dash string `json:"dash"`
      } `json:"UrlsVideo"`
   } `json:"VodItems"`
}

// MPD resolves a content id (or /ficha?id=... URL) to its DASH manifest URL,
// together with the x-tcdn-token that URL requires. The manifest itself is not
// fetched: it 302s to an edge host and only serves with that header. It also
// records the ids the licence call needs.
func (s *Session) MPD(rawID string) (mpdURL, tcdn string, err error) {
   id, err := ParseID(rawID)
   if err != nil {
      return "", "", err
   }
   q := url.Values{"id": {id}, "origin": {"WEB"}}
   if s.Profile != "" {
      q.Set("id_perfil", s.Profile)
   }
   req, err := http.NewRequest(http.MethodGet, fichaURL+"?"+q.Encode(), nil)
   if err != nil {
      return "", "", err
   }
   body, err := s.exec(req, "text/html,application/xhtml+xml,*/*;q=0.8")
   if err != nil {
      return "", "", err
   }
   loc := fichaRe.FindIndex(body)
   if loc == nil {
      return "", "", errors.New("datos_ficha not found (login page?)")
   }
   var d fichaData
   // Decoder reads one value and stops at the matching brace; trailing HTML ignored.
   if err := json.NewDecoder(bytes.NewReader(body[loc[1]-1:])).Decode(&d); err != nil {
      return "", "", fmt.Errorf("datos_ficha: %w", err)
   }
   if len(d.VodItems) == 0 {
      return "", "", errors.New("no VodItems: not playable or not entitled")
   }
   vi := d.VodItems[0]
   if mpdURL = vi.UrlVideo; mpdURL == "" {
      mpdURL = vi.UrlsVideo.Dash
   }
   if mpdURL == "" {
      return "", "", errors.New("no dash manifest url")
   }
   s.ContentID, s.CasID, s.StreamType = id, vi.CasId, vi.StreamType

   if s.AccountNumber == "" {
      return "", "", errors.New("login first")
   }
   body, err = s.signed(http.MethodPost, fmt.Sprintf(tcdnURL, s.AccountNumber), s.Token, []byte("{}"))
   if err != nil {
      return "", "", fmt.Errorf("cdn token: %w", err)
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", "", fmt.Errorf("cdn token: %w", err)
   }
   if tk.AccessToken == "" {
      return "", "", errors.New("cdn token: empty access_token")
   }
   return mpdURL, tk.AccessToken, nil
}

// Track returns the cached-value form of what MPD just recorded.
func (s *Session) Track(tcdn string) Track {
   return Track{
      Tcdn:       tcdn,
      ContentID:  s.ContentID,
      CasID:      s.CasID,
      StreamType: s.StreamType,
   }
}

// Restore copies a cached Track back into the session so License can run
// without resolving the content again.
func (s *Session) Restore(t Track) {
   s.ContentID, s.CasID, s.StreamType = t.ContentID, t.CasID, t.StreamType
}
