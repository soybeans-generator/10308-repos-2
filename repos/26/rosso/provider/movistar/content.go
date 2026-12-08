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
   // ficha_sintitulo from conf.php. Asking ver directly keeps the permission
   // cookie: Go drops Cookie when a redirect crosses hosts, and the wl hop
   // (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, which lands
   // on /login and yields no datos_ficha.
   fichaURL = "https://ver.movistarplus.es/ficha/"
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

// Track is what the manifest and the licence need once the ficha has been read.
// It is a separate value because the login token expires long before the
// manifest URL does.
type Track struct {
   Tcdn       string `xml:"tcdn"`
   ContentID  string `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
   Manifest   string `xml:"manifest"`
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

// Ficha reads the content page and records the manifest URL and the ids the
// licence needs. One request.
func (s *Session) Ficha(rawID string) error {
   id, err := ParseID(rawID)
   if err != nil {
      return err
   }
   q := url.Values{"id": {id}, "origin": {"WEB"}}
   if s.Profile != "" {
      q.Set("id_perfil", s.Profile)
   }
   req, err := http.NewRequest(http.MethodGet, fichaURL+"?"+q.Encode(), nil)
   if err != nil {
      return err
   }
   body, err := s.exec(req, "text/html,application/xhtml+xml,*/*;q=0.8")
   if err != nil {
      return err
   }
   loc := fichaRe.FindIndex(body)
   if loc == nil {
      return errors.New("datos_ficha not found (login page?)")
   }
   var d fichaData
   // Decoder reads one value and stops at the matching brace; trailing HTML ignored.
   if err := json.NewDecoder(bytes.NewReader(body[loc[1]-1:])).Decode(&d); err != nil {
      return fmt.Errorf("datos_ficha: %w", err)
   }
   if len(d.VodItems) == 0 {
      return errors.New("no VodItems: not playable or not entitled")
   }
   vi := d.VodItems[0]
   if s.Manifest = vi.UrlVideo; s.Manifest == "" {
      s.Manifest = vi.UrlsVideo.Dash
   }
   if s.Manifest == "" {
      return errors.New("no dash manifest url")
   }
   s.ContentID, s.CasID, s.StreamType = id, vi.CasId, vi.StreamType
   return nil
}

// CdnToken refreshes the x-tcdn-token that the manifest host requires. One
// request.
func (s *Session) CdnToken() error {
   if s.AccountNumber == "" {
      return errors.New("login first")
   }
   body, err := s.signed(http.MethodPost, fmt.Sprintf(tcdnURL, s.AccountNumber), s.Token, []byte("{}"))
   if err != nil {
      return fmt.Errorf("cdn token: %w", err)
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return fmt.Errorf("cdn token: %w", err)
   }
   if tk.AccessToken == "" {
      return errors.New("cdn token: empty access_token")
   }
   s.Tcdn = tk.AccessToken
   return nil
}

// Track returns the cached-value form of what the session holds.
func (s *Session) Track() Track {
   return Track{
      Tcdn:       s.Tcdn,
      ContentID:  s.ContentID,
      CasID:      s.CasID,
      StreamType: s.StreamType,
      Manifest:   s.Manifest,
   }
}

// Restore copies a cached Track back into the session so the licence call can
// run without reading the ficha again.
func (s *Session) Restore(t Track) {
   s.Tcdn, s.ContentID, s.CasID = t.Tcdn, t.ContentID, t.CasID
   s.StreamType, s.Manifest = t.StreamType, t.Manifest
}
