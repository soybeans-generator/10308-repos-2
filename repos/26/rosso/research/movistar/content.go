package movistar

import (
   "bytes"
   "context"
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
   fichaURL   = "https://wl.movistarplus.es/ficha?id=%s&origin=WEB"
   tcdnURL    = "https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh"
   tcdnHeader = "x-tcdn-token"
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

// Track is the MPD plus what you need to play it.
type Track struct {
   ID          string
   Title       string
   ManifestURL string // UrlVideo; 302s to the CDN
   CDNURL      string // manifest URL after the 302
   Tcdn        string // x-tcdn-token used
   Body        []byte // the MPD itself
}

type fichaData struct {
   Id       json.Number `json:"Id"`
   Titulo   string      `json:"titulo"`
   VodItems []struct {
      UrlVideo  string `json:"UrlVideo"`
      UrlsVideo struct {
         Dash string `json:"dash"`
      } `json:"UrlsVideo"`
   } `json:"VodItems"`
}

// Ficha pulls datos_ficha out of the page and returns the manifest URL.
func (s *Session) Ficha(ctx context.Context, id string) (*Track, error) {
   req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(fichaURL, id), nil)
   if err != nil {
      return nil, err
   }
   _, body, err := s.exec(req, "text/html,application/xhtml+xml,*/*;q=0.8")
   if err != nil {
      return nil, err
   }
   loc := fichaRe.FindIndex(body)
   if loc == nil {
      return nil, errors.New("datos_ficha not found (login page?)")
   }
   var d fichaData
   // Decoder reads one value and stops at the matching brace; trailing HTML ignored.
   if err := json.NewDecoder(bytes.NewReader(body[loc[1]-1:])).Decode(&d); err != nil {
      return nil, fmt.Errorf("datos_ficha: %w", err)
   }
   if len(d.VodItems) == 0 {
      return nil, errors.New("no VodItems: not playable or not entitled")
   }
   t := &Track{ID: d.Id.String(), Title: d.Titulo, ManifestURL: d.VodItems[0].UrlVideo}
   if t.ManifestURL == "" {
      t.ManifestURL = d.VodItems[0].UrlsVideo.Dash
   }
   if t.ManifestURL == "" {
      return nil, errors.New("no dash manifest url")
   }
   return t, nil
}

// CdnToken refreshes the x-tcdn-token for the account.
func (s *Session) CdnToken(ctx context.Context) (string, error) {
   u := fmt.Sprintf(tcdnURL, s.AccountID)
   req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader("{}"))
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, u, s.Token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/json")
   _, body, err := s.exec(req, acceptJSON)
   if err != nil {
      return "", err
   }
   var tk struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tk); err != nil {
      return "", fmt.Errorf("cdn token: %w", err)
   }
   if tk.AccessToken == "" {
      return "", errors.New("cdn token: empty access_token")
   }
   return tk.AccessToken, nil
}

// Resolve is the whole chain: ficha -> cdn token -> manifest.
func (s *Session) Resolve(ctx context.Context, rawID string) (*Track, error) {
   id, err := ParseID(rawID)
   if err != nil {
      return nil, err
   }
   t, err := s.Ficha(ctx, id)
   if err != nil {
      return nil, err
   }
   if t.Tcdn, err = s.CdnToken(ctx); err != nil {
      return nil, err
   }
   req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.ManifestURL, nil)
   if err != nil {
      return nil, err
   }
   req.Header.Set(tcdnHeader, t.Tcdn)
   req.Header.Set("Accept-Language", "en-US,en;q=0.5")
   resp, body, err := s.exec(req, "*/*")
   if resp != nil {
      t.CDNURL = resp.Request.URL.String()
   }
   t.Body = body
   return t, err
}
