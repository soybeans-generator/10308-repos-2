package movistar // content.go

import (
   "bytes"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "regexp"
   "strconv"
)

// ParseID accepts a bare id or a /ficha?id=... URL.
func ParseID(in string) (string, error) {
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

// Track is the ficha's result: the manifest URL and the ids the licence call
// needs. Everything here comes from one response.
type Track struct {
   ContentID  string `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
   Manifest   string `xml:"manifest"`
}

// CachePath lets a maya.Cache store the resolved track.
func (Track) CachePath() string { return "rosso/provider/movistar/Track" }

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

// Ficha reads the content page and returns the manifest URL and the ids the
// licence needs. One request. It asks ver directly rather than wl: Go drops
// Cookie when a redirect crosses hosts, and the wl hop
// (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, landing on
// /login with no datos_ficha.
func (s *Session) Ficha(rawID string) (*Track, error) {
   id, err := ParseID(rawID)
   if err != nil {
      return nil, err
   }
   q := url.Values{"id": {id}}
   req, err := http.NewRequest(http.MethodGet, "https://ver.movistarplus.es/ficha?"+q.Encode(), nil)
   if err != nil {
      return nil, err
   }
   req.Header.Add("Cookie", "mplus_auth=webplayer")
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("ficha: %s: %s", resp.Status, snippet(body))
   }
   loc := regexp.MustCompile(`datos_ficha\s*=\s*\{`).FindIndex(body)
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
   vi := d.VodItems[0]
   t := &Track{ContentID: id, CasID: vi.CasId, StreamType: vi.StreamType}
   if t.Manifest = vi.UrlVideo; t.Manifest == "" {
      t.Manifest = vi.UrlsVideo.Dash
   }
   if t.Manifest == "" {
      return nil, errors.New("no dash manifest url")
   }
   return t, nil
}

// CdnToken refreshes the x-tcdn-token the manifest host requires. One request.
// Returns the token alone: it is short lived, so it is not cached with the track.
func (s *Session) CdnToken(a *Account, l *Login) (string, error) {
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh", a.Number)
   req, err := http.NewRequest(http.MethodPost, rawURL, nil)
   if err != nil {
      return "", err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, l.Token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode/100 != 2 {
      return "", fmt.Errorf("cdn token: %s: %s", resp.Status, snippet(body))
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

// ContentToken authorises one content id, keyed on casId (typ:"ContentAuthZ").
// One request. The result is what License sends as its header.
func (s *Session) ContentToken(l *Login, t *Track) (string, error) {
   payload, err := json.Marshal(map[string]any{
      "casId":      t.CasID,
      "contentId":  t.ContentID,
      "streamType": t.StreamType,
   })
   if err != nil {
      return "", err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return "", err
   }
   req.Header.Set("Content-Type", "application/json")
   auth, err := s.authHeader(http.MethodPost, rawURL, l.Token, "Bearer", nil)
   if err != nil {
      return "", err
   }
   req.Header.Set("Authorization", auth)
   resp, err := Do(req)
   if err != nil {
      return "", err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return "", err
   }
   if resp.StatusCode/100 != 2 {
      return "", fmt.Errorf("c-token: %s: %s", resp.Status, snippet(body))
   }
   var tok struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tok); err != nil {
      return "", fmt.Errorf("c-token: %w", err)
   }
   if tok.AccessToken == "" {
      return "", errors.New("c-token: empty access_token")
   }
   return tok.AccessToken, nil
}

// License posts a Widevine challenge and returns the licence as the server sent
// it (a signed Widevine licence, to be handed straight to the CDM). One
// request. auth is ContentToken's result. The header name is plural; the
// singular form is answered with a 401.
func (s *Session) License(auth string, challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   req, err := http.NewRequest(http.MethodPost,
      "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses",
      bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set("nv-authorizations", auth)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()
   lic, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, err
   }
   if resp.StatusCode/100 != 2 {
      return nil, fmt.Errorf("licence: %s: %s", resp.Status, snippet(lic))
   }
   return lic, nil
}
