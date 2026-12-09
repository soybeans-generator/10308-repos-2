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
   "strings"
   "time"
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

// ContentToken authorises one content id, keyed on casId (typ:"ContentAuthZ").
// One request. The result is what License sends as its header.
func (s *Session) ContentToken() error {
   if s.Account == nil || s.Account.Token == "" {
      return errors.New("login first")
   }
   if s.ContentID == "" || s.CasID == "" {
      return errors.New("call Ficha first: no contentId/casId")
   }
   payload, err := json.Marshal(map[string]any{
      "casId": s.CasID, "contentId": s.ContentID,
      "streamType": s.StreamType, "storable": false,
   })
   if err != nil {
      return err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
   if err != nil {
      return err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, s.Account.Token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("c-token: %s: %s", resp.Status, snippet(body))
   }
   var tok struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tok); err != nil {
      return fmt.Errorf("c-token: %w", err)
   }
   if tok.AccessToken == "" {
      return errors.New("c-token: empty access_token")
   }
   s.ContentAuth = tok.AccessToken
   return nil
}

// License posts a Widevine challenge and returns the licence as the server sent
// it (a signed Widevine licence, to be handed straight to the CDM). One
// request. ContentToken must have run first. The header name is plural; the
// singular form is answered with a 401.
func (s *Session) License(challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   if s.ContentAuth == "" {
      return nil, errors.New("call ContentToken first")
   }
   req, err := http.NewRequest(http.MethodPost,
      "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses",
      bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set("nv-authorizations", s.ContentAuth)
   req.Header.Set("Content-Type", "application/octet-stream")
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "*/*")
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

// Ficha reads the content page and records the manifest URL and the ids the
// licence needs. One request. It asks ver directly rather than wl: Go drops
// Cookie when a redirect crosses hosts, and the wl hop
// (wl.movistarplus.es -> ver.movistarplus.es) is exactly that, landing on
// /login with no datos_ficha.
func (s *Session) Ficha(rawID string) error {
   id, err := ParseID(rawID)
   if err != nil {
      return err
   }
   q := url.Values{"id": {id}, "origin": {"WEB"}}
   if s.Account != nil && s.Account.Profile != "" {
      q.Set("id_perfil", s.Account.Profile)
   }
   req, err := http.NewRequest(http.MethodGet,
      "https://ver.movistarplus.es/ficha/?"+q.Encode(), nil)
   if err != nil {
      return err
   }
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("ficha: %s: %s", resp.Status, snippet(body))
   }
   loc := regexp.MustCompile(`datos_ficha\s*=\s*\{`).FindIndex(body)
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
// request. The account number is a path segment here, so unlike the other
// endpoints it cannot be dropped.
func (s *Session) CdnToken() error {
   if s.Account == nil || s.Account.AccountNumber == "" {
      return errors.New("login first")
   }
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/webplayer/cdn/token/refresh",
      s.Account.AccountNumber)
   req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader("{}"))
   if err != nil {
      return err
   }
   auth, err := s.authHeader(http.MethodPost, rawURL, s.Account.Token, "Bearer", nil)
   if err != nil {
      return err
   }
   req.Header.Set("Authorization", auth)
   req.Header.Set("Content-Type", "application/json")
   req.Header.Set("User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")
   req.Header.Set("Origin", "https://ver.movistarplus.es")
   req.Header.Set("Referer", "https://ver.movistarplus.es/")
   req.Header.Set("Cookie", "mplus_auth=webplayer; yomvi_permisos="+
      strconv.FormatInt(time.Now().UnixMilli(), 10))
   req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
   resp, err := Do(req)
   if err != nil {
      return err
   }
   defer resp.Body.Close()
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return err
   }
   if resp.StatusCode/100 != 2 {
      return fmt.Errorf("cdn token: %s: %s", resp.Status, snippet(body))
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
