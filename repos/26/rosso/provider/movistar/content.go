package movistar // content.go

import (
   "bytes"
   "encoding/json"
   "errors"
   "fmt"
   "io"
   "net/http"
   "strconv"
)

// detailsURL takes the device class in the path. webplayer answers the same JSON;
// phone.android is used so one key pair signs everything in this package.
const detailsURL = "https://soteroc-pf.cdn.sve.video.telefonicaservices.com" +
   "/service/contents/phone.android/contents/%d/details" +
   "?mediaType=F169&profile=SUSCRI2&mode=VOD&v=11" +
   "&tlsStream=true&mdrm=true&demarcation=0&filterQuality=HD"

// CdnToken refreshes the x-tcdn-token the manifest host requires. One request.
// Returns the token alone: it is short lived, so it is not cached with the track.
func CdnToken(a *Account, l *LoginResult) (string, error) {
   rawURL := fmt.Sprintf("https://soter-pf.sve.video.telefonicaservices.com/service/tcdnidserver/%s/devices/phone.android/cdn/token/refresh", a.Number)
   body, err := signed(http.MethodPost, rawURL, l.Token, nil, "")
   if err != nil {
      return "", fmt.Errorf("cdn token: %w", err)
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
// One request. The result is what License sends as its header. The body takes
// contentId as a string, which is how the player sends it.
func ContentToken(l *LoginResult, t *Track) (string, error) {
   payload, err := json.Marshal(map[string]any{
      "casId":      t.CasID,
      "contentId":  strconv.Itoa(t.ContentID),
      "streamType": t.StreamType,
   })
   if err != nil {
      return "", err
   }
   rawURL := "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   body, err := signed(http.MethodPost, rawURL, l.Token, payload, "application/json")
   if err != nil {
      return "", fmt.Errorf("c-token: %w", err)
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
// request, unsigned: auth is ContentToken's result.
func License(auth string, challenge []byte) ([]byte, error) {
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
   req.Header.Set("Content-Type", "application/octet-stream")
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

// Track is the ficha's result: the manifest URL and the ids the licence call
// needs. Everything here comes from one response.
type Track struct {
   ContentID  int    `xml:"contentId"`
   CasID      string `xml:"casId"`
   StreamType string `xml:"streamType"`
   Manifest   string `xml:"manifest"`
}

// Details reads the content's JSON metadata and records the manifest URL and the
// ids the licence needs. One request, signed.
func Details(l *LoginResult, id int) (*Track, error) {
   rawURL := fmt.Sprintf(detailsURL, id)
   body, err := signed(http.MethodGet, rawURL, l.Token, nil, "")
   if err != nil {
      return nil, fmt.Errorf("details: %w", err)
   }
   var d detailsData
   if err := json.Unmarshal(body, &d); err != nil {
      return nil, fmt.Errorf("details: %w", err)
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

// CachePath lets a maya.Cache store the resolved track.
func (Track) CachePath() string { return "rosso/provider/movistar/Track" }

type detailsData struct {
   VodItems []struct {
      UrlVideo   string `json:"UrlVideo"`
      CasId      string `json:"CasId"`
      StreamType string `json:"streamType"`
      UrlsVideo  struct {
         Dash string `json:"dash"`
      } `json:"UrlsVideo"`
   } `json:"VodItems"`
}
