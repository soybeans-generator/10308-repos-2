package movistar

import (
   "bytes"
   "encoding/json"
   "errors"
   "fmt"
   "net/http"
)

const (
   cTokenURL  = "https://soter-pf.sve.video.telefonicaservices.com/service/condacc/c-token"
   licenseURL = "https://wv-ottlic-f3.imagenio.telefonica.net/TFAESP/wvls/contentlicenseservice/v1/licenses"
   licenseHdr = "nv-authorizations"
)

// License posts a Widevine challenge and returns the licence as the server sent
// it (a signed Widevine licence, to be handed straight to the CDM).
// MPD must have run first: it records the contentId/casId/streamType that
// c-token authorises.
func (s *Session) License(challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   if s.Token == "" {
      return nil, errors.New("login first")
   }
   if s.ContentID == "" || s.CasID == "" {
      return nil, errors.New("call MPD first: no contentId/casId")
   }

   // c-token: content authorisation, keyed on casId (typ:"ContentAuthZ")
   payload, err := json.Marshal(map[string]any{
      "casId": s.CasID, "contentId": s.ContentID,
      "streamType": s.StreamType, "storable": false,
   })
   if err != nil {
      return nil, err
   }
   body, err := s.signed(http.MethodPost, cTokenURL, s.Token, payload)
   if err != nil {
      return nil, fmt.Errorf("c-token: %w", err)
   }
   var tok struct {
      AccessToken string `json:"access_token"`
   }
   if err := json.Unmarshal(body, &tok); err != nil {
      return nil, fmt.Errorf("c-token: %w", err)
   }
   if tok.AccessToken == "" {
      return nil, errors.New("c-token: empty access_token")
   }

   // licence POST, challenge bytes verbatim
   req, err := http.NewRequest(http.MethodPost, licenseURL, bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set(licenseHdr, tok.AccessToken)
   req.Header.Set("Content-Type", "application/octet-stream")
   lic, err := s.exec(req, "*/*")
   if err != nil {
      return nil, fmt.Errorf("licence: %w", err)
   }
   return lic, nil
}
