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

// ContentToken authorises one content id, keyed on casId (typ:"ContentAuthZ").
// One request. The result is what License sends as its header.
func (s *Session) ContentToken() error {
   if s.Token == "" {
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
   body, err := s.signed(http.MethodPost, cTokenURL, s.Token, payload)
   if err != nil {
      return fmt.Errorf("c-token: %w", err)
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
// request. ContentToken must have run first.
func (s *Session) License(challenge []byte) ([]byte, error) {
   if len(challenge) == 0 {
      return nil, errors.New("empty challenge")
   }
   if s.ContentAuth == "" {
      return nil, errors.New("call ContentToken first")
   }
   req, err := http.NewRequest(http.MethodPost, licenseURL, bytes.NewReader(challenge))
   if err != nil {
      return nil, err
   }
   req.Header.Set(licenseHdr, s.ContentAuth)
   req.Header.Set("Content-Type", "application/octet-stream")
   lic, err := s.exec(req, "*/*")
   if err != nil {
      return nil, fmt.Errorf("licence: %w", err)
   }
   return lic, nil
}
