package movistar

import (
   "bytes"
   "encoding/base64"
   "encoding/hex"
   "os"
   "testing"

   "41.neocities.org/widevine"
)

const (
   keyFile    = `D:\DRM\L3 MIRC Electronics Ltd ONIDA\device_private_key`
   clientFile = `D:\DRM\L3 MIRC Electronics Ltd ONIDA\device_client_id_blob`

   // cenc:pssh for urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed,
   // from the manifest for content 536042.
   psshB64 = "AAAAPnBzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAAB4IARIQBATEt8CqRkml+wmDukqa6SIIMTAwMDk3NjE="
   // cenc:default_KID, same manifest.
   wantKID = "0404c4b7c0aa4649a5fb0983ba4a9ae9"
)

// go test -v -run TestLicense
func TestLicense(t *testing.T) {
   s := loginSession(t)

   id := os.Getenv("MOVISTAR_ID")
   if id == "" {
      id = "536042"
   }
   // resolves the content and records casId/streamType for the c-token
   if _, _, err := s.MPD(id); err != nil {
      t.Fatalf("mpd %s: %v", id, err)
   }

   box, err := base64.StdEncoding.DecodeString(psshB64)
   if err != nil {
      t.Fatalf("pssh base64: %v", err)
   }
   psshData, err := widevine.DecodePsshData(psshInitData(box))
   if err != nil {
      t.Fatalf("pssh: %v", err)
   }
   t.Logf("id=%s casId=%s stream=%s keyIds=%d contentId=%q",
      s.ContentID, s.CasID, s.StreamType, len(psshData.KeyIds), psshData.ContentId)

   // the pssh content id is the casId c-token authorises
   if s.CasID != "" && string(psshData.ContentId) != s.CasID {
      t.Errorf("pssh contentId %q != casId %q", psshData.ContentId, s.CasID)
   }

   // blob used verbatim: its client_id names the device the key belongs to
   clientID, err := os.ReadFile(clientFile)
   if err != nil {
      t.Fatalf("%s: %v", clientFile, err)
   }
   pemData, err := os.ReadFile(keyFile)
   if err != nil {
      t.Fatalf("%s: %v", keyFile, err)
   }
   key, err := widevine.DecodePrivateKey(pemData)
   if err != nil {
      t.Fatalf("decode private key: %v", err)
   }

   req, err := psshData.EncodeLicenseRequest(clientID)
   if err != nil {
      t.Fatalf("encode request: %v", err)
   }
   signed, err := widevine.EncodeSignedMessage(req, key)
   if err != nil {
      t.Fatalf("sign: %v", err)
   }
   t.Logf("client_id %d bytes, challenge %d bytes -> post", len(clientID), len(signed))

   lic, err := s.License(signed)
   if err != nil {
      t.Fatalf("licence: %v", err)
   }
   if lic[0] == '{' {
      t.Fatalf("server sent JSON, not a licence: %.200s", lic)
   }
   keys, err := widevine.DecodeLicenseResponse(lic, req, key)
   if err != nil {
      t.Fatalf("decode licence (%d bytes): %v", len(lic), err)
   }
   if len(keys) == 0 {
      t.Fatal("licence contains no keys")
   }
   for _, k := range keys {
      t.Logf("kid=%x key=%x iv=%x", k.Id, k.Key, k.Iv)
   }
   kid, err := hex.DecodeString(wantKID)
   if err != nil {
      t.Fatalf("wantKID: %v", err)
   }
   if _, err := widevine.GetKey(keys, kid); err != nil {
      t.Errorf("GetKey(%x): %v", kid, err)
   }
   if err := os.WriteFile("license.bin", lic, 0o600); err != nil {
      t.Fatalf("write license.bin: %v", err)
   }
}

// psshInitData accepts a full pssh box or a bare WidevinePsshData protobuf and
// returns the protobuf, which is what DecodePsshData parses.
func psshInitData(box []byte) []byte {
   // v0 box: size(4) type(4) version+flags(4) systemID(16) dataSize(4)
   if len(box) > 32 && bytes.Equal(box[4:8], []byte("pssh")) {
      return box[32:]
   }
   return box
}
