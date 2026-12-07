package maya // drm.go

import (
   "bytes"
   "errors"
   "fmt"
   "log"
   "os"
   "path/filepath"
   "strings"

   "41.neocities.org/luna/dash"
   "41.neocities.org/playReady"
   "41.neocities.org/sofia"
   "41.neocities.org/widevine"
)

var (
   // playReadyId is the PlayReady system ID,
   // 9a04f079-9840-4286-ab92-e65be0885f95.
   playReadyId = [16]byte{
      0x9a, 0x04, 0xf0, 0x79, 0x98, 0x40, 0x42, 0x86,
      0xab, 0x92, 0xe6, 0x5b, 0xe0, 0x88, 0x5f, 0x95,
   }
   // widevineId is the Widevine system ID,
   // edef8ba9-79d6-4ace-a3c8-27dcd51d21ed.
   widevineId = [16]byte{
      0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
      0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
   }

   widevinePsshURN = "urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"
)

// deviceFile reads one file from the device directory.
func deviceFile(device, name string) ([]byte, error) {
   return os.ReadFile(filepath.Join(device, name))
}

// getKeyForStream fetches the key for a stream, preferring the content ID
// from the manifest and the key ID from the initialization segment. A nil
// key means the stream is not encrypted.
func getKeyForStream(fetchKey keyFetcher, manifestProtection, initProtection *protectionInfo) ([]byte, error) {
   var contentId []byte
   if manifestProtection != nil {
      contentId = manifestProtection.ContentId
   }
   if len(contentId) == 0 && initProtection != nil {
      contentId = initProtection.ContentId
   }
   if len(contentId) > 0 {
      log.Printf("content ID: %x", contentId)
   }

   if initProtection == nil || initProtection.Encryption == nil {
      log.Println("no 'tenc' in MP4; stream is not encrypted")
      return nil, nil
   }
   keyId := initProtection.Encryption.DefaultKID
   if keyId == ([16]byte{}) {
      // The track is encrypted but the moov does not name a key. Fetching
      // with an all-zero KID would ask the license server for the wrong
      // thing, so stop instead.
      return nil, errors.New("encrypted track declares no default KID in its 'tenc' box")
   }
   log.Printf("key ID from MP4 tenc: %x", keyId[:])

   key, err := fetchKey(keyId[:], contentId)
   if err != nil {
      return nil, fmt.Errorf("fetch decryption key: %w", err)
   }
   return key, nil
}

func playReadyKey(device string, keyId []byte, contentId string, fetchLicense func([]byte) ([]byte, error)) ([]byte, error) {
   certData, err := deviceFile(device, "bdevcert.dat")
   if err != nil {
      return nil, err
   }
   chain, err := playReady.ParseChain(certData)
   if err != nil {
      return nil, err
   }

   signingData, err := deviceFile(device, "zprivsig.dat")
   if err != nil {
      return nil, err
   }
   signingKey, err := playReady.ParseRawPrivateKey(signingData)
   if err != nil {
      return nil, err
   }

   encryptData, err := deviceFile(device, "zprivencr.dat")
   if err != nil {
      return nil, err
   }
   encryptKey, err := playReady.ParseRawPrivateKey(encryptData)
   if err != nil {
      return nil, err
   }

   playReady.UuidOrGuid(keyId)
   request, err := chain.LicenseRequestBytes(signingKey, keyId, contentId)
   if err != nil {
      return nil, err
   }
   response, err := fetchLicense(request)
   if err != nil {
      return nil, err
   }
   license, err := playReady.ParseLicense(response)
   if err != nil {
      return nil, err
   }
   if !bytes.Equal(license.ContainerOuter.ContainerKeys.ContentKey.GuidKeyID, keyId) {
      return nil, errors.New("key ID mismatch")
   }

   key, err := license.Decrypt(encryptKey)
   if err != nil {
      return nil, err
   }
   log.Printf("key: %x", key)
   return key, nil
}

func widevineKey(device string, keyId, contentId []byte, fetchLicense func([]byte) ([]byte, error)) ([]byte, error) {
   clientId, err := deviceFile(device, "device_client_id_blob")
   if err != nil {
      return nil, err
   }
   pemData, err := deviceFile(device, "device_private_key")
   if err != nil {
      return nil, err
   }

   pssh := widevine.PsshData{
      ContentId: contentId,
      KeyIds:    [][]byte{keyId},
   }
   requestData, err := pssh.EncodeLicenseRequest(clientId)
   if err != nil {
      return nil, err
   }
   privateKey, err := widevine.DecodePrivateKey(pemData)
   if err != nil {
      return nil, err
   }
   signedData, err := widevine.EncodeSignedMessage(requestData, privateKey)
   if err != nil {
      return nil, err
   }
   responseData, err := fetchLicense(signedData)
   if err != nil {
      return nil, err
   }

   keys, err := widevine.DecodeLicenseResponse(responseData, requestData, privateKey)
   if err != nil {
      return nil, err
   }
   key, err := widevine.GetKey(keys, keyId)
   if err != nil {
      return nil, err
   }
   var zero [16]byte
   if bytes.Equal(key, zero[:]) {
      return nil, errors.New("zero key received")
   }

   log.Printf("key: %x", key)
   return key, nil
}

// keyFetcher returns the content key for a key ID and content ID.
type keyFetcher func(keyId, contentId []byte) ([]byte, error)

// protectionInfo holds what the moov and the manifest say about a stream's
// protection: the content ID for the license request, and the track's
// encryption parameters, which carry the default KID.
type protectionInfo struct {
   ContentId  []byte
   Encryption *sofia.TrackEncryption
}

// getDashProtection extracts the Widevine content ID from a representation.
func getDashProtection(rep *dash.Representation) (*protectionInfo, error) {
   var psshData []byte
   for _, contentProtection := range rep.GetContentProtection() {
      if !strings.EqualFold(contentProtection.SchemeIdUri, widevinePsshURN) {
         continue
      }
      pssh, err := contentProtection.GetPssh()
      if err != nil {
         return nil, fmt.Errorf("parse widevine pssh from manifest: %w", err)
      }
      if pssh != nil {
         psshData = pssh
         break
      }
   }
   if psshData == nil {
      return nil, nil
   }

   psshData, err := sofia.ExtractPsshData(psshData)
   if err != nil {
      return nil, fmt.Errorf("extract pssh data: %w", err)
   }
   widevineData, err := widevine.DecodePsshData(psshData)
   if err != nil {
      return nil, fmt.Errorf("decode widevine pssh data: %w", err)
   }
   return &protectionInfo{ContentId: widevineData.ContentId}, nil
}

// encryption is the track's encryption, or nil when the stream is clear.
func (p *protectionInfo) encryption() *sofia.TrackEncryption {
   if p == nil {
      return nil
   }
   return p.Encryption
}

// keyFetcher returns the key fetcher selected by the DRM options, or nil
// when no DRM is configured. A nil Options means no DRM.
func (options *Options) keyFetcher() (keyFetcher, error) {
   if options == nil || options.Drm == DrmNone {
      return nil, nil
   }
   if options.License == nil {
      return nil, errors.New("a License function is required when DRM is specified")
   }
   if options.Device == "" {
      return nil, errors.New("a Device path is required when DRM is specified")
   }

   switch options.Drm {
   case DrmWidevine:
      return func(keyId, contentId []byte) ([]byte, error) {
         return widevineKey(options.Device, keyId, contentId, options.License)
      }, nil
   case DrmPlayReady:
      return func(keyId, contentId []byte) ([]byte, error) {
         return playReadyKey(options.Device, keyId, string(contentId), options.License)
      }, nil
   default:
      return nil, fmt.Errorf("unsupported DRM system: %v", options.Drm)
   }
}
