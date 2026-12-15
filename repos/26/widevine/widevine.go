package widevine

import (
   "41.neocities.org/protobuf"
   "bytes"
   "crypto"
   "crypto/aes"
   "crypto/cipher"
   "crypto/rsa"
   "crypto/sha1"
   "crypto/x509"
   "encoding/binary"
   "encoding/pem"
   "errors"
   "fmt"
   "github.com/emmansun/gmsm/cbcmac"
   "github.com/emmansun/gmsm/padding"
)

func DecodePrivateKey(pemData []byte) (*rsa.PrivateKey, error) {
   block, _ := pem.Decode(pemData)
   if block == nil {
      return nil, errors.New("failed to decode PEM block containing private key")
   }
   key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
   if err == nil {
      rsaKey, ok := key.(*rsa.PrivateKey)
      if !ok {
         return nil, errors.New("key in PEM block is not an RSA private key")
      }
      return rsaKey, nil
   }
   rsaKey, errPkcs1 := x509.ParsePKCS1PrivateKey(block.Bytes)
   if errPkcs1 != nil {
      return nil, fmt.Errorf("failed to parse private key: PKCS#8 (%v), PKCS#1 (%v)", err, errPkcs1)
   }
   return rsaKey, nil
}

// EncodeLicenseRequest wraps already-serialized Widevine PSSH data in a
// LicenseRequest message. psshData is the payload of a pssh box whose system_id
// is edef8ba9-79d6-4ace-a3c8-27dcd51d21ed, and is copied verbatim.
func EncodeLicenseRequest(clientId, psshData []byte) ([]byte, error) {
   if len(psshData) == 0 {
      return nil, errors.New("empty PSSH data")
   }
   message := protobuf.Message{
      protobuf.NewBytes(1, clientId),
      protobuf.NewMessage(2, // content_id
         protobuf.NewMessage(1, // widevine_pssh_data
            protobuf.NewBytes(1, psshData), // repeated pssh_data
         ),
      ),
      protobuf.NewVarint(3, 1), // NEW
   }
   return message.Encode()
}

// EncodePsshData returns Widevine PSSH data (the payload of a pssh box) that
// carries a single key ID, for streams with no PSSH box.
func EncodePsshData(keyId []byte) ([]byte, error) {
   message := protobuf.Message{protobuf.NewBytes(2, keyId)}
   return message.Encode()
}

// EncodeSignedMessage envelopes the request with an RSA signature.
func EncodeSignedMessage(requestData []byte, privateKey *rsa.PrivateKey) ([]byte, error) {
   signature, err := signMessage(requestData, privateKey)
   if err != nil {
      return nil, err
   }
   message := protobuf.Message{
      protobuf.NewVarint(1, 1), // LICENSE_REQUEST
      protobuf.NewBytes(2, requestData),
      protobuf.NewBytes(3, signature),
   }
   return message.Encode()
}

// GetKey searches for a key by its ID in a slice of KeyContainers.
// If the key is found, it returns the key and a nil error.
// If the key is not found, it returns nil and an error.
func GetKey(keys []*KeyContainer, id []byte) ([]byte, error) {
   for _, key := range keys {
      if bytes.Equal(key.Id, id) {
         return key.Key, nil
      }
   }
   return nil, errors.New("key not found")
}

func decodeErrorFromMessage(message protobuf.Message) error {
   errorCode, ok := message.First(1)
   if !ok {
      return errors.New("widevine license error: unknown code")
   }
   return fmt.Errorf("widevine license error: code %v", errorCode.Uint)
}

func signMessage(requestData []byte, privateKey *rsa.PrivateKey) ([]byte, error) {
   hash := sha1.New()
   hash.Write(requestData)
   opts := &rsa.PSSOptions{
      SaltLength: rsa.PSSSaltLengthEqualsHash,
      Hash:       crypto.SHA1,
   }
   // zero filled, so the salt is all zeros and the signature is deterministic
   entropy := bytes.NewReader(make([]byte, sha1.Size))
   return rsa.SignPSS(entropy, privateKey, crypto.SHA1, hash.Sum(nil), opts)
}

type KeyContainer struct {
   Id  []byte
   Iv  []byte
   Key []byte
}

func DecodeLicenseResponse(responseData []byte, requestData []byte, privateKey *rsa.PrivateKey) ([]*KeyContainer, error) {
   message, err := protobuf.Decode(responseData)
   if err != nil {
      return nil, fmt.Errorf("failed to parse SignedMessage: %w", err)
   }

   typeField, ok := message.First(1)
   if !ok {
      return nil, errors.New("missing message type")
   }

   msgField, ok := message.First(2)
   if !ok {
      return nil, errors.New("missing message payload")
   }

   payload, err := msgField.Message()
   if err != nil {
      return nil, fmt.Errorf("message payload: %w", err)
   }

   switch typeField.Uint {
   case 2: // LICENSE
      sessionKeyField, ok := message.First(4)
      if !ok {
         return nil, errors.New("missing session_key")
      }
      decKey, err := rsa.DecryptOAEP(sha1.New(), nil, privateKey, sessionKeyField.Bytes, nil)
      if err != nil {
         return nil, err
      }
      return decodeLicenseFromMessage(payload, requestData, decKey)
   case 3: // ERROR_RESPONSE
      return nil, decodeErrorFromMessage(payload)
   }
   return nil, fmt.Errorf("unsupported message type: %d", typeField.Uint)
}

func decodeLicenseFromMessage(message protobuf.Message, requestData []byte, sessionKey []byte) ([]*KeyContainer, error) {
   cmacCipher, err := aes.NewCipher(sessionKey)
   if err != nil {
      return nil, fmt.Errorf("failed to create AES cipher for CMAC: %w", err)
   }

   // algorithm, label, separator, context, key size in bits
   kdfInput := append([]byte{0x01}, "ENCRYPTION"...)
   kdfInput = append(kdfInput, 0x00)
   kdfInput = append(kdfInput, requestData...)
   sizeBytes := make([]byte, 4)
   binary.BigEndian.PutUint32(sizeBytes, 128)
   kdfInput = append(kdfInput, sizeBytes...)

   derivedKey := cbcmac.NewCMAC(cmacCipher, 16).MAC(kdfInput)
   ckCipher, err := aes.NewCipher(derivedKey)
   if err != nil {
      return nil, fmt.Errorf("failed to create AES cipher for content key: %w", err)
   }

   var keys []*KeyContainer
   for _, value := range message.Values(3) {
      m, err := value.Message()
      if err != nil {
         return nil, fmt.Errorf("failed to parse key container: %w", err)
      }

      kc := &KeyContainer{}
      if f, ok := m.First(1); ok {
         kc.Id = f.Bytes
      }
      if f, ok := m.First(2); ok {
         kc.Iv = f.Bytes
      }
      if f, ok := m.First(3); ok {
         // iv is required on the wire; absent or wrong length is malformed.
         if len(kc.Iv) != aes.BlockSize {
            return nil, fmt.Errorf("invalid IV length %d, want %d", len(kc.Iv), aes.BlockSize)
         }
         // CryptBlocks panics unless the input is a whole number of blocks.
         if len(f.Bytes) == 0 || len(f.Bytes)%aes.BlockSize != 0 {
            return nil, fmt.Errorf("encrypted key length %d is not a positive multiple of %d", len(f.Bytes), aes.BlockSize)
         }

         dec := cipher.NewCBCDecrypter(ckCipher, kc.Iv)
         plain := make([]byte, len(f.Bytes))
         dec.CryptBlocks(plain, f.Bytes)
         unpadded, err := padding.NewPKCS7Padding(aes.BlockSize).Unpad(plain)
         if err != nil {
            return nil, fmt.Errorf("failed to unpad key: %w", err)
         }
         kc.Key = unpadded
      }
      keys = append(keys, kc)
   }
   return keys, nil
}
