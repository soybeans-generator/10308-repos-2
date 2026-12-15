package tubi

import (
   "crypto/rand"
   "encoding/hex"
   "fmt"
)

type Device struct {
   Id       string
   Verifier string
}

// NewDevice generates the anonymous device id the web client stores in its
// deviceId cookie, plus the verifier used for the signing-key challenge.
func NewDevice() (*Device, error) {
   var u [16]byte
   if _, err := rand.Read(u[:]); err != nil {
      return nil, err
   }
   u[6] = u[6]&0x0f | 0x40
   u[8] = u[8]&0x3f | 0x80

   var v [16]byte
   if _, err := rand.Read(v[:]); err != nil {
      return nil, err
   }

   return &Device{
      Id:       fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]),
      Verifier: hex.EncodeToString(v[:]),
   }, nil
}
