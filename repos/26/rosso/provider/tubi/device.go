package tubi

import (
   "crypto/sha256"
   "fmt"
   "time"
)

func digest16(domain string) [16]byte {
   sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", domain, time.Now().UnixNano())))
   return [16]byte(sum[:16])
}

type Device struct {
   Id       string
   Verifier string
}

// NewDevice generates the anonymous device id the web client stores in its
// deviceId cookie, plus the verifier used for the signing-key challenge.
func NewDevice() *Device {
   u := digest16("device-id")
   u[6] = u[6]&0x0f | 0x40
   u[8] = u[8]&0x3f | 0x80

   v := digest16("verifier")

   return &Device{
      Id:       fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]),
      Verifier: fmt.Sprintf("%x", v),
   }
}
