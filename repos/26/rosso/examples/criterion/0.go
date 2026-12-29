package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/criterion"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Media: "!"},
   {Dash: "!"},
   {Do: "device code"},
   {Do: "token"},
   {Do: "media"},
   {Do: "dash"},
}

// do_device_code is step one of the login: it asks login.criterion.com for a
// code pair, shows it, and caches the DeviceCode so do_token can pick it up.
func do_device_code() error {
   code, err := criterion.RequestDeviceCode()
   if err != nil {
      return err
   }
   fmt.Fprintf(os.Stderr, "open %v\n", code.VerificationURIComplete)
   fmt.Fprintf(os.Stderr, "or open %v and enter %v\n", code.VerificationURI, code.UserCode)
   fmt.Fprintf(os.Stderr, "then run -token, code expires in %v seconds\n", code.ExpiresIn)
   return maya.CacheWrite(code)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash     string
   Do       string
   Media    string
   Widevine string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("criterion write")
      log.Print("criterion read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("criterion.txt", configs)
   }
   err := maya.ConfigRead("criterion.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "device code":
      return do_device_code()
   case "token":
      return do_token()
   case "media":
      return c.do_media()
   case "dash":
      return c.do_dash()
   }
   return nil
}
