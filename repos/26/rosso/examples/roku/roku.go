package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/roku"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Do: "account activation"},
   {Do: "activation status"},
   {Do: "dash"},
   {Do: "roku"},
   {Do: "roku account"},
}

func do_account_activation() error {
   account_token, err := roku.GetAccountToken(nil)
   if err != nil {
      return err
   }
   account_activation, err := roku.CreateAccountActivation(account_token)
   if err != nil {
      return err
   }
   fmt.Println(account_activation)
   err = maya.CacheWrite(account_activation)
   if err != nil {
      return err
   }
   return maya.CacheWrite(account_token)
}

func do_activation_status() error {
   account_activation := &roku.AccountActivation{}
   err := maya.CacheRead(account_activation)
   if err != nil {
      return err
   }
   account_token := &roku.AccountToken{}
   err = maya.CacheRead(account_token)
   if err != nil {
      return err
   }
   activation_status, err := roku.GetActivationStatus(account_token, account_activation)
   if err != nil {
      return err
   }
   return maya.CacheWrite(activation_status)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine string
   Roku     string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("roku write")
      log.Print("roku read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("roku.txt", configs)
   }
   err := maya.ConfigRead("roku.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "account activation":
      return do_account_activation()
   case "activation status":
      return do_activation_status()
   case "roku":
      return c.do_roku(false)
   case "roku account":
      return c.do_roku(true)

   case "dash":
      return c.do_dash()
   }
   return nil
}
func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var playback roku.Playback
   err = maya.CacheRead(&playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: playback.LicenseWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_roku(account bool) error {
   var status *roku.ActivationStatus
   if account {
      status = &roku.ActivationStatus{}
      err := maya.CacheRead(status)
      if err != nil {
         return err
      }
   }
   account_token, err := roku.GetAccountToken(status)
   if err != nil {
      return err
   }
   playback, err := roku.GetPlayback(account_token, c.Roku)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.Url}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(account_token)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playback)
}
