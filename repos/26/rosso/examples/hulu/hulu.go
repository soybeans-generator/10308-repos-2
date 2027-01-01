package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hulu"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Email: "!"},
   {Password: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "address"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   PlayReady string
   Email     string
   Password  string
   Address   string
   Dash      string
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("hulu write")
      log.Print("hulu read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("hulu.txt", configs)
   }
   err := maya.ConfigRead("hulu.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   var device hulu.Device
   err := maya.CacheRead(&device)
   if err != nil {
      return err
   }
   err = device.TokenRefresh()
   if err != nil {
      return err
   }
   deep_link, err := device.DeepLink(hulu.ParseId(c.Address))
   if err != nil {
      return err
   }
   playlist, err := device.Playlist(deep_link.EabId)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playlist.StreamUrl}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playlist)
}
func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var playlist hulu.Playlist
   err = maya.CacheRead(&playlist)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: playlist.FetchPlayReady,
      Device:  c.PlayReady,
   })
}

func (c *config) do_email_password() error {
   device, err := hulu.FetchDevice(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(device)
}
