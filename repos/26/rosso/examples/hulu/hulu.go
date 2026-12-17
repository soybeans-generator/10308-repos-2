package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hulu"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   PlayReady maya.FlagString
   address   maya.FlagString
   cache     maya.Cache
   dash_id   maya.FlagString
   email     maya.FlagString
   password  maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/hulu/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.PlayReady) {
      return maya.CacheEncode(c)
   }
   if c.email != "" {
      if c.password != "" {
         return c.do_email_password()
      }
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "hulu")
}

func (c *client) do_address() error {
   var device hulu.Device
   err := maya.CacheDecode(&device)
   if err != nil {
      return err
   }
   err = device.TokenRefresh()
   if err != nil {
      return err
   }
   deep_link, err := device.DeepLink(
      hulu.ParseId(string(c.address)),
   )
   if err != nil {
      return err
   }
   playlist, err := device.Playlist(deep_link.EabId)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playlist.StreamUrl}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, playlist)
}

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      playlist hulu.Playlist
   )
   err := maya.CacheDecode(&manifest, &playlist)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: playlist.FetchPlayReady,
   })
}

func (c *client) do_email_password() error {
   device, err := hulu.FetchDevice(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(device)
}
