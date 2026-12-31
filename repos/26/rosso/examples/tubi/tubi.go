package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/tubi"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Content: 1},
   {Hls: 1},
   {Do: "content"},
   {Do: "hls"},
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
   Content   int64
   Hls       int64
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("tubi write")
      log.Print("tubi read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("tubi.txt", configs)
   }
   err := maya.ConfigRead("tubi.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "content":
      return c.do_content()
   case "hls":
      return c.do_hls()
   }
   return nil
}

func (c *config) do_content() error {
   device := tubi.NewDevice()
   signingKey, err := device.RequestSigningKey()
   if err != nil {
      return err
   }
   token, err := device.RequestToken(signingKey)
   if err != nil {
      return err
   }
   content, err := token.GetContent(c.Content)
   if err != nil {
      return err
   }
   video := content.PlayReady()
   manifest := maya.Manifest{Url: video.Manifest.Url}
   err = manifest.HlsList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(&video.LicenseServer)
}

func (c *config) do_hls() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var server tubi.LicenseServer
   err = maya.CacheRead(&server)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(c.Hls, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: server.AcquireLicense,
      Device:  c.PlayReady,
   })
}
