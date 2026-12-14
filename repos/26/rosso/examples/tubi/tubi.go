package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/tubi"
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
   PlayReady  maya.FlagString
   cache      maya.Cache
   content_id maya.FlagInt
   hls_id     maya.FlagInt
}

func (*client) CachePath() string {
   return "rosso/examples/tubi/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := c.cache.Decode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "content-id", Value: &c.content_id},
      {Name: "hls-id", Value: &c.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.PlayReady) {
      return c.cache.Encode(c)
   }
   if c.content_id >= 1 {
      return c.do_content_id()
   }
   if flags.IsSet(&c.hls_id) {
      return c.do_hls_id()
   }
   return flags.Usage(os.Stderr, "tubi")
}

func (c *client) do_content_id() error {
   device, err := tubi.NewDevice()
   if err != nil {
      return err
   }
   signingKey, err := device.RequestSigningKey()
   if err != nil {
      return err
   }
   token, err := device.RequestToken(signingKey)
   if err != nil {
      return err
   }
   content, err := device.GetContent(token, int(c.content_id))
   if err != nil {
      return err
   }
   video := content.VideoResources[0]
   manifest := maya.Manifest{Url: video.Manifest.Url}
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return c.cache.Encode(&manifest, &video.LicenseServer)
}

func (c *client) do_hls_id() error {
   var (
      manifest maya.Manifest
      server   tubi.LicenseServer
   )
   err := c.cache.Decode(&manifest, &server)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: server.AcquireLicense,
   })
}
