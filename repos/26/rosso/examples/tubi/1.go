package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/tubi"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(config).do(); err != nil {
      log.Print(err)
   }
}

func (c *config) do() error {
   c.hls_id = -1

   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "content-id", Value: &c.content_id},
      {Name: "hls-id", Value: &c.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case c.PlayReady != "":
      return maya.CacheEncode(c)
   case c.content_id >= 1:
      return c.do_content_id()
   case c.hls_id >= 0:
      return c.do_hls_id()
   }
   return flags.Usage(os.Stderr, "tubi")
}

func (c *config) do_content_id() error {
   device := tubi.NewDevice()
   signingKey, err := device.RequestSigningKey()
   if err != nil {
      return err
   }
   token, err := device.RequestToken(signingKey)
   if err != nil {
      return err
   }
   content, err := token.GetContent(int(c.content_id))
   if err != nil {
      return err
   }
   video := content.PlayReady()
   manifest := maya.Manifest{Url: video.Manifest.Url}
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, &video.LicenseServer)
}

func (c *config) do_hls_id() error {
   var (
      manifest maya.Manifest
      server   tubi.LicenseServer
   )
   err := maya.CacheDecode(&manifest, &server)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: server.AcquireLicense,
   })
}
