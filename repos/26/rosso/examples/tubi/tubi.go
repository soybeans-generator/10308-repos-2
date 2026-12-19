package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/tubi"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(settings).do()
   if err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings   maya.FlagBool
   PlayReady  maya.FlagString
   content_id maya.FlagInt
   hls_id     maya.FlagInt
}

func (*settings) Cache() string {
   return "rosso/examples/tubi/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "playReady-folder", Value: &s.PlayReady},
      {Name: "content-id", Value: &s.content_id},
      {Name: "hls-id", Value: &s.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.PlayReady):
      return maya.CacheEncode(s)
   case s.content_id >= 1:
      return s.do_content_id()
   case flags.IsSet(&s.hls_id):
      return s.do_hls_id()
   }
   return flags.Usage(os.Stderr, "tubi")
}

func (s *settings) do_content_id() error {
   device := tubi.NewDevice()
   signingKey, err := device.RequestSigningKey()
   if err != nil {
      return err
   }
   token, err := device.RequestToken(signingKey)
   if err != nil {
      return err
   }
   content, err := token.GetContent(int(s.content_id))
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

func (s *settings) do_hls_id() error {
   var (
      manifest maya.Manifest
      server   tubi.LicenseServer
   )
   err := maya.CacheDecode(&manifest, &server)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(s.hls_id), &maya.Options{
      Device:  string(s.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: server.AcquireLicense,
   })
}
