package main // examples/peacock/peacock.go

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/peacock"
   "log"
   "os"
   "path"
)

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      playout  peacock.PlayoutVodResponse
   )
   if err := maya.CacheRead(&manifest, &playout, c); err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: playout.AcquireLicense,
   })
}
