package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hboMax"
   "fmt"
   "log"
   "os"
)

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      playback hboMax.Playback
   )
   err := maya.CacheRead(c, &manifest, &playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: playback.PlayReadyRequest,
   })
}
